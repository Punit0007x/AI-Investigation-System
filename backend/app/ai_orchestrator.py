"""Adapted & Reliable Local LLM Orchestrator (Qwen3-8B / llama-server) with Tool-Routing & Post-Verifier."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from .analytics import correlate_calls_and_bank, get_call_rankings, get_number_profile
from .analytics_full import (
    build_case_summary,
    correlate_ip_addresses,
    detect_financial_patterns,
    detect_investigation_gaps,
    detect_telecom_patterns,
    get_cross_case_links,
)
from .config import (
    LEGAL_ADVISORY_EN,
    LEGAL_ADVISORY_TA,
    LLM_BASE_URL,
    LLM_KEEP_ALIVE,
    LLM_MODEL_NAME,
    LLM_PROBE_TIMEOUT_SEC,
    LLM_TIMEOUT_SEC,
)
from .db import get_conn
from .logging_utils import log_event
from .normalizers import normalize_phone_e164
from .security import get_active_model_version, write_audit_event

_TAMIL_RE = re.compile(r"[\u0B80-\u0BFF]")
_PHONE_RE = re.compile(r"(?:\+91[\s-]?)?[0]?[6-9]\d{4}[\s-]?\d{5}|\b91[6-9]\d{9}\b|\b\d{10}\b")
_ANY_LONG_NUM_RE = re.compile(r"\b\d{10,15}\b")
_WINDOW_MIN_RE = re.compile(r"(\d+)\s*(?:min|mins|minute|minutes|நிமிட)", re.I)

_LEGAL_REQ_RE = re.compile(
    r"\b(bns|ipc|bnss|crpc|it\s*act|pmla|trai|bsa|legal\s+provision|what\s+section|which\s+section|offence|applicable\s+law|sections?)\b|சட்ட\s*பிரிவு|என்ன\s*பிரிவு",
    re.I,
)
_STATUTE_LEAK_RE = re.compile(
    r"\b(bns|ipc|bnss|crpc|it\s*act|pmla|trai\s*rules?|section\s+\d+[a-z]*|sec\.?\s*\d+)\b|பிரிவு\s*\d+",
    re.I,
)
_GUILT_PHRASE_RE = re.compile(
    r"\b(proves?\s+guilt|is\s+guilty|confirmed\s+criminal|the\s+culprit\s+is)\b|குற்றவாளி\s*என\s*நிரூப",
    re.I,
)
_CITE_TOKEN_RE = re.compile(r"\[E\d+\]")

ALLOWED_TOOLS = {
    "get_number_profile",
    "get_call_rankings",
    "correlate_calls_and_bank",
    "correlate_ip_addresses",
    "detect_telecom_patterns",
    "detect_financial_patterns",
    "detect_investigation_gaps",
    "build_case_summary",
    "find_cross_case_links",
}


def detect_language(text: str) -> str:
    has_ta = bool(_TAMIL_RE.search(text))
    has_en = bool(re.search(r"[A-Za-z]", text))
    if has_ta and has_en:
        return "mixed"
    if has_ta:
        return "ta"
    return "en"


def _is_loopback_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def is_local_llm_available() -> bool:
    if not LLM_MODEL_NAME or not _is_loopback_url(LLM_BASE_URL):
        return False
    base = LLM_BASE_URL.rstrip("/").removesuffix("/v1")
    probe_timeout = httpx.Timeout(LLM_PROBE_TIMEOUT_SEC, connect=1.0)
    try:
        r = httpx.get(f"{base}/api/tags", timeout=probe_timeout)
        if r.status_code == 200:
            models = [m.get("name", "") for m in r.json().get("models", [])]
            return any(m == LLM_MODEL_NAME or m.startswith(f"{LLM_MODEL_NAME}:") for m in models)
    except Exception:
        pass
    try:
        r = httpx.get(f"{base}/v1/models", timeout=probe_timeout)
        return r.status_code == 200
    except Exception:
        return False


def _call_local_llm(
    messages: list[dict[str, str]],
    *,
    json_mode: bool = False,
    max_tokens: int = 320,
    temperature: float = 0.1,
) -> str | None:
    """Call local loopback Ollama (/api/chat with think=false) or OpenAI-compatible llama-server."""
    if not LLM_MODEL_NAME or not _is_loopback_url(LLM_BASE_URL):
        return None
    base = LLM_BASE_URL.rstrip("/").removesuffix("/v1")
    request_timeout = httpx.Timeout(connect=5.0, read=LLM_TIMEOUT_SEC, write=10.0, pool=5.0)

    # Prefer Ollama native /api/chat so Qwen3 `think: false` + `keep_alive` work cleanly
    try:
        payload: dict[str, Any] = {
            "model": LLM_MODEL_NAME,
            "stream": False,
            "think": False,
            "keep_alive": LLM_KEEP_ALIVE,
            "options": {"temperature": temperature, "num_predict": max_tokens, "num_ctx": 4096},
            "messages": messages,
        }
        if json_mode:
            payload["format"] = "json"
        resp = httpx.post(f"{base}/api/chat", json=payload, timeout=request_timeout)
        if resp.status_code == 200:
            txt = (resp.json().get("message") or {}).get("content", "").strip()
            if txt:
                return txt
        if resp.status_code != 404:
            return None
    except httpx.TimeoutException:
        log_event("LLM_OLLAMA_TIMEOUT")
        return None
    except Exception as exc:
        log_event("LLM_OLLAMA_FALLBACK", error_class=type(exc).__name__)

    # Fallback: OpenAI-compatible endpoint (e.g., llama-server when /api/chat is 404)
    try:
        oai_payload: dict[str, Any] = {
            "model": LLM_MODEL_NAME,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "messages": messages,
        }
        if json_mode:
            oai_payload["response_format"] = {"type": "json_object"}
        resp = httpx.post(f"{base}/v1/chat/completions", json=oai_payload, timeout=request_timeout)
        if resp.status_code == 200:
            return resp.json()["choices"][0]["message"]["content"].strip()
    except Exception as exc:
        log_event("LLM_OAI_FAIL", error_class=type(exc).__name__)
    return None


def _should_use_llm_router(message: str) -> bool:
    """Only spend an LLM routing call when deterministic keywords/phone cannot classify confidently."""
    low = message.lower()
    explicit_signals = (
        "what next", "next step", "suggest", "gap", "அடுத்து",
        "case summary", "summarize", "summarise", "summary", "சுருக்கம்",
        "cross-case", "cross case", "other case", "linked case", "மற்ற வழக்கு",
        "ip", "ipdr", "cgnat", "nat",
        "forward", "night", "spike", "telecom pattern",
        "round", "rapid", "credit-then-debit", "pass-through", "financial pattern",
        "bank", "txn", "transaction", "correlat", "match", "upi", "வங்கி",
        "top", "ranking", "busiest", "frequency", "repeat", "unique", "அதிக",
    )
    if any(k in low for k in explicit_signals):
        return False
    if _PHONE_RE.search(message) and any(k in low for k in ("profile", "detail", "call", "about", "அழைப்பு", "விவரம்")):
        return False
    return True


def _llm_route_tool(message: str, history_turns: list[dict[str, str]]) -> dict[str, Any] | None:
    """Use local LLM in JSON mode to route free-form English/Tamil/mixed questions to a typed tool."""
    router_sys = (
        "You are a strict tool router for a police investigation database. "
        "Return ONLY valid JSON with keys: tool, phone, window_minutes, window_start_hhmm, window_end_hhmm, top_n.\n"
        "Valid tools:\n"
        "- get_number_profile: details/calls/bank links for a specific phone number\n"
        "- get_call_rankings: top contacts, busiest days, time-window calls (e.g. 2am-4am), unique vs repeat\n"
        "- correlate_calls_and_bank: match calls with bank transactions within window_minutes\n"
        "- correlate_ip_addresses: IPDR / CGNAT IP matching\n"
        "- detect_telecom_patterns: call forwarding, night-time activity, activity spikes\n"
        "- detect_financial_patterns: rapid credit-then-debit, round-amount transfers\n"
        "- detect_investigation_gaps: what next / next steps / missing CAF or bank leads\n"
        "- build_case_summary: overall case summary / counts of evidence\n"
        "- find_cross_case_links: entities common to other cases\n"
        "If user refers to 'same number' or 'that number', use the phone from recent history."
    )
    msgs = [{"role": "system", "content": router_sys}]
    for h in history_turns[-4:]:
        msgs.append({"role": h["role"], "content": h["content"][:250]})
    msgs.append({"role": "user", "content": message})

    raw = _call_local_llm(msgs, json_mode=True, max_tokens=120, temperature=0.0)
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and parsed.get("tool") in ALLOWED_TOOLS:
            return parsed
    except json.JSONDecodeError:
        pass
    return None


def _keyword_route_tool(message: str, fallback_phone: str | None) -> dict[str, Any]:
    low = message.lower()
    phone_matches = _PHONE_RE.findall(message)
    raw_phone = phone_matches[0] if phone_matches else fallback_phone

    if any(k in low for k in ("what next", "next step", "suggest", "gap", "அடுத்து")):
        return {"tool": "detect_investigation_gaps"}
    if any(k in low for k in ("case summary", "summarize", "summarise", "summary", "சுருக்கம்")):
        return {"tool": "build_case_summary"}
    if any(k in low for k in ("cross-case", "cross case", "other case", "linked case", "மற்ற வழக்கு")):
        return {"tool": "find_cross_case_links"}
    if any(k in low for k in ("ip", "ipdr", "cgnat", "nat")):
        return {"tool": "correlate_ip_addresses"}
    if any(k in low for k in ("forward", "night", "spike", "telecom pattern")):
        return {"tool": "detect_telecom_patterns"}
    if any(k in low for k in ("round", "rapid", "credit-then-debit", "pass-through", "financial pattern")):
        return {"tool": "detect_financial_patterns"}
    if any(k in low for k in ("bank", "txn", "transaction", "correlat", "match", "upi", "வங்கி")):
        wm_m = _WINDOW_MIN_RE.search(message)
        return {"tool": "correlate_calls_and_bank", "window_minutes": int(wm_m.group(1)) if wm_m else 60}
    if any(k in low for k in ("top", "ranking", "busiest", "frequency", "repeat", "unique", "அதிக")):
        w_start = w_end = None
        if "2 am" in low or "02:00" in low:
            w_start, w_end = "02:00", "04:00"
        return {"tool": "get_call_rankings", "phone": raw_phone, "window_start_hhmm": w_start, "window_end_hhmm": w_end}
    if raw_phone:
        return {"tool": "get_number_profile", "phone": raw_phone}
    if _LEGAL_REQ_RE.search(message):
        return {"tool": "correlate_calls_and_bank", "window_minutes": 60}
    return {"tool": "get_call_rankings"}


def _execute_routed_tool(route: dict[str, Any], case_id: str, user_id: str) -> dict[str, Any]:
    t = route["tool"]
    if t == "get_number_profile" and route.get("phone"):
        return get_number_profile(case_id, str(route["phone"]))
    if t == "get_call_rankings":
        return get_call_rankings(
            case_id,
            raw_phone=route.get("phone"),
            window_start_hhmm=route.get("window_start_hhmm"),
            window_end_hhmm=route.get("window_end_hhmm"),
            top_n=int(route.get("top_n") or 10),
        )
    if t == "correlate_calls_and_bank":
        return correlate_calls_and_bank(case_id, window_minutes=int(route.get("window_minutes") or 60))
    if t == "correlate_ip_addresses":
        return correlate_ip_addresses(case_id, user_id)
    if t == "detect_telecom_patterns":
        return detect_telecom_patterns(case_id)
    if t == "detect_financial_patterns":
        return detect_financial_patterns(case_id)
    if t == "detect_investigation_gaps":
        return detect_investigation_gaps(case_id)
    if t == "build_case_summary":
        return build_case_summary(case_id)
    if t == "find_cross_case_links":
        cc = get_cross_case_links(user_id, case_id)
        return {
            "tool": "find_cross_case_links",
            "classification": "INDICATOR_FOR_VERIFICATION",
            "executed_params": {"case_id": case_id},
            "citations": [],
            "tool_cards": [{
                "card_type": "table",
                "title": "Cross-Case Common Entities (Same IO Only — FR-2.4)",
                "columns": ["Type", "Value", "Source File", "Linked Case", "Linked File", "Role"],
                "rows": [
                    [l["entity_type"], l["display_value"], f"{l['source_file_name']}:{l['source_row_no'] or l['source_page_no']}",
                     l["linked_crime_number"], f"{l['linked_file_name']}:{l['linked_row_no'] or l['linked_page_no']}", l["linked_role_hint"]]
                    for l in cc["links"]
                ],
            }] if cc["links"] else [],
            "disclaimer": cc["disclaimer"],
        }
    return get_call_rankings(case_id)


def _build_deterministic_explanation(tool_result: dict[str, Any], lang: str, allow_legal: bool) -> str:
    tool = tool_result["tool"]
    cites = tool_result.get("citations") or []
    cite_str = ", ".join(f"[{c['token']}]" for c in cites[:6]) if cites else ""
    if not tool_result.get("tool_cards"):
        if lang == "ta":
            return "சேமிக்கப்பட்ட வழக்குத் தரவில் இதற்கான பதிவு கிடைக்கவில்லை. தரவு இல்லாமல் யூகிக்க மாட்டேன்."
        return "The stored case data does not contain records matching this query. I will not guess or fabricate records (FR-7.4)."

    if tool == "get_number_profile":
        kv = {r["label"]: r["value"] for r in tool_result["tool_cards"][0]["rows"]}
        if lang == "ta":
            msg = (
                f"எண் {kv['Canonical Phone (E.164)']} தொடர்பான {kv['Total CDR Records']} CDR பதிவுகள் "
                f"({kv['Outgoing / Incoming']}) மற்றும் {kv['Linked Bank Narrations']} வங்கிப் பரிவர்த்தனைகள் "
                f"கீழே உள்ள அட்டவணையில் காட்டப்பட்டுள்ளன {cite_str}. இவை சரிபார்ப்புக்கான குறிகாட்டிகள் மட்டுமே."
            )
        else:
            msg = (
                f"Found {kv['Total CDR Records']} CDR record(s) ({kv['Outgoing / Incoming']}, "
                f"total {kv['Total Duration (sec)']} sec) and {kv['Linked Bank Narrations']} linked bank "
                f"narration(s) for {kv['Canonical Phone (E.164)']} — shown verbatim in the structured cards below "
                f"{cite_str}. These are indicators for IO verification."
            )
    elif tool == "correlate_calls_and_bank":
        count = len(tool_result["tool_cards"][0]["rows"])
        wm = tool_result["executed_params"].get("window_minutes", 60)
        if lang == "ta":
            msg = f"±{wm} நிமிடங்களுக்குள் {count} அழைப்பு ↔ வங்கிப் பரிவர்த்தனை இணைப்புகள் கண்டறியப்பட்டுள்ளன {cite_str}."
        else:
            msg = f"Matched {count} call ↔ bank transaction pair(s) within ±{wm} minutes (UTC-normalized) {cite_str}."
    else:
        count = len(tool_result["tool_cards"][0]["rows"])
        msg = f"Completed `{tool}` with {count} verified row(s) rendered below {cite_str}. Review exact records for IO verification."

    if allow_legal:
        if lang == "ta":
            msg += f"\n\nஆதாரப் பதிவுகள் ({cite_str}) அடிப்படையில்: BNS, IT Act மற்றும் BSA §63(4) பிரிவுகளை Legal Cell சரிபார்க்கவும்."
        else:
            msg += (
                f"\n\nBased on cited case facts ({cite_str}), potential legal provisions to evaluate include "
                "applicable BNS cheating/electronic-fraud sections, IT Act provisions, and BSA 2023 Section 63(4) certification."
            )
    return msg


def _post_verify(
    draft: str,
    *,
    tool_result: dict[str, Any],
    user_query: str,
    allow_legal: bool,
    lang: str,
    fallback_text: str,
) -> tuple[str, bool, bool]:
    """Validate citations, numeric grounding, legal gate, and indicator framing.

    Returns (verified_text, legal_advisory_applied, fell_back_to_deterministic).
    """
    citations = tool_result.get("citations") or []
    valid_tokens = {f"[{c['token']}]" for c in citations}
    cleaned = draft

    # Normalize accidental Tamil-translated citation tokens like [ஈ1] -> [E1]
    cleaned = re.sub(r"\[ஈ(\d+)\]", r"[E\1]", cleaned)

    for tok in set(_CITE_TOKEN_RE.findall(cleaned)):
        if tok not in valid_tokens:
            cleaned = cleaned.replace(tok, "")

    # Numeric grounding check: any 10-15 digit number in LLM prose must exist in evidence, cards, or user query
    allowed_blob = json.dumps(tool_result, default=str) + " " + user_query
    allowed_digits = set(_ANY_LONG_NUM_RE.findall(allowed_blob))
    for num in _ANY_LONG_NUM_RE.findall(cleaned):
        # Accept canonical 10-digit suffix of 12-digit 91XXXXXXXXXX
        if num not in allowed_digits and f"91{num}" not in allowed_digits:
            log_event("LLM_UNGROUNDED_NUMBER_REJECTED")
            return fallback_text, allow_legal, True

    # Ensure at least one valid citation when citations exist
    if citations and not _CITE_TOKEN_RE.search(cleaned):
        top_cites = ", ".join(f"[{c['token']}]" for c in citations[:3])
        cleaned = f"{cleaned} ({top_cites})"

    # Unprompted legal blocker (FR-10.1, FR-15.5)
    legal_advisory_applied = False
    if not allow_legal and _STATUTE_LEAK_RE.search(cleaned):
        cleaned = _STATUTE_LEAK_RE.sub("[redacted — legal suggestion not requested]", cleaned)
    elif allow_legal:
        banner = LEGAL_ADVISORY_TA if lang == "ta" else LEGAL_ADVISORY_EN
        if banner not in cleaned:
            cleaned = f"{banner}\n\n{cleaned}"
        legal_advisory_applied = True

    if _GUILT_PHRASE_RE.search(cleaned):
        cleaned = _GUILT_PHRASE_RE.sub("indicates a pattern requiring IO verification", cleaned)

    return cleaned.strip(), legal_advisory_applied, False


def handle_chat_turn(
    *,
    case_id: str,
    session_id: str,
    message: str,
    user: dict[str, Any],
    explicit_legal_request: bool = False,
) -> dict[str, Any]:
    lang = detect_language(message)
    allow_legal = explicit_legal_request or bool(_LEGAL_REQ_RE.search(message))
    model_version = get_active_model_version()

    # Load recent turns from THIS case_id ONLY (FR-11.1, FR-11.3)
    history_turns: list[dict[str, str]] = []
    last_phone: str | None = None
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT role, content_text, executed_params_json
                FROM chat_messages
                WHERE case_id = %s AND session_id = %s
                ORDER BY id DESC LIMIT 6
                """,
                (case_id, session_id),
            )
            rows = cur.fetchall()
            for r in reversed(rows):
                history_turns.append({"role": r["role"], "content": r["content_text"]})
                if r["role"] == "assistant" and not last_phone:
                    for p in r["executed_params_json"] or []:
                        if p.get("phone_norm") or p.get("phone_raw"):
                            last_phone = p.get("phone_norm") or p.get("phone_raw")

    # Stage 1: Fast deterministic routing first; LLM JSON router only for ambiguous free-form queries
    llm_up = is_local_llm_available()
    route = None
    if llm_up and _should_use_llm_router(message):
        route = _llm_route_tool(message, history_turns)
    if not route:
        route = _keyword_route_tool(message, last_phone)
    elif not route.get("phone") and _PHONE_RE.search(message):
        route["phone"] = _PHONE_RE.search(message).group(0)

    # Stage 2: Deterministic tool execution
    tool_result = _execute_routed_tool(route, case_id, user["id"])
    citations = tool_result.get("citations") or []
    tool_cards = tool_result.get("tool_cards") or []
    executed_params = [{"tool": tool_result["tool"], **tool_result.get("executed_params", {})}]
    refusal = not bool(tool_cards)
    intent = route["tool"]

    fallback_text = _build_deterministic_explanation(tool_result, lang, allow_legal)
    used_llm = False

    # Stage 3: Constrained generative explanation when tool returned evidence
    if not refusal and llm_up:
        compact_lines: list[str] = []
        for card in tool_cards[:2]:
            compact_lines.append(f"Card: {card.get('title', '')}")
            if card.get("card_type") == "kv_summary":
                for r in card.get("rows", [])[:8]:
                    compact_lines.append(f"- {r['label']}: {r['value']}")
            else:
                cols = card.get("columns", [])
                for r in card.get("rows", [])[:6]:
                    compact_lines.append("- " + " | ".join(f"{c}={v}" for c, v in zip(cols, r)))
        card_summary = "\n".join(compact_lines)[:900]
        evidence_xml = "\n".join(
            f'<evidence_data id="{c["token"]}" untrusted="true">{c["file_name"]} row {c["row_no"] or c["page_no"]}: {c.get("role_summary", "")}</evidence_data>'
            for c in citations[:6]
        )
        lang_instr = {
            "ta": "Reply strictly in clear Tamil (தமிழ்) in 1-2 short sentences. Keep [E1] citation tags and numbers in Latin/ASCII.",
            "mixed": "Reply in natural Tamil-English mixed (Tanglish) in 1-2 short sentences. Keep [E1] tags exact.",
            "en": "Reply concisely in 2 short sentences in clear English.",
        }[lang]
        legal_instr = (
            "Legal provisions WERE requested: suggest applicable Indian laws (e.g. BNS, IT Act, BSA §63(4)) strictly tied to [Ex] facts."
            if allow_legal
            else "Legal provisions were NOT requested: DO NOT mention any laws, sections, BNS, IPC, IT Act, PMLA, or BSA."
        )
        sys_prompt = (
            "You are an offline law-enforcement investigation assistant. "
            "The UI already displays the exact verified tables below your message. "
            "Explain the findings using ONLY <evidence_data> and <tool_cards>. "
            "Note that executed_params shows the subject/filter queried; never say a queried subject is missing if rows were returned for it. "
            "NEVER swap calling vs called party or debit vs credit. NEVER invent numbers or names. "
            "Present pattern findings as indicators for verification, never guilt. "
            f"{lang_instr} {legal_instr}"
        )
        user_prompt = (
            f"<executed_params>{json.dumps(executed_params)}</executed_params>\n"
            f"<tool_cards>\n{card_summary}\n</tool_cards>\n{evidence_xml}\n\nInvestigator Question: {message}"
        )
        llm_draft = _call_local_llm(
            [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_prompt}],
            max_tokens=120,
            temperature=0.1,
        )
        if llm_draft:
            verified_text, legal_advisory_applied, fell_back = _post_verify(
                llm_draft,
                tool_result=tool_result,
                user_query=message,
                allow_legal=allow_legal,
                lang=lang,
                fallback_text=fallback_text,
            )
            used_llm = not fell_back
            if used_llm:
                model_version = f"ollama:{LLM_MODEL_NAME}"
        else:
            verified_text, legal_advisory_applied, _ = _post_verify(
                fallback_text,
                tool_result=tool_result,
                user_query=message,
                allow_legal=allow_legal,
                lang=lang,
                fallback_text=fallback_text,
            )
    else:
        verified_text, legal_advisory_applied, _ = _post_verify(
            fallback_text,
            tool_result=tool_result,
            user_query=message,
            allow_legal=allow_legal,
            lang=lang,
            fallback_text=fallback_text,
        )

    # FR-6.5 OCR transparency check
    ocr_cites = [c for c in citations if c.get("is_ocr")]
    ocr_source_used = bool(ocr_cites)
    min_ocr_conf = min((c["ocr_confidence"] for c in ocr_cites if c.get("ocr_confidence") is not None), default=None)
    if ocr_source_used:
        verified_text += f"\n\n[Source Notice: Includes processed extract (OCR), min confidence {min_ocr_conf}%]"

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO chat_messages (session_id, case_id, role, content_text, detected_language, intent, legal_requested)
                VALUES (%s, %s, 'user', %s, %s::app_language, %s, %s)
                """,
                (session_id, case_id, message, lang, intent, allow_legal),
            )
            cur.execute(
                """
                INSERT INTO chat_messages
                  (session_id, case_id, role, content_text, detected_language, intent,
                   legal_requested, legal_advisory_applied, ocr_source_used, min_ocr_confidence,
                   refusal_triggered, citations_json, tool_cards_json, executed_params_json, model_version_snap)
                VALUES
                  (%s, %s, 'assistant', %s, %s::app_language, %s,
                   %s, %s, %s, %s,
                   %s, %s::jsonb, %s::jsonb, %s::jsonb, %s)
                RETURNING id
                """,
                (
                    session_id, case_id, verified_text, lang, intent,
                    allow_legal, legal_advisory_applied, ocr_source_used, min_ocr_conf,
                    refusal, json.dumps(citations), json.dumps(tool_cards), json.dumps(executed_params), model_version,
                ),
            )
            msg_id = cur.fetchone()["id"]
            cur.execute("UPDATE chat_sessions SET last_message_at = now() WHERE id = %s", (session_id,))
            cur.execute("UPDATE cases SET last_activity_at = now(), updated_at = now() WHERE id = %s", (case_id,))
            write_audit_event(
                event_type="ANALYSIS_QUERY",
                user=user,
                case_id=case_id,
                model_version=model_version,
                details={"intent": intent, "lang": lang, "legal_requested": allow_legal, "used_llm": used_llm, "refusal": refusal},
                conn=conn,
            )

    return {
        "message_id": msg_id,
        "content": verified_text,
        "detected_language": lang,
        "intent": intent,
        "refusal_triggered": refusal,
        "legal_advisory_applied": legal_advisory_applied,
        "ocr_source_used": ocr_source_used,
        "min_ocr_confidence": min_ocr_conf,
        "model_version": model_version,
        "used_generative_llm": used_llm,
        "executed_params": executed_params,
        "tool_cards": tool_cards,
        "citations": citations,
        "cross_case_refs": [],
    }


def stream_chat_turn(
    *,
    case_id: str,
    session_id: str,
    message: str,
    user: dict[str, Any],
    explicit_legal_request: bool = False,
):
    """Yield SSE events: `tool_cards` immediately (<0.2s), `token` stream, then verified `done`."""
    def _sse(event: str, data: dict[str, Any]) -> str:
        return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"

    lang = detect_language(message)
    allow_legal = explicit_legal_request or bool(_LEGAL_REQ_RE.search(message))
    model_version = get_active_model_version()

    history_turns: list[dict[str, str]] = []
    last_phone: str | None = None
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT role, content_text, executed_params_json
                FROM chat_messages WHERE case_id = %s AND session_id = %s ORDER BY id DESC LIMIT 6
                """,
                (case_id, session_id),
            )
            for r in reversed(cur.fetchall()):
                history_turns.append({"role": r["role"], "content": r["content_text"]})
                if r["role"] == "assistant" and not last_phone:
                    for p in r["executed_params_json"] or []:
                        if p.get("phone_norm") or p.get("phone_raw"):
                            last_phone = p.get("phone_norm") or p.get("phone_raw")

    llm_up = is_local_llm_available()
    route = _llm_route_tool(message, history_turns) if (llm_up and _should_use_llm_router(message)) else None
    if not route:
        route = _keyword_route_tool(message, last_phone)
    elif not route.get("phone") and _PHONE_RE.search(message):
        route["phone"] = _PHONE_RE.search(message).group(0)

    tool_result = _execute_routed_tool(route, case_id, user["id"])
    citations = tool_result.get("citations") or []
    tool_cards = tool_result.get("tool_cards") or []
    executed_params = [{"tool": tool_result["tool"], **tool_result.get("executed_params", {})}]
    refusal = not bool(tool_cards)
    intent = route["tool"]

    # Immediately push verified tables & citations to UI (< 200ms)
    yield _sse("tool_cards", {
        "detected_language": lang,
        "intent": intent,
        "refusal_triggered": refusal,
        "legal_advisory_applied": allow_legal,
        "executed_params": executed_params,
        "tool_cards": tool_cards,
        "citations": citations,
    })

    fallback_text = _build_deterministic_explanation(tool_result, lang, allow_legal)
    used_llm = False
    raw_llm_chunks: list[str] = []

    if not refusal and llm_up and _is_loopback_url(LLM_BASE_URL):
        compact_lines: list[str] = []
        for card in tool_cards[:2]:
            compact_lines.append(f"Card: {card.get('title', '')}")
            if card.get("card_type") == "kv_summary":
                for r in card.get("rows", [])[:8]:
                    compact_lines.append(f"- {r['label']}: {r['value']}")
            else:
                cols = card.get("columns", [])
                for r in card.get("rows", [])[:6]:
                    compact_lines.append("- " + " | ".join(f"{c}={v}" for c, v in zip(cols, r)))
        card_summary = "\n".join(compact_lines)[:900]
        evidence_xml = "\n".join(
            f'<evidence_data id="{c["token"]}" untrusted="true">{c["file_name"]} row {c["row_no"] or c["page_no"]}: {c.get("role_summary", "")}</evidence_data>'
            for c in citations[:6]
        )
        lang_instr = {
            "ta": "Reply strictly in clear Tamil (தமிழ்) in 1-2 short sentences. Keep [E1] citation tags and numbers in Latin/ASCII.",
            "mixed": "Reply in natural Tamil-English mixed (Tanglish) in 1-2 short sentences. Keep [E1] tags exact.",
            "en": "Reply concisely in 2 short sentences in clear English.",
        }[lang]
        legal_instr = (
            "Legal provisions WERE requested: suggest applicable Indian laws (e.g. BNS, IT Act, BSA §63(4)) strictly tied to [Ex] facts."
            if allow_legal
            else "Legal provisions were NOT requested: DO NOT mention any laws, sections, BNS, IPC, IT Act, PMLA, or BSA."
        )
        sys_prompt = (
            "You are an offline law-enforcement investigation assistant. "
            "The UI already displays the exact verified tables below your message. "
            "Explain the findings using ONLY <evidence_data> and <tool_cards>. "
            "Note that executed_params shows the subject/filter queried; never say a queried subject is missing if rows were returned for it. "
            "NEVER swap calling vs called party or debit vs credit. NEVER invent numbers or names. "
            "Present pattern findings as indicators for verification, never guilt. "
            f"{lang_instr} {legal_instr}"
        )
        user_prompt = (
            f"<executed_params>{json.dumps(executed_params)}</executed_params>\n"
            f"<tool_cards>\n{card_summary}\n</tool_cards>\n{evidence_xml}\n\nInvestigator Question: {message}"
        )
        base = LLM_BASE_URL.rstrip("/").removesuffix("/v1")
        try:
            with httpx.stream(
                "POST",
                f"{base}/api/chat",
                json={
                    "model": LLM_MODEL_NAME,
                    "stream": True,
                    "think": False,
                    "keep_alive": "15m",
                    "options": {"temperature": 0.1, "num_predict": 120, "num_ctx": 4096},
                    "messages": [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_prompt}],
                },
                timeout=30.0,
            ) as resp:
                if resp.status_code == 200:
                    for line in resp.iter_lines():
                        if not line:
                            continue
                        obj = json.loads(line)
                        tok = (obj.get("message") or {}).get("content") or ""
                        if tok:
                            raw_llm_chunks.append(tok)
                            yield _sse("token", {"token": tok})
        except Exception as exc:
            log_event("LLM_STREAM_FALLBACK", error_class=type(exc).__name__)

    llm_draft = "".join(raw_llm_chunks).strip() if raw_llm_chunks else None
    if llm_draft:
        verified_text, legal_advisory_applied, fell_back = _post_verify(
            llm_draft, tool_result=tool_result, user_query=message, allow_legal=allow_legal, lang=lang, fallback_text=fallback_text
        )
        used_llm = not fell_back
        if used_llm:
            model_version = f"ollama:{LLM_MODEL_NAME}"
    else:
        verified_text, legal_advisory_applied, _ = _post_verify(
            fallback_text, tool_result=tool_result, user_query=message, allow_legal=allow_legal, lang=lang, fallback_text=fallback_text
        )

    ocr_cites = [c for c in citations if c.get("is_ocr")]
    ocr_source_used = bool(ocr_cites)
    min_ocr_conf = min((c["ocr_confidence"] for c in ocr_cites if c.get("ocr_confidence") is not None), default=None)
    if ocr_source_used:
        verified_text += f"\n\n[Source Notice: Includes processed extract (OCR), min confidence {min_ocr_conf}%]"

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO chat_messages (session_id, case_id, role, content_text, detected_language, intent, legal_requested) VALUES (%s,%s,'user',%s,%s::app_language,%s,%s)",
                (session_id, case_id, message, lang, intent, allow_legal),
            )
            cur.execute(
                """
                INSERT INTO chat_messages
                  (session_id, case_id, role, content_text, detected_language, intent,
                   legal_requested, legal_advisory_applied, ocr_source_used, min_ocr_confidence,
                   refusal_triggered, citations_json, tool_cards_json, executed_params_json, model_version_snap)
                VALUES (%s,%s,'assistant',%s,%s::app_language,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s::jsonb,%s)
                RETURNING id
                """,
                (
                    session_id, case_id, verified_text, lang, intent, allow_legal, legal_advisory_applied,
                    ocr_source_used, min_ocr_conf, refusal, json.dumps(citations), json.dumps(tool_cards),
                    json.dumps(executed_params), model_version,
                ),
            )
            msg_id = cur.fetchone()["id"]
            cur.execute("UPDATE chat_sessions SET last_message_at = now() WHERE id = %s", (session_id,))
            cur.execute("UPDATE cases SET last_activity_at = now(), updated_at = now() WHERE id = %s", (case_id,))
            write_audit_event(
                event_type="ANALYSIS_QUERY", user=user, case_id=case_id, model_version=model_version,
                details={"intent": intent, "lang": lang, "legal_requested": allow_legal, "used_llm": used_llm, "streamed": True}, conn=conn,
            )

    yield _sse("done", {
        "message_id": msg_id,
        "content": verified_text,
        "legal_advisory_applied": legal_advisory_applied,
        "model_version": model_version,
        "used_generative_llm": used_llm,
    })
