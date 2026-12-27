#!/usr/bin/env python3
"""
Task 5A - Khoj-o-Drone (Stage 2)

Takes one frame from the live overhead camera (/image_raw), runs the
Task 1A pipeline on it, and reports where each survivor is standing.

Pipeline
    1. Subscribe to /image_raw, convert to OpenCV with cv_bridge.
    2. Find the four corner ArUco markers (4x4, 250 dictionary,
       IDs 80/85/90/95).
       Wait for the first frame that has all four (up to ~10 s).
    3. Perspective-transform the arena to a square 900x900 ROI.
       -> saved as task5a_frame.jpg
    4. Compute the 11x11 grid (columns A..K, rows 1..11 = 121
       intersections, A1 top-left, K11 bottom-right).
    5. Detect red (critical) and yellow (stable) survivors in the ROI.
    6. Reduce each survivor to its centre, snap to the nearest
       intersection.
    7. Write task5a_results.txt and exit.

Run from the folder where you want the output files:
    python3 task5a.py

No arguments. No windows. Exits by itself.
"""

import sys
import time

import cv2
import numpy as np
import rclpy
from rclpy.node import Node
from rclpy.qos import qos_profile_sensor_data
from sensor_msgs.msg import Image
from cv_bridge import CvBridge

# =============================== CONFIG ==================================
# Everything below is the only part you should need to touch.

MARKER_DICT_ID = cv2.aruco.DICT_4X4_250        # 4x4, 250 markers
REQUIRED_MARKER_IDS = {80, 85, 90, 95}         # the four corner markers

ROI_SIZE = 900                                 # rectified arena: 900x900

# Grid: 11 columns (A..K) x 11 rows (1..11) = 121 intersections.
# A1 = top-left, K11 = bottom-right.
GRID_COLS = 11
GRID_ROWS = 11

# Distance in pixels from the ROI edge to the outermost intersections.
# CHECKPOINT (Fig 3): draw the grid on the rectified image (set
# DEBUG_WINDOWS = True below) and adjust this until the computed grid
# sits exactly on the painted lines. 0 = intersections on the ROI edge.
GRID_INSET_PX = 0.0

# HSV colour thresholds, OpenCV scale: H 0..179, S 0..255, V 0..255.
# THESE MUST BE RETUNED ON YOUR CAMERA'S FRAMES UNDER YOUR ROOM LIGHTS
# (the Task 1A image_1.jpg thresholds do not carry over). Red wraps
# around hue 0/179, so it needs two ranges. Loosen S/V minimums if a
# shadowed yellow circle looks orange/brown.
RED_HSV_RANGES = (
    ((0,   120,  70), (10,  255, 255)),
    ((170, 120,  70), (179, 255, 255)),
)
YELLOW_HSV_RANGE = ((15, 90, 90), (40, 255, 255))

# Survivor blob size filter, in px^2 on the 900x900 ROI.
MIN_SURVIVOR_AREA = 300.0
MAX_SURVIVOR_AREA = 30000.0

TIMEOUT_S = 10.0                               # give up after ~10 s
TOPIC = "/image_raw"

RESULTS_FILE = "task5a_results.txt"            # written to the CWD
FRAME_FILE = "task5a_frame.jpg"                # written to the CWD

# Development aid ONLY. The final submitted node must not open windows:
# leave this False for the real run and for submission.
DEBUG_WINDOWS = False

# =============================================================================


def make_marker_detector():
    """Build an ArUco detector that works on old and new OpenCV APIs."""
    aruco_dict = cv2.aruco.getPredefinedDictionary(MARKER_DICT_ID)
    if hasattr(cv2.aruco, "ArucoDetector"):          # OpenCV >= 4.8
        params = cv2.aruco.DetectorParameters()
        detector = cv2.aruco.ArucoDetector(aruco_dict, params)

        def detect(gray):
            corners, ids, _ = detector.detectMarkers(gray)
            return corners, ids

    else:                                            # OpenCV < 4.8 (Humble)
        params = cv2.aruco.DetectorParameters_create()

        def detect(gray):
            corners, ids, _ = cv2.aruco.detectMarkers(
                gray, aruco_dict, parameters=params)
            return corners, ids

    return detect


def assign_corners(centres):
    """Geometrically assign the 4 marker centres to TL/TR/BR/BL.

    Works from image geometry, so it does not matter which ArUco ID
    sits on which physical corner.
    centres: list of (marker_id, (cx, cy))
    Returns ((id_tl, pt_tl), (id_tr, pt_tr), (id_br, pt_br), (id_bl, pt_bl))
    """
    tl = min(centres, key=lambda kv: kv[1][0] + kv[1][1])
    br = max(centres, key=lambda kv: kv[1][0] + kv[1][1])
    tr = max(centres, key=lambda kv: kv[1][0] - kv[1][1])
    bl = min(centres, key=lambda kv: kv[1][0] - kv[1][1])
    return tl, tr, br, bl


def colour_mask(hsv, ranges):
    """Binary mask of everything inside the given HSV range(s)."""
    mask = np.zeros(hsv.shape[:2], dtype=np.uint8)
    for lo, hi in ranges:
        mask |= cv2.inRange(hsv, np.array(lo, dtype=np.uint8),
                            np.array(hi, dtype=np.uint8))
    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (7, 7))
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, kernel)
    mask = cv2.morphologyEx(mask, cv2.MORPH_CLOSE, kernel)
    return mask


def find_centres(mask):
    """Contour centroids of blobs whose area is in range.

    Returns list of (cx, cy, area).
    """
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL,
                                   cv2.CHAIN_APPROX_SIMPLE)
    centres = []
    for c in contours:
        area = cv2.contourArea(c)
        if MIN_SURVIVOR_AREA <= area <= MAX_SURVIVOR_AREA:
            m = cv2.moments(c)
            if m["m00"] > 0:
                centres.append((m["m10"] / m["m00"],
                                m["m01"] / m["m00"],
                                area))
    return centres


def build_intersections():
    """The 121 grid intersections as (label, x, y)."""
    xs = np.linspace(GRID_INSET_PX, ROI_SIZE - 1.0 - GRID_INSET_PX,
                     GRID_COLS)
    ys = np.linspace(GRID_INSET_PX, ROI_SIZE - 1.0 - GRID_INSET_PX,
                     GRID_ROWS)
    pts = []
    for r, y in enumerate(ys):
        for c, x in enumerate(xs):
            label = f"{chr(ord('A') + c)}{r + 1}"
            pts.append((label, float(x), float(y)))
    return pts


def snap_to_intersection(cx, cy, intersections):
    """Nearest of the 121 intersections to (cx, cy). Returns its label."""
    best_label, _, _ = min(
        intersections,
        key=lambda p: (p[1] - cx) ** 2 + (p[2] - cy) ** 2)
    return best_label


class Task5aNode(Node):
    def __init__(self, detect_markers):
        super().__init__("task5a")
        self.detect_markers = detect_markers
        self.bridge = CvBridge()
        self.done = False
        self.intersections = build_intersections()
        self.sub = self.create_subscription(
            Image, TOPIC, self.on_image, qos_profile_sensor_data)
        self.get_logger().info(
            f"Waiting for frames on {TOPIC} "
            f"(need markers {sorted(REQUIRED_MARKER_IDS)} "
            f"within {TIMEOUT_S:.0f} s)...")

    # ------------------------------------------------------------------ #
    def on_image(self, msg):
        if self.done:
            return

        try:
            frame = self.bridge.imgmsg_to_cv2(msg, desired_encoding="bgr8")
        except Exception as exc:                    # noqa: BLE001
            self.get_logger().warn(f"cv_bridge conversion failed: {exc}")
            return

        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        corners, ids = self.detect_markers(gray)

        if ids is None or len(ids) == 0:
            self.get_logger().info("Frame received: no ArUco markers found.")
            return

        detected = {int(i[0]) for i in ids}
        missing = REQUIRED_MARKER_IDS - detected
        if missing:
            self.get_logger().info(
                f"Frame received: markers {sorted(detected)}, "
                f"missing {sorted(missing)} - trying next frame.")
            return

        self.get_logger().info(
            f"All four markers detected: {sorted(detected)}. Processing.")
        self.process(frame, corners, ids, detected)

    # ------------------------------------------------------------------ #
    def process(self, frame, corners, ids, detected):
        # -- Step 3: perspective transform to the 900x900 ROI ----------- #
        centres = []
        for i, marker_id in enumerate(ids.flatten()):
            c = corners[i].reshape(4, 2)
            centres.append((int(marker_id),
                            (float(c[:, 0].mean()), float(c[:, 1].mean()))))
        # keep only the four required markers
        centres = [kv for kv in centres if kv[0] in REQUIRED_MARKER_IDS]
        (id_tl, p_tl), (id_tr, p_tr), (id_br, p_br), (id_bl, p_bl) = \
            assign_corners(centres)
        self.get_logger().info(
            f"Corners -> TL={id_tl}{p_tl} TR={id_tr}{p_tr} "
            f"BR={id_br}{p_br} BL={id_bl}{p_bl}")

        src = np.float32([p_tl, p_tr, p_br, p_bl])
        dst = np.float32([[0, 0],
                          [ROI_SIZE - 1, 0],
                          [ROI_SIZE - 1, ROI_SIZE - 1],
                          [0, ROI_SIZE - 1]])
        matrix = cv2.getPerspectiveTransform(src, dst)
        roi = cv2.warpPerspective(frame, matrix, (ROI_SIZE, ROI_SIZE))

        cv2.imwrite(FRAME_FILE, roi)
        self.get_logger().info(f"Saved rectified ROI to {FRAME_FILE}.")

        # -- Step 4: grid sanity check (Fig 3 checkpoint) --------------- #
        if DEBUG_WINDOWS:
            grid_dbg = roi.copy()
            for label, x, y in self.intersections:
                cv2.circle(grid_dbg, (int(x), int(y)), 3, (0, 255, 0), -1)
            cv2.line(grid_dbg, (0, 0), (0, ROI_SIZE - 1), (0, 255, 0), 1)
            cv2.namedWindow("ROI + grid", cv2.WINDOW_NORMAL)
            cv2.imshow("ROI + grid", grid_dbg)
            cv2.waitKey(1)

        # -- Steps 5+6: colour detection, centres, snapping ------------- #
        hsv = cv2.cvtColor(roi, cv2.COLOR_BGR2HSV)

        critical_labels, stable_labels = [], []

        red_mask = colour_mask(hsv, RED_HSV_RANGES)
        for cx, cy, area in find_centres(red_mask):
            label = snap_to_intersection(cx, cy, self.intersections)
            critical_labels.append(label)
            self.get_logger().info(
                f"Critical survivor: centre=({cx:.0f}, {cy:.0f}) "
                f"area={area:.0f} -> {label}")

        yellow_mask = colour_mask(hsv, (YELLOW_HSV_RANGE,))
        for cx, cy, area in find_centres(yellow_mask):
            label = snap_to_intersection(cx, cy, self.intersections)
            stable_labels.append(label)
            self.get_logger().info(
                f"Stable survivor: centre=({cx:.0f}, {cy:.0f}) "
                f"area={area:.0f} -> {label}")

        if not critical_labels:
            self.get_logger().warn("No red survivors detected - "
                                   "check RED_HSV_RANGES thresholds.")
        if not stable_labels:
            self.get_logger().warn("No yellow survivors detected - "
                                   "check YELLOW_HSV_RANGE thresholds.")

        if DEBUG_WINDOWS:
            cv2.imshow("red mask", red_mask)
            cv2.imshow("yellow mask", yellow_mask)
            cv2.waitKey(1)

        # -- Step 7: write results and shut down ------------------------ #
        with open(RESULTS_FILE, "w") as f:
            f.write(f"Detected marker IDs: {sorted(detected)}\n")
            f.write("\n")
            f.write(f"Critical Survivors: {', '.join(critical_labels)}\n")
            f.write(f"Stable Survivors: {', '.join(stable_labels)}\n")
        self.get_logger().info(f"Wrote {RESULTS_FILE}:")
        self.get_logger().info(
            f"  Critical: {', '.join(critical_labels) or '(none)'}")
        self.get_logger().info(
            f"  Stable:   {', '.join(stable_labels) or '(none)'}")

        self.done = True


def main():
    rclpy.init()
    node = Task5aNode(make_marker_detector())
    deadline = time.monotonic() + TIMEOUT_S
    try:
        while rclpy.ok() and not node.done and time.monotonic() < deadline:
            rclpy.spin_once(node, timeout_sec=0.1)
    except KeyboardInterrupt:
        node.get_logger().warn("Interrupted by user.")
    finally:
        if node.done:
            node.get_logger().info(
                f"Task 5A complete. Outputs: {FRAME_FILE}, {RESULTS_FILE}.")
        else:
            node.get_logger().error(
                f"Giving up: no frame with all four markers "
                f"{sorted(REQUIRED_MARKER_IDS)} arrived within "
                f"{TIMEOUT_S:.0f} s. Check that the camera is publishing "
                f"on {TOPIC} (ros2 topic echo {TOPIC} --once) and that "
                f"the whole arena is in view.")
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()
    sys.exit(0 if node.done else 1)


if __name__ == "__main__":
    main()