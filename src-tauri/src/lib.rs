use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const BACKEND_PORT: u16 = 8765;

fn find_project_root() -> Option<PathBuf> {
    let mut dir = std::env::current_dir().ok()?;
    loop {
        if dir.join("run.sh").exists() || dir.join("run.ps1").exists() {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn spawn_backend(root: &Path) -> Option<Child> {
    let (program, script): (&str, &str) = if cfg!(windows) {
        ("powershell", "run.ps1")
    } else {
        ("bash", "run.sh")
    };
    let mut cmd = Command::new(program);
    if cfg!(windows) {
        cmd.arg("-NoProfile").arg("-ExecutionPolicy").arg("Bypass").arg("-File");
    }
    cmd.arg(root.join(script))
        .current_dir(root)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn().ok()
}

fn wait_for_backend() -> bool {
    let addr = format!("127.0.0.1:{}", BACKEND_PORT);
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(&addr).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(300));
    }
    false
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let root = find_project_root().expect("Could not locate project root (run.sh / run.ps1)");
    let mut backend = spawn_backend(&root);
    if !wait_for_backend() {
        eprintln!("Offline backend on 127.0.0.1:{} did not become ready", BACKEND_PORT);
    }

    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Tauri application");

    if let Some(ref mut child) = backend {
        let _ = child.kill();
        let _ = child.wait();
    }
}
