//! ASAC desktop app. Shows the private-search page (crates/asac-web/www, unchanged) in a native window and runs
//! the Nym cover-traffic proxy (`asac-nym proxy`) for as long as the window is open, so a user needs no Tor,
//! terminal or browser setup: the page talks to http://127.0.0.1:8099 and everything goes over Nym.
//!
//! Configuration (first match wins):
//! - service addresses: env `ASAC_NYM_SERVICES`, else `asac-services.txt` next to the executable
//!   (comma- or newline-separated Nym addresses of `asac-nym service` instances);
//! - proxy binary: env `ASAC_NYM_BIN`, else `asac-nym` next to the executable.
//!
//! shortcut: the proxy is a separate binary (a sidecar), not linked in, because nym-sdk needs its own lockfile
//! (see crates/asac-mix-nym/Cargo.toml); link it in once nym-sdk builds from crates.io with the workspace.

// No console window next to the app on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PORT: &str = "8099"; // the page's default endpoint (asac-web/www/index.html)
const RATE: &str = "2"; // packets/s; fixed, so the rate never reveals when you search

fn exe_dir() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default()
}

/// Service addresses as one comma-separated argument, or an error a user can act on.
fn services() -> Result<String, String> {
    let raw = match std::env::var("ASAC_NYM_SERVICES") {
        Ok(s) => s,
        Err(_) => {
            let path = exe_dir().join("asac-services.txt");
            std::fs::read_to_string(&path).map_err(|e| format!("no service list: set ASAC_NYM_SERVICES or create {} ({e})", path.display()))?
        }
    };
    parse_services(&raw).ok_or_else(|| "the service list is empty".into())
}

fn parse_services(raw: &str) -> Option<String> {
    let list: Vec<&str> = raw
        .split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    (!list.is_empty()).then(|| list.join(","))
}

fn start_proxy(cache: &std::path::Path) -> Result<Child, String> {
    let bin = std::env::var_os("ASAC_NYM_BIN").map(PathBuf::from).unwrap_or_else(|| exe_dir().join(format!("asac-nym{}", std::env::consts::EXE_SUFFIX)));
    // "-": no Tor upstream; the tables are downloaded over Nym too, and kept in `cache` between runs.
    let mut cmd = Command::new(&bin);
    cmd.args(["proxy", PORT, &services()?, "-", RATE]).arg(cache);
    // The proxy exits when this pipe closes, which the OS does even if the app is killed (no orphaned proxy).
    cmd.env("ASAC_EXIT_WITH_PARENT", "1").stdin(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: the proxy runs without its own console
    }
    cmd.spawn()
        .map_err(|e| format!("could not start {}: {e}", bin.display()))
}

/// The running proxy; `None` once the app is shutting down (the supervisor then stops restarting it).
struct Proxy(Arc<Mutex<Option<Child>>>);

/// Wait before restarting a proxy that ran for `lived`: 3 s after a normal run, doubling (to 60 s) while it keeps
/// dying within a minute, e.g. when its port is taken; each start opens a new Nym connection.
fn restart_delay(lived: Duration, last: Duration) -> Duration {
    if lived >= Duration::from_secs(60) { Duration::from_secs(3) } else { (last * 2).clamp(Duration::from_secs(3), Duration::from_secs(60)) }
}

/// Keep the proxy running: it exits when its Nym stream dies, and a restart is cheap (tables are cached).
fn supervise(slot: Arc<Mutex<Option<Child>>>, cache: PathBuf) {
    let (mut started, mut delay) = (std::time::Instant::now(), Duration::ZERO);
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let mut guard = slot.lock().unwrap();
        let Some(child) = guard.as_mut() else { return }; // shutting down
        if let Ok(Some(status)) = child.try_wait() {
            delay = restart_delay(started.elapsed(), delay);
            eprintln!("asac-desktop: proxy exited ({status}); restarting in {}s", delay.as_secs());
            drop(guard);
            std::thread::sleep(delay);
            let mut guard = slot.lock().unwrap();
            let Some(child) = guard.as_mut() else { return }; // app closed while waiting
            started = std::time::Instant::now();
            match start_proxy(&cache) {
                Ok(fresh) => *child = fresh,
                Err(e) => {
                    eprintln!("asac-desktop: {e}");
                    *guard = None;
                    return;
                }
            }
        }
    }
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            use tauri::Manager;
            let cache = app.path().app_cache_dir()?.join("tables");
            let child = start_proxy(&cache)
                .inspect_err(|e| eprintln!("asac-desktop: {e}")) // the page shows connection errors until fixed
                .ok();
            let slot = Arc::new(Mutex::new(child));
            let (s, c) = (slot.clone(), cache.clone());
            std::thread::spawn(move || supervise(s, c));
            app.manage(Proxy(slot));
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("start the ASAC window")
        .run(|app, event| {
            use tauri::Manager;
            if let tauri::RunEvent::Exit = event {
                if let Some(mut child) = app.state::<Proxy>().0.lock().unwrap().take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::{parse_services, restart_delay};
    use std::time::Duration;

    #[test]
    fn a_proxy_that_keeps_dying_is_restarted_more_slowly() {
        let s = Duration::from_secs;
        assert_eq!(restart_delay(s(1), Duration::ZERO), s(3));
        assert_eq!(restart_delay(s(1), s(3)), s(6));
        assert_eq!(restart_delay(s(1), s(48)), s(60), "capped");
        assert_eq!(restart_delay(s(600), s(60)), s(3), "a long run resets the delay");
    }

    #[test]
    fn service_list_accepts_commas_newlines_and_comments() {
        assert_eq!(parse_services("a.b@c, d.e@f\n# backup\ng.h@i\r\n").as_deref(), Some("a.b@c,d.e@f,g.h@i"));
        assert_eq!(parse_services(" \n# none\n"), None);
    }
}
