//! ASAC desktop app. Shows the private-search page (crates/asac-web/www, unchanged) in a native window and runs
//! the Nym cover-traffic proxy (`asac-nym proxy`) for as long as the window is open, so a user needs no Tor,
//! terminal or browser setup. The page reaches the proxy WITHOUT any network socket: it calls the app's `proxy`
//! command (Tauri's in-process messaging), and the app talks to the proxy over its stdin/stdout pipes
//! (`ASAC_PIPE=1`), so nothing on this computer can capture the page's requests on the loopback interface.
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

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const PORT: &str = "8099"; // required by the proxy command line; in pipe mode no socket is opened on it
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

/// The pipe to a running proxy: requests out on its stdin, answers in on its stdout, matched by id.
struct Link {
    stdin: Mutex<ChildStdin>,
    waiting: Mutex<HashMap<u32, mpsc::Sender<(u16, Vec<u8>)>>>,
    next: AtomicU32,
}

impl Link {
    /// Read `@@ASAC <id> <code> <hex>` answer lines until the proxy exits (other lines are ignored).
    fn read_answers(self: Arc<Self>, out: impl std::io::Read) {
        for line in std::io::BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            let mut f = line.splitn(4, ' ');
            if f.next() != Some("@@ASAC") {
                continue;
            }
            let (Some(id), Some(code)) = (f.next().and_then(|v| v.parse().ok()), f.next().and_then(|v| v.parse().ok()))
            else {
                continue;
            };
            let Some(body) = unhex(f.next().unwrap_or("")) else { continue };
            if let Some(tx) = self.waiting.lock().unwrap().remove(&id) {
                let _ = tx.send((code, body));
            }
        }
        self.waiting.lock().unwrap().clear(); // proxy gone: every waiting call fails
    }

    /// One request: (status code, body). Blocks until the answer (or the proxy stops, or 300 s).
    fn call(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        if [method, path].iter().any(|f| f.is_empty() || f.contains(char::is_whitespace)) {
            return Err("bad request".into());
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.waiting.lock().unwrap().insert(id, tx);
        let sent = writeln!(self.stdin.lock().unwrap(), "{id} {method} {path} {}", hex(body));
        if sent.is_err() {
            self.waiting.lock().unwrap().remove(&id);
            return Err("the proxy is not running".into());
        }
        let got = rx.recv_timeout(Duration::from_secs(300));
        self.waiting.lock().unwrap().remove(&id);
        got.map_err(|_| "no answer from the proxy".to_string())
    }
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    b.iter().flat_map(|x| [H[(x >> 4) as usize] as char, H[(x & 15) as usize] as char]).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let d = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    s.chunks(2).map(|p| Some(d(p[0])? << 4 | d(p[1])?)).collect()
}

/// The page's endpoint for the proxy. Called through Tauri's in-process messaging, never over a socket; returns
/// `[status: u16 LE][body]` as raw bytes.
#[tauri::command]
async fn proxy(state: tauri::State<'_, Proxy>, method: String, path: String, body: Vec<u8>) -> Result<tauri::ipc::Response, String> {
    let link = state.0.lock().unwrap().as_ref().map(|(_, l)| l.clone()).ok_or("the proxy is not running")?;
    let (code, out) = tauri::async_runtime::spawn_blocking(move || link.call(&method, &path, &body))
        .await
        .map_err(|e| e.to_string())??;
    Ok(tauri::ipc::Response::new([&code.to_le_bytes()[..], &out].concat()))
}

fn start_proxy(cache: &std::path::Path) -> Result<(Child, Arc<Link>), String> {
    let bin = std::env::var_os("ASAC_NYM_BIN").map(PathBuf::from).unwrap_or_else(|| exe_dir().join(format!("asac-nym{}", std::env::consts::EXE_SUFFIX)));
    // "-": no Tor upstream; the tables are downloaded over Nym too, and kept in `cache` between runs.
    let mut cmd = Command::new(&bin);
    cmd.args(["proxy", PORT, &services()?, "-", RATE]).arg(cache);
    // Pipe mode: no socket; requests on stdin, answers on stdout. The proxy exits when stdin closes, which the OS
    // does even if the app is killed (no orphaned proxy).
    cmd.env("ASAC_PIPE", "1").env("ASAC_EXIT_WITH_PARENT", "1").stdin(Stdio::piped()).stdout(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: the proxy runs without its own console
    }
    let mut child = cmd.spawn().map_err(|e| format!("could not start {}: {e}", bin.display()))?;
    let (stdin, stdout) = (child.stdin.take().ok_or("no stdin pipe")?, child.stdout.take().ok_or("no stdout pipe")?);
    let link = Arc::new(Link { stdin: Mutex::new(stdin), waiting: Mutex::default(), next: AtomicU32::new(1) });
    let reader = link.clone();
    std::thread::spawn(move || reader.read_answers(stdout));
    Ok((child, link))
}

/// The running proxy; `None` once the app is shutting down (the supervisor then stops restarting it).
struct Proxy(Arc<Mutex<Option<(Child, Arc<Link>)>>>);

/// Wait before restarting a proxy that ran for `lived`: 3 s after a normal run, doubling (to 60 s) while it keeps
/// dying within a minute, e.g. when its port is taken; each start opens a new Nym connection.
fn restart_delay(lived: Duration, last: Duration) -> Duration {
    if lived >= Duration::from_secs(60) { Duration::from_secs(3) } else { (last * 2).clamp(Duration::from_secs(3), Duration::from_secs(60)) }
}

/// Keep the proxy running: it exits when its Nym stream dies, and a restart is cheap (tables are cached).
fn supervise(slot: Arc<Mutex<Option<(Child, Arc<Link>)>>>, cache: PathBuf) {
    let (mut started, mut delay) = (std::time::Instant::now(), Duration::ZERO);
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let mut guard = slot.lock().unwrap();
        let Some((child, _)) = guard.as_mut() else { return }; // shutting down
        if let Ok(Some(status)) = child.try_wait() {
            delay = restart_delay(started.elapsed(), delay);
            eprintln!("asac-desktop: proxy exited ({status}); restarting in {}s", delay.as_secs());
            drop(guard);
            std::thread::sleep(delay);
            let mut guard = slot.lock().unwrap();
            let Some(running) = guard.as_mut() else { return }; // app closed while waiting
            started = std::time::Instant::now();
            match start_proxy(&cache) {
                Ok(fresh) => *running = fresh,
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
        .invoke_handler(tauri::generate_handler![proxy])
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
                if let Some((mut child, _)) = app.state::<Proxy>().0.lock().unwrap().take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::{hex, parse_services, restart_delay, unhex};

    #[test]
    fn pipe_hex_round_trips() {
        let b: Vec<u8> = (0..=255).collect();
        assert_eq!(unhex(&hex(&b)).unwrap(), b);
        assert!(unhex("abc").is_none());
    }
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
