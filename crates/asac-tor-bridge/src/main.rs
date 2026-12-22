//! Localhost<->Tor bridge for the wasm client (ROADMAP.md Phase 4, step 4 of the split).
//!
//! A browser cannot open Tor circuits, so `asac-web` talks plain HTTP to this bridge on 127.0.0.1; the bridge
//! relays each connection through a **Tor SOCKS5 proxy** to the onion `asac-server` that serves the PIR
//! `/records` and `/answer` routes. The relay is transparent bytes in both directions, so the onion server's
//! own CORS headers reach the browser unchanged.
//!
//! Run a Tor SOCKS proxy first (the `tor` daemon on 127.0.0.1:9050, or Tor Browser on 127.0.0.1:9150), then:
//!   asac-tor-bridge <listen_port> <onion-host.onion> [onion_port=80] [tor_socks=127.0.0.1:9050]
//! and point the wasm client's endpoint at http://127.0.0.1:<listen_port>.
//!
//! Callers: like asac-nym's proxy, only the desktop app's page and the origins in `ASAC_ALLOWED_ORIGINS`
//! (comma-separated) may use the bridge from a browser; another `Origin`, or a `Host` that is not this port on
//! 127.0.0.1/localhost (DNS rebinding), gets 403 before anything reaches Tor. The server answers one request per
//! connection (`Connection: close`), so checking each connection's request head covers every request.
//! shortcut: no auth beyond that, and no HTTP parsing past the head; fine for a single-user localhost bridge. The live
//! onion leg needs a running Tor and an onion server exposing the PIR routes - not exercised by the tests here,
//! which cover the SOCKS5 client and the relay against a local fake proxy.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

/// Open browser connections relayed at once; more are dropped.
const MAX_CONNS: usize = 64;
/// Origins of the desktop app's page (Tauri v2).
const APP_ORIGINS: [&str; 3] = ["tauri://localhost", "http://tauri.localhost", "https://tauri.localhost"];

/// Whether the request `head` may be relayed: `Host` (if sent) must name 127.0.0.1 or localhost (any port: the
/// asac-nym proxy relays requests addressed to its own port), and `Origin` (if sent, i.e. a browser page) must be
/// allowed. A DNS-rebinding page always sends its own host name, so it is refused. Same rule as asac-nym's `caller`.
fn may_relay(head: &str, allowed: &[String]) -> bool {
    head.split("\r\n").skip(1).filter_map(|l| l.split_once(':')).all(|(k, v)| {
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("host") {
            let name = v.rsplit_once(':').map_or(v, |(h, _)| h).to_ascii_lowercase();
            name == "127.0.0.1" || name == "localhost"
        } else if k.eq_ignore_ascii_case("origin") {
            allowed.iter().any(|a| a == v)
        } else {
            true
        }
    })
}

/// Read the request head (up to the blank line); `None` if the connection closes first or it exceeds 16 KiB.
fn read_head(conn: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = conn.read(&mut chunk).ok()?;
        if n == 0 || buf.len() > 16 * 1024 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(buf)
}

/// Perform a SOCKS5 no-auth CONNECT to `host:port` over an already-open proxy stream (RFC 1928).
fn socks5_connect(proxy: &mut TcpStream, host: &str, port: u16) -> io::Result<()> {
    // greeting: VER=5, one method, 0x00 = no auth
    proxy.write_all(&[0x05, 0x01, 0x00])?;
    let mut sel = [0u8; 2];
    proxy.read_exact(&mut sel)?;
    if sel != [0x05, 0x00] {
        return Err(io::Error::other("socks5: no-auth not accepted"));
    }
    // CONNECT request with a domain name (ATYP=3): the proxy resolves it (Tor resolves .onion itself)
    proxy.write_all(&connect_request(host, port))?;
    // reply: VER REP RSV ATYP ...; REP 0x00 = success. Read and discard the bound address + port.
    let mut head = [0u8; 4];
    proxy.read_exact(&mut head)?;
    if head[1] != 0x00 {
        return Err(io::Error::other(format!("socks5 connect failed: rep={}", head[1])));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            proxy.read_exact(&mut l)?;
            l[0] as usize
        }
        other => return Err(io::Error::other(format!("socks5: bad atyp {other}"))),
    };
    let mut discard = vec![0u8; addr_len + 2]; // bound addr + port
    proxy.read_exact(&mut discard)?;
    Ok(())
}

/// Encode the SOCKS5 CONNECT request for a domain target.
fn connect_request(host: &str, port: u16) -> Vec<u8> {
    let h = host.as_bytes();
    let mut r = vec![0x05, 0x01, 0x00, 0x03, h.len() as u8];
    r.extend_from_slice(h);
    r.extend_from_slice(&port.to_be_bytes());
    r
}

/// Copy bytes from `from` to `to` until EOF, then half-close `to` so the other side sees the end.
fn pipe(mut from: TcpStream, mut to: TcpStream) {
    let mut buf = [0u8; 8192];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// Bridge one browser connection: check the caller, open the proxy, CONNECT to the onion, then relay both
/// directions (the head already read goes first).
fn handle(mut browser: TcpStream, socks: &str, onion_host: &str, onion_port: u16, allowed: &[String]) -> io::Result<()> {
    browser.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    let Some(head) = read_head(&mut browser) else { return Ok(()) };
    if !may_relay(&String::from_utf8_lossy(&head), allowed) {
        return browser.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    browser.set_read_timeout(None)?;
    let mut proxy = TcpStream::connect(socks.to_socket_addrs()?.next().ok_or_else(|| {
        io::Error::other("bad socks addr")
    })?)?;
    socks5_connect(&mut proxy, onion_host, onion_port)?;
    proxy.write_all(&head)?;
    let (b2, p2) = (browser.try_clone()?, proxy.try_clone()?);
    let up = thread::spawn(move || pipe(b2, p2)); // browser -> onion
    pipe(proxy, browser); // onion -> browser
    let _ = up.join();
    Ok(())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|s| s.parse().ok()).unwrap_or(8098);
    let onion_host = args.next().unwrap_or_else(|| {
        eprintln!("usage: asac-tor-bridge <listen_port> <onion-host.onion> [onion_port=80] [tor_socks=127.0.0.1:9050]");
        std::process::exit(2);
    });
    let onion_port: u16 = args.next().and_then(|s| s.parse().ok()).unwrap_or(80);
    let socks = args.next().unwrap_or_else(|| "127.0.0.1:9050".to_string());

    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind 127.0.0.1");
    eprintln!("asac-tor-bridge: 127.0.0.1:{port} -> [{socks}] -> {onion_host}:{onion_port}");
    let allowed: Arc<Vec<String>> = Arc::new(
        APP_ORIGINS
            .iter()
            .map(|o| o.to_string())
            .chain(std::env::var("ASAC_ALLOWED_ORIGINS").unwrap_or_default().split(',').map(|o| o.trim().to_string()))
            .filter(|o| !o.is_empty())
            .collect(),
    );
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (socks, onion_host, allowed, active) = (socks.clone(), onion_host.clone(), allowed.clone(), active.clone());
        thread::spawn(move || {
            if let Err(e) = handle(stream, &socks, &onion_host, onion_port, &allowed) {
                eprintln!("bridge: {}", e.kind()); // the kind only
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_app_and_listed_pages_may_relay() {
        let allowed: Vec<String> = APP_ORIGINS.iter().map(|o| o.to_string()).collect();
        let ok = |h: &str| may_relay(h, &allowed);
        assert!(ok("GET /records HTTP/1.1\r\nHost: 127.0.0.1:8098\r\n\r\n"), "local tool");
        assert!(ok("GET /records HTTP/1.1\r\nHost: localhost:8098\r\nOrigin: tauri://localhost\r\n\r\n"));
        assert!(ok("GET /records HTTP/1.1\r\nHost: 127.0.0.1:8099\r\n\r\n"), "relayed by the asac-nym proxy");
        assert!(!ok("GET /records HTTP/1.1\r\nHost: 127.0.0.1:8098\r\nOrigin: https://ads.example\r\n\r\n"));
        assert!(!ok("GET /records HTTP/1.1\r\nHost: evil.example:8098\r\n\r\n"), "DNS rebinding");
    }

    #[test]
    fn connect_request_encodes_domain_and_port() {
        // VER CMD RSV ATYP LEN "ab.onion" PORT(80 = 0x0050)
        let r = connect_request("ab.onion", 80);
        assert_eq!(&r[..5], &[0x05, 0x01, 0x00, 0x03, 8]);
        assert_eq!(&r[5..13], b"ab.onion");
        assert_eq!(&r[13..], &[0x00, 0x50]);
    }

    // Full path: socks5_connect (real client code) talks to a fake SOCKS5 proxy that relays to a target which
    // returns a fixed HTTP response. Verifies the handshake, CONNECT, reply parsing, and byte relay end to end.
    #[test]
    fn relays_through_fake_socks_to_target() {
        // target returns a canned HTTP response then closes
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let taddr = target.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = target.accept() {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
                let _ = s.shutdown(Shutdown::Both);
            }
        });

        // fake SOCKS5 proxy: accept no-auth, accept CONNECT (ignore requested host), relay to `taddr`
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let paddr = proxy.local_addr().unwrap();
        thread::spawn(move || {
            let (mut c, _) = proxy.accept().unwrap();
            let mut g = [0u8; 2];
            c.read_exact(&mut g).unwrap();
            let mut methods = vec![0u8; g[1] as usize];
            c.read_exact(&mut methods).unwrap();
            c.write_all(&[0x05, 0x00]).unwrap();
            let mut head = [0u8; 4];
            c.read_exact(&mut head).unwrap();
            let alen = match head[3] {
                0x01 => 4,
                0x04 => 16,
                0x03 => {
                    let mut l = [0u8; 1];
                    c.read_exact(&mut l).unwrap();
                    l[0] as usize
                }
                _ => 0,
            };
            let mut discard = vec![0u8; alen + 2];
            c.read_exact(&mut discard).unwrap();
            c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();
            let up = TcpStream::connect(taddr).unwrap();
            let (c2, up2) = (c.try_clone().unwrap(), up.try_clone().unwrap());
            let t = thread::spawn(move || pipe(c2, up2));
            pipe(up, c);
            let _ = t.join();
        });

        // client side: open the proxy, SOCKS-CONNECT to an onion name, send a request, read the relayed reply
        let mut s = TcpStream::connect(paddr).unwrap();
        socks5_connect(&mut s, "example.onion", 80).unwrap();
        s.write_all(b"GET /records HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("200 OK") && text.ends_with("hi"), "got: {text:?}");
    }
}
