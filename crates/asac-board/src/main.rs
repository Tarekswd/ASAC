//! `asac-board` CLI. Subcommands:
//!   keygen                              -> print a new (secret, public) key hex pair
//!   sign <sk_hex> <handle> <title> <body>  -> print a signed post as one JSON line (POST it to /submit)
//!   serve <port> <dir>                  -> HTTP: POST /submit (queue a post), GET / (published, crawlable)
//!   pending <dir>                       -> operator: list the pre-moderation queue
//!   approve <dir> <id>                  -> operator: publish a pending post by id
//!
//! Posting and reading go over HTTP (served over an onion in deployment); moderation (pending/approve) is
//! local CLI only, so approval can't be driven remotely. shortcut: minimal HTTP/1.1 reader that assumes our
//! own well-formed clients, mirroring asac-pir-httpd.

use asac_board::{new_keypair, render_html, screen, sign, signing_key_from_hex, text_filter, Post, Store, TextOnly};
use asac_safety::{ContentFilter, Verdict};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BODY: usize = 32 << 10; // 32 KiB cap on a submitted post (untrusted)

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let (sk, pk) = new_keypair();
            println!("secret {sk}");
            println!("public {pk}");
        }
        Some("sign") if args.len() >= 5 => {
            let Some(sk) = signing_key_from_hex(&args[1]) else {
                eprintln!("bad secret key hex");
                std::process::exit(2);
            };
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let post = sign(&sk, &args[2], now, &args[3], &args[4]);
            println!("{}", serde_json::to_string(&post).unwrap());
        }
        Some("pending") if args.len() >= 2 => {
            let store = Store::open(&args[1]).expect("open store");
            for p in store.pending() {
                println!("{}  {} ({})  {}", p.id(), p.handle, p.fp(), p.title);
            }
        }
        Some("approve") if args.len() >= 3 => {
            let store = Store::open(&args[1]).expect("open store");
            match store.approve(&args[2]) {
                Ok(true) => println!("published {}", args[2]),
                Ok(false) => eprintln!("no pending post with id {}", args[2]),
                Err(e) => eprintln!("error: {e}"),
            }
        }
        Some("serve") if args.len() >= 3 => {
            let port: u16 = args[1].parse().expect("port");
            serve(port, args[2].clone());
        }
        _ => {
            eprintln!(
                "usage:\n  asac-board keygen\n  asac-board sign <sk_hex> <handle> <title> <body>\n  \
                 asac-board serve <port> <dir>\n  asac-board pending <dir>\n  asac-board approve <dir> <id>"
            );
            std::process::exit(2);
        }
    }
}

fn serve(port: u16, dir: String) {
    let store = Store::open(&dir).expect("open store");
    // Second gate before the queue: a text content filter (fail-closed) from <dir>/blocklist.txt if present.
    let terms = std::fs::read_to_string(format!("{dir}/blocklist.txt")).unwrap_or_default();
    let filter = text_filter(&terms);
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind 127.0.0.1");
    eprintln!("asac-board on http://127.0.0.1:{port}  (POST /submit, GET /)  store={dir}");
    for stream in listener.incoming().flatten() {
        handle(stream, &store, &filter);
    }
}

fn handle(mut stream: TcpStream, store: &Store, filter: &ContentFilter<TextOnly>) {
    // One request at a time: a sender that stalls must not hold the board for everyone.
    if stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).is_err() {
        return;
    }
    let Some((method, path, body)) = read_request(&mut stream) else { return };
    match (method.as_str(), path.as_str()) {
        ("OPTIONS", _) => respond(&mut stream, "204 No Content", "text/plain", b""),
        ("GET", "/") | ("GET", "/posts") => {
            let html = render_html(&store.published());
            respond(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes());
        }
        ("POST", "/submit") => match serde_json::from_slice::<Post>(&body) {
            Ok(post) => {
                if let Verdict::Block(why) = screen(filter, &post) {
                    return respond(&mut stream, "400 Bad Request", "text/plain", format!("rejected: {why}").as_bytes());
                }
                match store.submit(&post) {
                    Ok(id) => respond(&mut stream, "200 OK", "text/plain", id.as_bytes()),
                    Err(why) => respond(&mut stream, "400 Bad Request", "text/plain", why.as_bytes()),
                }
            }
            Err(_) => respond(&mut stream, "400 Bad Request", "text/plain", b"malformed post json"),
        },
        _ => respond(&mut stream, "404 Not Found", "text/plain", b"not found"),
    }
}

fn respond(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

/// Parse the request line + Content-Length. Returns (method, path, content_length).
fn parse_head(head: &str) -> Option<(String, String, usize)> {
    let mut lines = head.split("\r\n");
    let mut rl = lines.next()?.split(' ');
    let method = rl.next()?.to_string();
    let path = rl.next()?.to_string();
    let mut clen = 0usize;
    for line in lines {
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            clen = v.trim().parse().unwrap_or(0);
        }
    }
    Some((method, path, clen))
}

/// Read one HTTP request: head up to CRLFCRLF, then `Content-Length` body bytes (capped at MAX_BODY).
fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        let read = stream.read(&mut tmp).ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..read]);
        if buf.len() > MAX_BODY + 8192 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let (method, path, clen) = parse_head(&head)?;
    if clen > MAX_BODY {
        return None;
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < clen {
        let read = stream.read(&mut tmp).ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..read]);
    }
    body.truncate(clen);
    Some((method, path, body))
}
