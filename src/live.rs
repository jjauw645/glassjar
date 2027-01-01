//! A single local dashboard session. Only the private launcher carries the credential.
use crate::{retention, store, web};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn reject() -> io::Error {
    io::Error::other("Request refused")
}

fn action(dir: &Path, child: &mut Option<Child>, request: Value) -> io::Result<Value> {
    if let Some(process) = child {
        if process.try_wait()?.is_some() {
            *child = None;
        }
    }
    match request["action"].as_str().ok_or_else(reject)? {
        "state" => (),
        "retention" => retention::save(dir, &request["days"])?,
        "clear" if request["confirm"] == "clear history" => {
            retention::clear(dir, request["revision"].as_str().ok_or_else(reject)?)?;
        }
        op @ ("add" | "remove" | "pause" | "resume") => {
            store::update(dir, op, request["path"].as_str().ok_or_else(reject)?)?;
        }
        "start" if child.is_none() && !store::active(dir)? => {
            if store::selected(dir)?.is_empty() {
                return Err(io::Error::other("Select an executable first"));
            }
            let process = Command::new("/proc/self/exe").arg("watch-session")
                .stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
            *child = Some(process);
        }
        "stop" => {
            let process = child.as_mut().ok_or_else(reject)?;
            drop(process.stdin.take());
            process.wait()?;
            *child = None;
        }
        _ => return Err(reject()),
    }
    let (selected, paused) = store::selection(dir)?;
    // Avoid retransmitting the entire log on idle polls. Use a string for 64-bit fields.
    let revision = match dir.join("events.log").symlink_metadata() {
        Ok(info) => format!("{:?}", crate::stamp(&info)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => "empty".into(),
        Err(e) => return Err(e),
    };
    let mut data = json!({"selected":selected, "paused":paused, "revision":revision,
                          "days":retention::days(dir)?, "running":store::active(dir)?, "owned":child.is_some()});
    if request["revision"] != revision {
        let (log, truncated) = web::log_tail(dir)?;
        data["log"] = json!(log);
        data["truncated"] = json!(truncated);
    }
    Ok(data)
}

// Accept one bounded request per connection. No pipelining, uploads or proxying.
fn request(stream: &TcpStream, host: &str, secret: &str) -> io::Result<Option<Value>> {
    let mut reader = BufReader::new(stream).take(16384);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let page = match line.as_str() {
        "GET / HTTP/1.1\r\n" => true,
        "POST /api HTTP/1.1\r\n" => false,
        _ => return Err(reject()),
    };
    let mut headers = HashMap::new();
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        if line == "\r\n" { break; }
        let (name, value) = line.strip_suffix("\r\n").and_then(|s| s.split_once(':'))
            .ok_or_else(reject)?;
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || headers.insert(name.to_ascii_lowercase(), value.trim().to_owned()).is_some() {
            return Err(reject());
        }
    }
    let get = |name: &str| headers.get(name).map(String::as_str).unwrap_or("");
    if get("host") != host || headers.contains_key("transfer-encoding") {
        return Err(reject());
    }
    if page { return Ok(None); }
    if get("origin") != format!("http://{host}") || get("content-type") != "application/json"
        || get("x-glassjar") != secret {
        return Err(reject());
    }
    let length: usize = get("content-length").parse().map_err(|_| reject())?;
    if length > 8192 { return Err(reject()); }
    let mut bytes = vec![0; length];
    reader.into_inner().read_exact(&mut bytes)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn reply(mut stream: &TcpStream, status: &str, mime: &str, body: &str) -> io::Result<()> {
    let response = format!("HTTP/1.1 {status}\r\nContent-Type: {mime}; charset=utf-8\r\n\
        Cache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\
        Content-Security-Policy: frame-ancestors 'none'\r\nReferrer-Policy: no-referrer\r\n\
        Content-Length: {}\r\n\r\n{body}", body.len());
    stream.write_all(response.as_bytes())?;
    stream.shutdown(Shutdown::Write)?;
    if status.starts_with('4') {
        // Drain a rejected upload so closing with unread data cannot reset the response.
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        let _ = io::copy(&mut stream.take(24576), &mut io::sink());
    }
    Ok(())
}

pub fn serve(open: bool) -> io::Result<()> {
    let dir = store::dir()?;
    retention::maintain(&dir)?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let host = listener.local_addr()?.to_string();
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let secret: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let file = dir.join("live.html");
    let launcher = format!("<!doctype html><meta name=referrer content=no-referrer>\
        <script>location.replace('http://{host}/#{secret}')</script>");
    store::write(&dir, &file, launcher.as_bytes())?;
    println!("Open locally: {}\nCtrl+C closes this dashboard and its watcher.", file.display());
    if open {
        let mut opener = Command::new("/usr/bin/xdg-open").arg(file).spawn()?;
        std::thread::spawn(move || { let _ = opener.wait(); });
    }
    let page = web::TEMPLATE.replace("connect-src 'none'", "connect-src 'self'");
    let mut child = None;
    for stream in listener.incoming() {
        let stream = stream?;
        let timeout = Some(Duration::from_secs(2));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        let result = match request(&stream, &host, &secret) {
            Ok(None) => reply(&stream, "200 OK", "text/html", &page),
            Ok(Some(body)) => match action(&dir, &mut child, body) {
                Ok(data) => reply(&stream, "200 OK", "application/json", &data.to_string()),
                Err(e) => reply(&stream, "400 Bad Request", "text/plain", &e.to_string()),
            },
            Err(_) => reply(&stream, "403 Forbidden", "text/plain", "Request refused"),
        };
        // A closed browser tab must not shut down monitoring.
        if result.is_err() { continue; }
    }
    Ok(())
}
