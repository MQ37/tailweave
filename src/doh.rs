//! Bridge from plain DNS (as spoken by the namespace dnsmasq) to the
//! tailnet's HTTP DNS resolvers (`http://<tailnet peer>:<port>/<path>`, RFC
//! 8484 POST), as native Tailscale's resolver does for such split routes.
//!
//! The bridge listens only on loopback inside one profile's network
//! namespace. Its upstreams are admitted overlay addresses, which that
//! namespace can only reach through its tailnet interface (the namespace
//! firewall drops overlay destinations on the uplink), so a missing route
//! fails closed instead of leaking. It runs as broker threads: nothing
//! survives the broker process.

use crate::Result;
use std::{
    fs::File,
    io::{ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Distinct HTTP resolvers bridged per profile.
pub const MAX_RESOLVERS: usize = 32;
/// Concurrent upstream exchanges per profile.
const MAX_INFLIGHT: usize = 64;
/// Largest UDP answer returned without truncation (dnsmasq's default EDNS
/// size); larger answers are retried by dnsmasq over TCP.
const UDP_MAX: usize = 1232;
const HTTP_LIMIT: usize = 70_000;
const EXCHANGE: Duration = Duration::from_secs(5);

/// One admitted HTTP resolver.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HttpResolver {
    pub addr: SocketAddr,
    /// Host header (authority exactly as admitted).
    pub host: String,
    pub path: String,
}

/// Parse `http://IP[:port]/path` with a literal IP. Returns None for any
/// other form (HTTPS, hostnames, credentials, query, fragment).
pub fn parse_http_resolver(url: &str) -> Option<HttpResolver> {
    let rest = url.strip_prefix("http://")?;
    let slash = rest.find('/')?;
    let (authority, path) = rest.split_at(slash);
    if authority.is_empty()
        || authority.contains('@')
        || path.len() > 256
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/%".contains(&b))
    {
        return None;
    }
    let addr = if let Ok(addr) = authority.parse::<SocketAddr>() {
        addr
    } else {
        let bare = authority
            .strip_prefix('[')
            .and_then(|a| a.strip_suffix(']'))
            .unwrap_or(authority);
        let ip: IpAddr = bare.parse().ok()?;
        if ip.is_ipv6() && !authority.starts_with('[') {
            return None;
        }
        SocketAddr::new(ip, 80)
    };
    if addr.port() == 0 {
        return None;
    }
    Some(HttpResolver {
        addr,
        host: authority.to_string(),
        path: path.to_string(),
    })
}

/// End of the first question section, or None for a malformed message.
fn question_end(msg: &[u8]) -> Option<usize> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return None;
    }
    let mut i = 12;
    loop {
        let len = *msg.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        i += 1 + len;
    }
    (i + 4 <= msg.len()).then_some(i + 4)
}

/// Reply carrying only the query's question: SERVFAIL, or a truncated
/// (TC) NOERROR telling the client to retry over TCP.
fn header_only(query: &[u8], truncated: bool) -> Option<Vec<u8>> {
    let end = question_end(query)?;
    let mut reply = query[..end].to_vec();
    reply[2] = 0x80 | (query[2] & 0x79) | if truncated { 0x02 } else { 0 };
    reply[3] = 0x80 | if truncated { 0 } else { 2 };
    reply[6..12].fill(0);
    Some(reply)
}

/// Body of a successful DoH HTTP/1.x response (Content-Length, chunked or
/// close-delimited), or None.
fn http_body(raw: &[u8]) -> Option<Vec<u8>> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next()?;
    let mut parts = status.split(' ');
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) || parts.next() != Some("200") {
        return None;
    }
    let (mut length, mut chunked, mut typed) = (None, false, false);
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => length = Some(value.parse::<usize>().ok()?),
            "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
            "content-type" => {
                typed = value
                    .split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/dns-message"))
            }
            _ => {}
        }
    }
    if !typed {
        return None;
    }
    if chunked {
        let (mut out, mut rest) = (Vec::new(), body);
        loop {
            let line = rest.windows(2).position(|w| w == b"\r\n")?;
            let size = std::str::from_utf8(&rest[..line]).ok()?;
            let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            rest = &rest[line + 2..];
            if size == 0 {
                return Some(out);
            }
            // Bounded before any arithmetic: a hostile size cannot overflow.
            if size > HTTP_LIMIT || out.len() + size > HTTP_LIMIT || rest.len() < size + 2 {
                return None;
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
    }
    match length {
        Some(n) => (body.len() >= n).then(|| body[..n].to_vec()),
        None => Some(body.to_vec()),
    }
}

/// One DNS exchange over HTTP. Always returns a reply for the client:
/// the upstream answer (ID restored), or SERVFAIL.
pub fn exchange(r: &HttpResolver, query: &[u8]) -> Option<Vec<u8>> {
    question_end(query)?;
    let answer = (|| -> Option<Vec<u8>> {
        let deadline = Instant::now() + EXCHANGE;
        let mut stream = TcpStream::connect_timeout(&r.addr, Duration::from_secs(3)).ok()?;
        stream.set_write_timeout(Some(EXCHANGE)).ok()?;
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: tailweave\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            r.path,
            r.host,
            query.len()
        )
        .into_bytes();
        request.extend_from_slice(query);
        stream.write_all(&request).ok()?;
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        // Framing is decided once from the headers; the body is then only
        // checked for completeness when it is delimited (length/chunked).
        let mut delimited: Option<bool> = None;
        loop {
            let left = deadline.checked_duration_since(Instant::now())?;
            stream.set_read_timeout(Some(left)).ok()?;
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > HTTP_LIMIT {
                        return None;
                    }
                    if delimited.is_none() {
                        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
                            delimited = Some(head.lines().skip(1).any(|l| {
                                l.starts_with("content-length:")
                                    || (l.starts_with("transfer-encoding:")
                                        && l.contains("chunked"))
                            }));
                        }
                    }
                    if delimited == Some(true) && http_body(&raw).is_some() {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        let mut body = http_body(&raw)?;
        if body.len() < 12 || body.len() > 65_535 || body[2] & 0x80 == 0 {
            return None;
        }
        body[..2].copy_from_slice(&query[..2]);
        Some(body)
    })();
    answer.or_else(|| header_only(query, false))
}

/// One in-flight exchange slot, released even if the worker panics.
struct Slot(Arc<AtomicUsize>);
impl Slot {
    fn take(counter: &Arc<AtomicUsize>) -> Option<Slot> {
        if counter.fetch_add(1, Ordering::SeqCst) >= MAX_INFLIGHT {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(counter.clone()))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
/// Running bridge for one profile; dropping it stops every thread.
pub struct Bridge {
    pub resolvers: Vec<HttpResolver>,
    /// Local listener (127.0.0.1:port in the namespace) per resolver.
    pub listeners: Vec<SocketAddr>,
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl Bridge {
    /// Every listener thread still running (none died on a panic).
    pub fn healthy(&self) -> bool {
        self.handles.iter().all(|h| !h.is_finished())
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Start listeners inside the namespace mounted at `netns`, which must be
/// the owned namespace (`device`/`inode` from the root journal).
pub fn start(netns: &str, device: u64, inode: u64, resolvers: Vec<HttpResolver>) -> Result<Bridge> {
    if resolvers.is_empty() || resolvers.len() > MAX_RESOLVERS {
        return Err("HTTP DNS resolver count outside bridge limits".into());
    }
    let file = File::open(netns).map_err(|e| e.to_string())?;
    let m = file.metadata().map_err(|e| e.to_string())?;
    if m.dev() != device || m.ino() != inode {
        return Err("namespace generation mismatch; HTTP DNS bridge refused".into());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let thread_resolvers = resolvers.clone();
    let thread_stop = stop.clone();
    // Threads inherit the creating thread's network namespace: enter it in
    // a dedicated thread, bind, and start the serving threads from there.
    let entry = thread::spawn(move || {
        let started = (|| -> Result<(Vec<SocketAddr>, Vec<JoinHandle<()>>)> {
            if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err("could not enter the profile namespace".into());
            }
            let (mut listeners, mut handles) = (Vec::new(), Vec::new());
            for resolver in thread_resolvers {
                let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
                let udp = UdpSocket::bind(local).map_err(|e| e.to_string())?;
                let port = udp.local_addr().map_err(|e| e.to_string())?.port();
                let tcp = TcpListener::bind(SocketAddr::new(local.ip(), port))
                    .map_err(|e| e.to_string())?;
                listeners.push(SocketAddr::new(local.ip(), port));
                let resolver = Arc::new(resolver);
                // Per resolver, so a slow one cannot starve the others.
                let inflight = Arc::new(AtomicUsize::new(0));
                let (s, n, r) = (thread_stop.clone(), inflight.clone(), resolver.clone());
                handles.push(thread::spawn(move || serve_udp(udp, r, s, n)));
                let (s, n) = (thread_stop.clone(), inflight.clone());
                handles.push(thread::spawn(move || serve_tcp(tcp, resolver, s, n)));
            }
            Ok((listeners, handles))
        })();
        let _ = tx.send(started);
    });
    let Ok(started) = rx.recv_timeout(Duration::from_secs(5)) else {
        // Threads that start later must exit on their own.
        stop.store(true, Ordering::SeqCst);
        return Err("HTTP DNS bridge did not start".into());
    };
    let _ = entry.join();
    match started {
        Ok((listeners, handles)) => Ok(Bridge {
            resolvers,
            listeners,
            stop,
            handles,
        }),
        Err(e) => {
            stop.store(true, Ordering::SeqCst);
            Err(e)
        }
    }
}

fn serve_udp(
    socket: UdpSocket,
    resolver: Arc<HttpResolver>,
    stop: Arc<AtomicBool>,
    inflight: Arc<AtomicUsize>,
) {
    let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        let Ok((n, peer)) = socket.recv_from(&mut buf) else {
            continue;
        };
        // Only the namespace-local resolver speaks to the bridge.
        if !peer.ip().is_loopback() {
            continue;
        }
        let Some(slot) = Slot::take(&inflight) else {
            continue;
        };
        let Ok(reply_socket) = socket.try_clone() else {
            continue;
        };
        let (query, r) = (buf[..n].to_vec(), resolver.clone());
        // A failed spawn drops the query (and its slot); the listener lives on.
        let _ = thread::Builder::new().spawn(move || {
            if let Some(mut reply) = exchange(&r, &query) {
                if reply.len() > UDP_MAX {
                    reply = header_only(&query, true).unwrap_or_default();
                }
                let _ = reply_socket.send_to(&reply, peer);
            }
            drop(slot);
        });
    }
}

fn serve_tcp(
    listener: TcpListener,
    resolver: Arc<HttpResolver>,
    stop: Arc<AtomicBool>,
    inflight: Arc<AtomicUsize>,
) {
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    while !stop.load(Ordering::SeqCst) {
        let Ok((mut stream, peer)) = listener.accept() else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Some(slot) = Slot::take(&inflight) else {
            continue;
        };
        let (r, s) = (resolver.clone(), stop.clone());
        let _ = thread::Builder::new().spawn(move || {
            let _slot = slot;
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(EXCHANGE));
            while !s.load(Ordering::SeqCst) {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).is_err() {
                    break;
                }
                let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                if stream.read_exact(&mut query).is_err() {
                    break;
                }
                let Some(reply) = exchange(&r, &query) else {
                    break;
                };
                let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&reply);
                if stream.write_all(&framed).is_err() {
                    break;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        for label in ["host", "corp", "example", "test"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        // EDNS OPT record (additional section).
        q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        q
    }

    #[test]
    fn admits_only_literal_http_urls() {
        let r = parse_http_resolver("http://100.64.0.77:45604/dns-query").unwrap();
        assert_eq!(r.addr, "100.64.0.77:45604".parse().unwrap());
        assert_eq!(
            (r.host.as_str(), r.path.as_str()),
            ("100.64.0.77:45604", "/dns-query")
        );
        assert_eq!(
            parse_http_resolver("http://100.64.0.7/q")
                .unwrap()
                .addr
                .port(),
            80
        );
        let v6 = parse_http_resolver("http://[fd7a:115c:a1e0::7]:8080/dns-query").unwrap();
        assert_eq!(v6.host, "[fd7a:115c:a1e0::7]:8080");
        assert!(parse_http_resolver("http://[fd7a:115c:a1e0::7]/x").is_some());
        for bad in [
            "https://100.64.0.7/dns-query",
            "http://dns.example.test/dns-query",
            "http://user@100.64.0.7/dns-query",
            "http://100.64.0.7/dns-query?dns=x",
            "http://100.64.0.7/dns-query#x",
            "http://100.64.0.7:0/dns-query",
            "http://100.64.0.7",
            "http://fd7a:115c:a1e0::7/x",
            "http:///x",
            "http://100.64.0.7/a b",
            "tls://100.64.0.7",
        ] {
            assert!(parse_http_resolver(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn parses_http_dns_bodies() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\nabcEXTRA";
        assert_eq!(http_body(ok).unwrap(), b"abc");
        let chunked = b"HTTP/1.1 200 OK\r\ncontent-type: application/dns-message; x=1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n";
        assert_eq!(http_body(chunked).unwrap(), b"abc");
        let closed = b"HTTP/1.0 200 OK\r\nContent-Type: application/dns-message\r\n\r\nabc";
        assert_eq!(http_body(closed).unwrap(), b"abc");
        for bad in [
            &b"HTTP/1.1 400 Bad\r\nContent-Type: application/dns-message\r\n\r\nabc"[..],
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 9\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
            b"garbage",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nab",
        ] {
            assert!(http_body(bad).is_none());
        }
    }

    #[test]
    fn failure_and_truncation_replies_keep_the_question() {
        let q = query();
        let fail = header_only(&q, false).unwrap();
        assert_eq!(&fail[..2], &q[..2]);
        assert_eq!((fail[2] & 0x80, fail[3] & 0x0f), (0x80, 2));
        assert_eq!(&fail[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(fail.len(), question_end(&q).unwrap());
        let tc = header_only(&q, true).unwrap();
        assert_eq!((tc[2] & 0x02, tc[3] & 0x0f), (0x02, 0));
        assert!(header_only(&q[..14], false).is_none());
        let mut compressed = q.clone();
        compressed[12] = 0xc0;
        assert!(question_end(&compressed).is_none());
    }

    #[test]
    fn unreachable_upstream_answers_servfail() {
        // A closed local port: the exchange fails fast and the client still
        // receives an answer for its question.
        let unused = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = unused.local_addr().unwrap();
        drop(unused);
        let r = HttpResolver {
            addr,
            host: addr.to_string(),
            path: "/dns-query".into(),
        };
        let reply = exchange(&r, &query()).unwrap();
        assert_eq!(reply[3] & 0x0f, 2);
        assert!(exchange(&r, b"short").is_none());
    }
}
