//! Length-prefixed JSON framing and peer credentials for the broker socket.
use crate::{err, Result};
use std::{
    io::{Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};
const RESPONSE_MAX: usize = 2 * 1024 * 1024;
pub(crate) fn peer(stream: &UnixStream) -> Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err("peer credentials unavailable".into());
    }
    Ok(cred.uid)
}
fn read_exact_deadline(stream: &mut UnixStream, buf: &mut [u8], deadline: Instant) -> Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or("IPC request deadline exceeded")?;
        stream.set_read_timeout(Some(left)).map_err(err)?;
        let n = stream.read(&mut buf[offset..]).map_err(err)?;
        if n == 0 {
            return Err("truncated IPC frame".into());
        }
        offset += n;
    }
    Ok(())
}
pub(crate) fn receive(stream: &mut UnixStream, max: usize) -> Result<Vec<u8>> {
    receive_with_timeout(stream, max, Duration::from_secs(1))
}
pub(crate) fn receive_with_timeout(
    stream: &mut UnixStream,
    max: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut header = [0; 4];
    read_exact_deadline(stream, &mut header, deadline)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > max {
        return Err("IPC frame exceeds bounds".into());
    }
    let mut bytes = vec![0; len];
    read_exact_deadline(stream, &mut bytes, deadline)?;
    Ok(bytes)
}
pub(crate) fn send(stream: &mut UnixStream, value: &serde_json::Value) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(err)?;
    if bytes.len() > RESPONSE_MAX {
        return Err("response exceeds bounds".into());
    }
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .map_err(err)?;
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .map_err(err)?;
    stream.write_all(&bytes).map_err(err)
}
