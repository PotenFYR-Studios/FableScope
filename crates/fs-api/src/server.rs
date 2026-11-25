use crate::config::{MAX_BODY_BYTES, MAX_HEADER_BYTES};
use crate::error::{ApiError, Result};
use crate::router::ApiRouter;
use crate::{ApiConfig, ApiResponse, Service};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Handle for a background std-only HTTP/1.1 listener.
pub struct ServerHandle {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::SeqCst)
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Starts the management API on a background thread using only std networking.
pub fn start_server<S: Service + 'static>(
    config: ApiConfig,
    service: Arc<S>,
) -> Result<ServerHandle> {
    config.validate()?;
    let addr = config
        .bind
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| ApiError::Config("could not resolve bind address".into()))?;
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let local_addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let shared_config = Arc::new(config);

    let worker = thread::spawn(move || {
        while !worker_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let config = Arc::clone(&shared_config);
                    let service = Arc::clone(&service);
                    thread::spawn(move || {
                        if let Err(error) = handle_connection(stream, &config, service.as_ref()) {
                            eprintln!("fs-api connection error: {error}");
                        }
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Ok(ServerHandle {
        addr: local_addr,
        stop,
        worker: Some(worker),
    })
}

/// Runs the server on the current thread until the process exits.
pub fn serve<S: Service + 'static>(config: ApiConfig, service: Arc<S>) -> Result<()> {
    let handle = start_server(config, service)?;
    while handle.is_running() {
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    config: &ApiConfig,
    service: &dyn Service,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;

    let raw = read_head(&mut stream)?;
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| ApiError::BadRequest("missing header terminator".into()))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method.is_empty()
        || path.is_empty()
        || parts.next().is_some()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        write_response(
            &mut stream,
            &ApiResponse::error(400, "bad_request", "malformed request line"),
        )?;
        return Ok(());
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            write_response(
                &mut stream,
                &ApiResponse::error(400, "bad_request", "malformed header"),
            )?;
            return Ok(());
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }

    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        write_response(
            &mut stream,
            &ApiResponse::from_api_error(&ApiError::PayloadTooLarge),
        )?;
        return Ok(());
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        stream.read_exact(&mut body)?;
    }

    let auth = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.clone());
    let response = ApiRouter::new(service, config).handle_request(
        method,
        path,
        &headers,
        &body,
        auth.as_deref(),
    );
    write_response(&mut stream, &response)
}

fn read_head(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(ApiError::BadRequest("request head too large".into()));
        }
        let read = stream.read(&mut byte)?;
        if read == 0 {
            return Err(ApiError::BadRequest("unexpected end of request".into()));
        }
        raw.push(byte[0]);
    }
    Ok(raw)
}

fn write_response(stream: &mut TcpStream, response: &ApiResponse) -> Result<()> {
    let reason = reason_phrase(response.status);
    write!(stream, "HTTP/1.1 {} {}\r\n", response.status, reason)?;
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("connection") {
            continue;
        }
        write!(stream, "{}: {}\r\n", name, value)?;
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.body.len()
    )?;
    stream.write_all(response.body.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}
