// SPDX-License-Identifier: MIT OR Apache-2.0
//! `nettls_py.stream`: a rustls connection, over a Python socket or over bytes
//! the caller moves.
//!
//! This module exists only in Python. Rust consumers drive rustls themselves,
//! with `rustls::Stream` or `tokio-rustls`, using the configs nettls gives;
//! Python has nothing that can, so this is that piece. It has no nettls logic:
//! whom to trust is the client config's decision (`Trust`, or a pinned
//! fingerprint), and which certificate to show is the server config's (a
//! `TlsMaterial`, or a `RotatingResolver` that follows the rotation).
//!
//! The stream takes the socket over (`_socket.socket.detach`, called with the
//! socket): from then on only the stream reads, writes and closes it. The
//! socket's timeout carries over, and waiting happens without the GIL. It does
//! one thing at a time: a read that waits holds the stream, so `write`,
//! `flush` and `close` from another thread wait until that read returns, and
//! `close` does not wake it. Serve each connection from one thread.
//! `peer_fingerprint`, `peer_certificate`, `alpn_protocol` and `repr()` give
//! what the handshake settled and do not wait for a read (0.12.0). Socket and
//! TLS failures are `OSError`, as
//! Python's own `ssl` gives them, and a timeout is `TimeoutError`. A refused
//! server certificate is one of four `OSError` subclasses, after
//! `nettls::pin::classify` (0.11.0): `UntrustedPeerError`,
//! `CertificateExpiredError` (with `now` and `not_after`),
//! `CertificateNotYetValidError` (with `now` and `not_before`), Unix seconds,
//! and `HandshakeSignatureError` when the server's handshake signature does
//! not verify against the key in the certificate it showed (0.12.0). The
//! message of each gives `classify`'s text first, then rustls' own (0.12.0).
//! A handshake that `classify` names as having no TLS version, key-exchange
//! group or cipher suite in common is a plain `OSError` whose message gives
//! `classify`'s text first, then rustls' own (0.12.0).
//!
//! `TlsConnection` (0.12.0) is the same connection without a socket, for an
//! event loop: the caller moves the ciphertext (`receive`, `take_outgoing`).
//! It never waits and never calls back into Python. `nettls_py.sslcontext`
//! builds an `ssl.SSLContext` on it.
//!
//! A panic from rustls in a call that opens the peer's records, on either
//! object, is caught and raised as a plain `OSError`: the connection is failed
//! for good, and rustls is not asked to send anything more (0.12.0).

use std::collections::VecDeque;
use std::io::{self, BufRead, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nettls::rustls;
use pyo3::exceptions::{
    PyBrokenPipeError, PyConnectionResetError, PyOSError, PyTypeError, PyValueError,
};
use pyo3::prelude::*;
use pyo3::types::PyModule;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, IoState, ProtocolVersion, ServerConnection, StreamOwned};

use crate::{Bytes, bytes, err, lock};

pyo3::create_exception!(
    nettls_py.stream,
    UntrustedPeerError,
    PyOSError,
    "The server's certificate is not one the client config trusts (0.11.0)."
);
pyo3::create_exception!(
    nettls_py.stream,
    CertificateExpiredError,
    PyOSError,
    "The server's certificate is trusted but expired; `now` and `not_after` are Unix seconds (0.11.0)."
);
pyo3::create_exception!(
    nettls_py.stream,
    CertificateNotYetValidError,
    PyOSError,
    "The server's certificate is trusted but not valid yet; `now` and `not_before` are Unix seconds (0.11.0)."
);
pyo3::create_exception!(
    nettls_py.stream,
    HandshakeSignatureError,
    PyOSError,
    "The server's handshake signature does not verify against the key in the certificate it showed: the server has not shown that it holds that key (0.12.0)."
);

/// The most `read` returns in one call.
const MAX_READ: usize = 16 * 1024 * 1024;

/// The most ciphertext `TlsConnection` holds that rustls has not taken yet
/// (0.12.0).
const MAX_QUEUED: usize = 16 * 1024 * 1024;

/// The most entries of the ALPN list `TlsConnection.client` takes, the bound
/// nettls's config builders put on theirs (0.12.0).
const MAX_ALPN_ENTRIES: usize = 16;
/// The longest entry of that list, in bytes (0.12.0).
const MAX_ALPN_ENTRY_LEN: usize = 255;

/// Refuses an ALPN list for `TlsConnection.client` by the rule and with the
/// text of nettls's config builders, as `ParamsError` (0.12.0). The list goes
/// to rustls directly, past those builders, so it is checked here.
fn check_alpn(alpn: &[Vec<u8>]) -> PyResult<()> {
    if alpn.len() > MAX_ALPN_ENTRIES {
        return Err(err(nettls::TlsError::Params(format!(
            "the ALPN list has {} entries, over the bound of {MAX_ALPN_ENTRIES}",
            alpn.len()
        ))));
    }
    for (i, entry) in alpn.iter().enumerate() {
        if entry.is_empty() || entry.len() > MAX_ALPN_ENTRY_LEN {
            return Err(err(nettls::TlsError::Params(format!(
                "ALPN entry {i} is {} bytes; an entry is 1 to {MAX_ALPN_ENTRY_LEN} bytes",
                entry.len()
            ))));
        }
    }
    Ok(())
}

/// A rustls client config, from `Trust.client_config()` or
/// `pinned_client_config()`. `Stream.connect` and `TlsConnection.client`
/// take it.
#[pyclass(frozen, module = "nettls_py.stream", name = "ClientConfig")]
pub(crate) struct ClientConfig {
    inner: Arc<rustls::ClientConfig>,
}

impl ClientConfig {
    pub(crate) fn wrap(inner: Arc<rustls::ClientConfig>) -> Self {
        Self { inner }
    }
}

#[pymethods]
impl ClientConfig {
    fn __repr__(&self) -> &'static str {
        "ClientConfig"
    }
}

/// A rustls server config, from `TlsMaterial.server_config()` or
/// `RotatingResolver.server_config()`. `Stream.accept` and
/// `TlsConnection.server` take it.
#[pyclass(frozen, module = "nettls_py.stream", name = "ServerConfig")]
pub(crate) struct ServerConfig {
    inner: Arc<rustls::ServerConfig>,
}

impl ServerConfig {
    pub(crate) fn wrap(inner: Arc<rustls::ServerConfig>) -> Self {
        Self { inner }
    }
}

#[pymethods]
impl ServerConfig {
    fn __repr__(&self) -> &'static str {
        "ServerConfig"
    }
}

enum Conn {
    Client(StreamOwned<ClientConnection, TcpStream>),
    Server(StreamOwned<ServerConnection, TcpStream>),
}

/// The same code for either side.
macro_rules! both {
    ($conn:expr, $s:ident => $body:expr) => {
        match $conn {
            Conn::Client($s) => $body,
            Conn::Server($s) => $body,
        }
    };
}

impl Conn {
    fn handshake(&mut self) -> io::Result<()> {
        both!(self, s => {
            while s.conn.is_handshaking() {
                s.conn.complete_io(&mut s.sock)?;
            }
            Ok(())
        })
    }

    fn alpn_protocol(&self) -> Option<Vec<u8>> {
        both!(self, s => s.conn.alpn_protocol().map(<[u8]>::to_vec))
    }

    fn peer_certificate(&self) -> Option<Vec<u8>> {
        both!(self, s => s
            .conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|leaf| leaf.as_ref().to_vec()))
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        both!(self, s => s.read(buf))
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        both!(self, s => {
            s.write_all(data)?;
            s.flush()
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        both!(self, s => s.flush())
    }

    /// Sends `close_notify` and shuts the socket down. A peer that has already
    /// gone is the state `close` wants, not a failure.
    fn close(&mut self) -> io::Result<()> {
        let result = both!(self, s => {
            s.conn.send_close_notify();
            let mut sent = Ok(());
            while s.conn.wants_write() {
                if let Err(e) = s.conn.write_tls(&mut s.sock) {
                    sent = Err(e);
                    break;
                }
            }
            sent.and_then(|()| s.sock.shutdown(Shutdown::Both))
        });
        match result {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotConnected
                ) =>
            {
                Ok(())
            }
            other => other,
        }
    }
}

/// Takes the socket over: after this, the Python socket object is detached
/// and only the stream owns the descriptor.
///
/// The object's own type must derive from `socket.socket` and from
/// `_socket.socket`, and that is checked before the object is asked for
/// anything (0.12.0): the hand-over below is only true of a real socket. A
/// refusal names the type with its module. The timeout and the descriptor
/// come from `_socket.socket.gettimeout` and `_socket.socket.detach`, the C
/// methods, taken from that class and called with the object, so no method
/// a subclass defines is called (0.12.0).
fn take_socket(sock: &Bound<'_, PyAny>) -> PyResult<TcpStream> {
    let py = sock.py();
    let socket_type = py.import("socket")?.getattr("socket")?;
    let c_socket_type = py.import("_socket")?.getattr("socket")?;
    // The type itself, not `isinstance`, which a `__class__` property can
    // satisfy.
    let given = sock.get_type();
    if !given.is_subclass(&socket_type)? || !given.is_subclass(&c_socket_type)? {
        return Err(PyTypeError::new_err(format!(
            "expected a socket.socket, got {}",
            given.fully_qualified_name()?
        )));
    }
    // `socket.socket.detach` is Python code that calls `super().detach()`,
    // which a subclass can route to its own method; the C methods cannot be.
    let timeout: Option<f64> = c_socket_type
        .call_method1("gettimeout", (sock,))?
        .extract()?;
    let timeout = match timeout {
        None => None,
        Some(t) if t > 0.0 => Some(Duration::try_from_secs_f64(t).map_err(|e| {
            PyValueError::new_err(format!("the socket's timeout {t} cannot be used: {e}"))
        })?),
        Some(_) => {
            return Err(PyValueError::new_err(
                "the socket is non-blocking: give it a timeout, or None to wait without one",
            ));
        }
    };
    let fd: RawFd = c_socket_type.call_method1("detach", (sock,))?.extract()?;
    if fd < 0 {
        return Err(PyValueError::new_err("the socket is closed"));
    }
    // SAFETY: `_socket.socket.detach` hands the descriptor over; the socket
    // object no longer owns or closes it, so this is its only owner.
    #[allow(unsafe_code)]
    let tcp = TcpStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    tcp.set_nonblocking(false)?;
    tcp.set_read_timeout(timeout)?;
    tcp.set_write_timeout(timeout)?;
    Ok(tcp)
}

/// An I/O failure as Python's own sockets give it. The stream's socket is
/// blocking, so `WouldBlock` can only mean that its timeout ran out. A refused
/// certificate is the exception `nettls::pin::classify` names (0.11.0), and a
/// handshake signature that does not verify is `HandshakeSignatureError`
/// (0.12.0); the message of each is `classify`'s text before rustls' own
/// (0.12.0). A handshake `classify` names as having no TLS version,
/// key-exchange group or cipher suite in common is an `OSError` with
/// `classify`'s text before rustls' own (0.12.0).
fn io_err(e: io::Error) -> PyErr {
    use nettls::pin::Rejection;
    if e.kind() == io::ErrorKind::WouldBlock {
        return PyErr::from(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
    }
    let msg = e.to_string();
    let rejection = nettls::pin::classify(&e);
    let (err, times) = match rejection {
        Rejection::Untrusted => (
            UntrustedPeerError::new_err(format!("{rejection} ({msg})")),
            None,
        ),
        Rejection::Expired { now, not_after } => (
            CertificateExpiredError::new_err(format!("{rejection} ({msg})")),
            Some((now, "not_after", not_after)),
        ),
        Rejection::NotYetValid { now, not_before } => (
            CertificateNotYetValidError::new_err(format!("{rejection} ({msg})")),
            Some((now, "not_before", not_before)),
        ),
        Rejection::BadHandshakeSignature => {
            return HandshakeSignatureError::new_err(format!("{rejection} ({msg})"));
        }
        Rejection::NoCommonVersion
        | Rejection::NoCommonGroup
        | Rejection::NoCommonCipherSuite
        | Rejection::ProtocolVersionAlert
        | Rejection::HandshakeFailureAlert => {
            return PyOSError::new_err(format!("{rejection} ({msg})"));
        }
        // `Rejection::Other`, and an answer this binding does not name, is the
        // I/O error as it came.
        _ => return PyErr::from(e),
    };
    if let Some((now, name, at)) = times {
        Python::attach(|py| {
            let v = err.value(py);
            // Setting an attribute on a fresh exception cannot fail.
            let _ = v.setattr("now", now);
            let _ = v.setattr(name, at);
        });
    }
    err
}

fn closed() -> PyErr {
    PyValueError::new_err("the stream is closed")
}

/// The text of the failure for a panic caught from rustls in a call that
/// opens the peer's records (0.12.0).
const RUSTLS_STOPPED: &str =
    "the TLS library stopped on an internal check while it read a record; the connection is closed";

/// The failure for a panic caught from rustls, with the kind rustls' own
/// errors get here, so that `io_err` makes it the `OSError` a record that
/// cannot be opened gives (0.12.0).
fn rustls_stopped() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, RUSTLS_STOPPED)
}

/// The longest `server_name` a client takes, in bytes: the most a DNS name
/// has (0.12.0).
const MAX_SERVER_NAME_LEN: usize = 253;

/// The name a client sends. A name rustls cannot use is a `ParamsError`. A
/// name over `MAX_SERVER_NAME_LEN` bytes is a `ParamsError` before it is
/// copied or handed to rustls, and is not shown (0.12.0).
fn to_server_name(name: &str) -> PyResult<ServerName<'static>> {
    if name.len() > MAX_SERVER_NAME_LEN {
        return Err(err(nettls::TlsError::Params(format!(
            "server_name is {} bytes, over the bound of {MAX_SERVER_NAME_LEN} bytes for a DNS name; \
             it was not used",
            name.len()
        ))));
    }
    ServerName::try_from(name.to_owned()).map_err(|e| {
        err(nettls::TlsError::Params(format!(
            "server_name {name:?} is not a valid name: {e}"
        )))
    })
}

/// A TLS connection over a socket: `Stream.connect` for the client side,
/// `Stream.accept` for the server side. Both complete the handshake before
/// they return.
#[pyclass(frozen, module = "nettls_py.stream", name = "Stream")]
pub(crate) struct Stream {
    inner: Mutex<Option<Conn>>,
    /// What the handshake settled, kept outside `inner`: a `read` holds
    /// `inner` while it waits, and reading this must not wait for it
    /// (0.12.0).
    settled: Settled,
    /// Set by `close` once it has taken the connection out of `inner`
    /// (0.12.0).
    closed: AtomicBool,
    /// Set when a panic from rustls was caught in a call on the connection;
    /// rustls is not used again (0.12.0).
    stopped: AtomicBool,
}

/// What a finished handshake settled about the connection; it does not
/// change afterwards (0.12.0).
struct Settled {
    is_client: bool,
    /// The peer's leaf certificate as DER.
    peer_certificate: Option<Vec<u8>>,
    alpn_protocol: Option<Vec<u8>>,
}

impl Stream {
    /// A panic from rustls in the handshake is caught as in `Inner::caught`,
    /// where the note on it is, and fails the handshake (0.12.0).
    fn start(py: Python<'_>, mut conn: Conn) -> PyResult<Self> {
        py.detach(|| {
            panic::catch_unwind(AssertUnwindSafe(|| conn.handshake()))
                .unwrap_or_else(|_| Err(rustls_stopped()))
        })
        .map_err(io_err)?;
        let settled = Settled {
            is_client: matches!(conn, Conn::Client(_)),
            peer_certificate: conn.peer_certificate(),
            alpn_protocol: conn.alpn_protocol(),
        };
        Ok(Self {
            inner: Mutex::new(Some(conn)),
            settled,
            closed: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        })
    }

    /// Runs `call`, a call on the connection made under its lock, with a panic
    /// from rustls caught as in `Inner::caught`, where the note on it is. A
    /// caught panic fails the stream for good: this call and every later one
    /// give `RUSTLS_STOPPED` without going to rustls (0.12.0).
    fn on_conn<T>(&self, call: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(rustls_stopped());
        }
        panic::catch_unwind(AssertUnwindSafe(call)).unwrap_or_else(|_| {
            self.stopped.store(true, Ordering::Release);
            Err(rustls_stopped())
        })
    }

    /// What the handshake settled, without waiting for the stream's lock: a
    /// poisoned lock is `LockPoisonedError` and a closed stream `ValueError`,
    /// as from the calls that take the lock (0.12.0).
    fn settled(&self) -> PyResult<&Settled> {
        if self.inner.is_poisoned() {
            return Err(err(nettls::TlsError::LockPoisoned(
                "this object's lock".to_owned(),
            )));
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(closed());
        }
        Ok(&self.settled)
    }
}

#[pymethods]
impl Stream {
    /// The client side, over a connected socket. `server_name` is the name
    /// to send; the trust decision is `config`'s.
    #[staticmethod]
    fn connect(
        py: Python<'_>,
        sock: &Bound<'_, PyAny>,
        config: &ClientConfig,
        server_name: &str,
    ) -> PyResult<Self> {
        let name = to_server_name(server_name)?;
        let conn = ClientConnection::new(config.inner.clone(), name)
            .map_err(|e| err(nettls::TlsError::Rustls(e.to_string())))?;
        let tcp = take_socket(sock)?;
        Self::start(py, Conn::Client(StreamOwned::new(conn, tcp)))
    }

    /// The server side, over an accepted socket.
    #[staticmethod]
    fn accept(py: Python<'_>, sock: &Bound<'_, PyAny>, config: &ServerConfig) -> PyResult<Self> {
        let conn = ServerConnection::new(config.inner.clone())
            .map_err(|e| err(nettls::TlsError::Rustls(e.to_string())))?;
        let tcp = take_socket(sock)?;
        Self::start(py, Conn::Server(StreamOwned::new(conn, tcp)))
    }

    /// Up to `n` bytes; `b""` once the peer has closed.
    #[pyo3(signature = (n = 65536))]
    fn read(&self, py: Python<'_>, n: usize) -> PyResult<Bytes> {
        if n > MAX_READ {
            return Err(PyValueError::new_err(format!(
                "read takes at most {MAX_READ} bytes at a time, got {n}"
            )));
        }
        py.detach(|| {
            let mut guard = lock(&self.inner)?;
            let conn = guard.as_mut().ok_or_else(closed)?;
            let mut buf = vec![0u8; n];
            let got = self.on_conn(|| conn.read(&mut buf)).map_err(io_err)?;
            buf.truncate(got);
            Ok(bytes(buf))
        })
    }

    /// Writes all of `data` and flushes it; returns how many bytes that was.
    fn write(&self, py: Python<'_>, data: &[u8]) -> PyResult<usize> {
        py.detach(|| {
            let mut guard = lock(&self.inner)?;
            let conn = guard.as_mut().ok_or_else(closed)?;
            self.on_conn(|| conn.write_all(data)).map_err(io_err)?;
            Ok(data.len())
        })
    }

    fn flush(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| {
            let mut guard = lock(&self.inner)?;
            let conn = guard.as_mut().ok_or_else(closed)?;
            self.on_conn(|| conn.flush()).map_err(io_err)
        })
    }

    /// Ends the connection. Closing a closed stream does nothing. With a
    /// poisoned lock every `close` raises `LockPoisonedError`; the first one
    /// drops the connection without a TLS close message, since its state is
    /// unknown, and that releases the socket (0.12.0). After a panic from
    /// rustls `close` drops the connection the same way and raises nothing
    /// (0.12.0).
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| match lock(&self.inner) {
            Ok(mut guard) => match guard.take() {
                Some(conn) if self.stopped.load(Ordering::Acquire) => {
                    self.closed.store(true, Ordering::Release);
                    drop(conn);
                    Ok(())
                }
                Some(mut conn) => {
                    self.closed.store(true, Ordering::Release);
                    conn.close().map_err(io_err)
                }
                None => Ok(()),
            },
            Err(poisoned) => {
                drop(
                    self.inner
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take(),
                );
                self.closed.store(true, Ordering::Release);
                Err(poisoned)
            }
        })
    }

    /// The SHA-256 fingerprint of the peer's certificate, or `None` when the
    /// peer showed none. It does not wait for a read (0.12.0).
    fn peer_fingerprint(&self) -> PyResult<Option<String>> {
        self.settled()?
            .peer_certificate
            .as_deref()
            .map(nettls::cert_fingerprint_sha256)
            .transpose()
            .map_err(err)
    }

    /// The peer's certificate as DER, or `None` when the peer showed none
    /// (0.11.0). What enrollment approves: `Generation.from_der(...)`. It does
    /// not wait for a read (0.12.0).
    fn peer_certificate(&self) -> PyResult<Option<Bytes>> {
        Ok(self.settled()?.peer_certificate.clone().map(bytes))
    }

    /// The protocol ALPN agreed on, or `None` when none was offered or agreed.
    /// It does not wait for a read (0.12.0).
    fn alpn_protocol(&self) -> PyResult<Option<Bytes>> {
        Ok(self.settled()?.alpn_protocol.clone().map(bytes))
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc: Option<&Bound<'_, PyAny>>,
        _tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.close(py)?;
        Ok(false)
    }

    fn __repr__(&self) -> &'static str {
        if self.inner.is_poisoned() {
            "Stream(<poisoned lock>)"
        } else if self.closed.load(Ordering::Acquire) {
            "Stream(closed)"
        } else if self.settled.is_client {
            "Stream(client)"
        } else {
            "Stream(server)"
        }
    }
}

struct Inner {
    conn: rustls::Connection,
    /// Ciphertext received and not yet given to rustls.
    queue: VecDeque<u8>,
    /// `receive_eof` was called.
    ended: bool,
    /// rustls has been told that the transport ended.
    end_given: bool,
    peer_closed: bool,
    /// The transport ended before the handshake finished (0.12.0).
    ended_in_handshake: bool,
    /// A panic from rustls was caught by `caught`; rustls is not asked to
    /// take in, open, give out, write or send anything again (0.12.0).
    stopped: bool,
    /// `send_close_notify` has been called; `write` takes nothing from then
    /// on (0.12.0).
    close_notify_sent: bool,
}

/// The text of the `ConnectionResetError` for a transport that ended before
/// the handshake finished (0.12.0).
const ENDED_IN_HANDSHAKE: &str = "the transport ended during the TLS handshake";

/// The text of the `BrokenPipeError` for a `write` after the connection's own
/// `close_notify` (0.12.0).
const SHUT_DOWN_FOR_WRITING: &str =
    "the TLS connection is shut down for writing: close_notify has been sent";

impl Inner {
    /// Once the transport has ended during the handshake, the connection
    /// raises that end again, as a failed handshake raises its failure again
    /// (0.12.0).
    fn refuse_after_end_in_handshake(&self) -> PyResult<()> {
        if self.ended_in_handshake {
            return Err(PyConnectionResetError::new_err(ENDED_IN_HANDSHAKE));
        }
        Ok(())
    }

    /// After a panic from rustls, the calls that would go to rustls raise
    /// `RUSTLS_STOPPED` instead (0.12.0).
    fn refuse_after_stop(&self) -> PyResult<()> {
        if self.stopped {
            return Err(io_err(rustls_stopped()));
        }
        Ok(())
    }

    /// After `send_close_notify`, `write` hands rustls nothing: a failure
    /// rustls keeps is raised first, as a write would raise it, and otherwise
    /// `BrokenPipeError` (0.12.0).
    fn refuse_after_close_notify(&mut self) -> PyResult<()> {
        if self.close_notify_sent {
            // `flush` takes no plaintext; it gives the failure rustls keeps.
            self.conn.writer().flush().map_err(io_err)?;
            return Err(PyBrokenPipeError::new_err(SHUT_DOWN_FOR_WRITING));
        }
        Ok(())
    }

    /// Runs `call`, a call in which rustls takes in or opens the peer's bytes
    /// (`read_tls`, `process_new_packets`), with a panic caught. A caught
    /// panic sets `stopped` and is `RUSTLS_STOPPED`, and so is every call once
    /// `stopped` is set (0.12.0).
    fn caught<T>(stopped: &mut bool, call: impl FnOnce() -> T) -> io::Result<T> {
        if *stopped {
            return Err(rustls_stopped());
        }
        // rustls 0.23.46 begins `send_fatal_alert` with
        // `debug_assert!(!self.sent_fatal_alert)`, and `send_close_notify` sets
        // that flag. Once this end has sent its own close_notify, bytes from the
        // peer that rustls cannot open or read as a record therefore make it
        // panic. Only a build with debug assertions has the check. Seen on
        // 2026-12-08, when no released rustls had changed it: 0.23.47 and
        // 0.23.48 carry the same code. The catch is put around every call in
        // which rustls takes in or opens the peer's bytes and holds for any
        // panic in it; the panic's payload is dropped unread.
        panic::catch_unwind(AssertUnwindSafe(call)).map_err(|_| {
            *stopped = true;
            rustls_stopped()
        })
    }

    /// The rustls error goes inside an `io::Error`, as `complete_io` puts it,
    /// where `io_err` and `nettls::pin::classify` look for it. A panic from
    /// rustls is `RUSTLS_STOPPED` (see `caught`), and the connection is failed
    /// for good (0.12.0).
    fn process(&mut self) -> io::Result<IoState> {
        let state = Self::caught(&mut self.stopped, || self.conn.process_new_packets())?
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if state.peer_has_closed() {
            self.peer_closed = true;
        }
        Ok(state)
    }

    /// Gives rustls the queued ciphertext, then the end of the transport, but
    /// only while rustls holds no plaintext.
    ///
    /// rustls's plaintext buffer is limited (16 KiB); when it is full,
    /// `read_tls` fails with `ErrorKind::Other`, which only its kind tells apart
    /// from a real failure. Feeding only into an empty buffer never reaches the
    /// limit, so every `read_tls` error here is real. Ciphertext not fed stays
    /// in `queue` until `read` has taken the plaintext and feeds again;
    /// `pending` counts it meanwhile. A panic from rustls in `read_tls` is
    /// caught as in `process` (0.12.0).
    fn feed(&mut self) -> io::Result<()> {
        loop {
            if self.process()?.plaintext_bytes_to_read() > 0 {
                return Ok(());
            }
            if !self.queue.is_empty() {
                // `Ok(0)` here means `close_notify` has arrived; nothing after
                // it counts.
                let taken =
                    Self::caught(&mut self.stopped, || self.conn.read_tls(&mut self.queue))??;
                if taken == 0 {
                    self.queue.clear();
                }
            } else if self.ended && !self.end_given {
                // An empty read tells rustls the transport has ended.
                Self::caught(&mut self.stopped, || self.conn.read_tls(&mut io::empty()))??;
                self.end_given = true;
            } else {
                return Ok(());
            }
        }
    }

    /// `feed`, except that a failure behind plaintext that arrived first is not
    /// raised yet: `read` raises it once that plaintext has been taken. A
    /// panic from rustls is raised at once, without asking rustls for
    /// plaintext (0.12.0).
    fn feed_behind_plaintext(&mut self) -> io::Result<()> {
        match self.feed() {
            Err(_) if !self.stopped && self.plaintext_waiting() > 0 => Ok(()),
            result => result,
        }
    }

    /// The size of the first piece of plaintext rustls holds; 0 for none.
    fn plaintext_waiting(&mut self) -> usize {
        self.conn.reader().fill_buf().map_or(0, <[u8]>::len)
    }
}

/// A rustls connection with no socket (0.12.0): ciphertext goes in with
/// `receive` and out with `take_outgoing`.
///
/// A panic from rustls while it takes in or opens the peer's bytes is caught
/// (see `Inner::caught`) and raised as an `OSError` with `RUSTLS_STOPPED`.
/// From then on `receive`, `receive_eof`, `read`, `write`, `pending`,
/// `take_outgoing` and `send_close_notify` raise it again without going to
/// rustls, so nothing more is sent; the getters still answer from what the
/// connection holds (0.12.0).
#[pyclass(frozen, module = "nettls_py.stream", name = "TlsConnection")]
pub(crate) struct TlsConnection {
    inner: Mutex<Inner>,
}

impl TlsConnection {
    fn wrap(conn: rustls::Connection) -> Self {
        Self {
            inner: Mutex::new(Inner {
                conn,
                queue: VecDeque::new(),
                ended: false,
                end_given: false,
                peer_closed: false,
                ended_in_handshake: false,
                stopped: false,
                close_notify_sent: false,
            }),
        }
    }
}

#[pymethods]
impl TlsConnection {
    /// The client side. `alpn`, when given, replaces the config's protocols
    /// for this connection; an empty list offers none. It holds at most 16
    /// entries of 1 to 255 bytes each, else `ParamsError` (0.12.0).
    #[staticmethod]
    #[pyo3(signature = (config, server_name, alpn = None))]
    fn client(
        config: &ClientConfig,
        server_name: &str,
        alpn: Option<Vec<Vec<u8>>>,
    ) -> PyResult<Self> {
        if let Some(alpn) = &alpn {
            check_alpn(alpn)?;
        }
        let name = to_server_name(server_name)?;
        let conn = match alpn {
            Some(alpn) => ClientConnection::new_with_alpn(config.inner.clone(), name, alpn),
            None => ClientConnection::new(config.inner.clone(), name),
        }
        .map_err(|e| err(nettls::TlsError::Rustls(e.to_string())))?;
        Ok(Self::wrap(conn.into()))
    }

    #[staticmethod]
    fn server(config: &ServerConfig) -> PyResult<Self> {
        let conn = ServerConnection::new(config.inner.clone())
            .map_err(|e| err(nettls::TlsError::Rustls(e.to_string())))?;
        Ok(Self::wrap(conn.into()))
    }

    /// Ciphertext from the peer; what rustls cannot take yet waits here. At
    /// most `MAX_QUEUED` (16 MiB) waits: data that would make more wait is a
    /// `ValueError`, and none of it is taken (0.12.0).
    fn receive(&self, data: &[u8]) -> PyResult<()> {
        let mut inner = lock(&self.inner)?;
        inner.refuse_after_stop()?;
        let waiting = inner.queue.len();
        if waiting.saturating_add(data.len()) > MAX_QUEUED {
            return Err(PyValueError::new_err(format!(
                "receive holds at most {MAX_QUEUED} bytes of ciphertext not yet taken by rustls: \
                 {waiting} are waiting and {} were given; none of them was taken",
                data.len()
            )));
        }
        inner.refuse_after_end_in_handshake()?;
        inner.queue.extend(data);
        inner.feed_behind_plaintext().map_err(io_err)
    }

    /// The transport has ended; applied after the queued ciphertext. When the
    /// handshake has not finished, it raises `ConnectionResetError`, and the
    /// connection raises it again from `receive`, `receive_eof`, `read`,
    /// `write` and `pending`, as after a failed handshake (0.12.0).
    fn receive_eof(&self) -> PyResult<()> {
        let mut inner = lock(&self.inner)?;
        inner.refuse_after_stop()?;
        inner.refuse_after_end_in_handshake()?;
        inner.ended = true;
        inner.feed_behind_plaintext().map_err(io_err)?;
        if inner.conn.is_handshaking() {
            inner.ended_in_handshake = true;
            return Err(PyConnectionResetError::new_err(ENDED_IN_HANDSHAKE));
        }
        Ok(())
    }

    /// Up to `n` bytes of plaintext: `b""` when none has arrived, `None` after
    /// the peer's `close_notify`, and `ConnectionResetError` once the
    /// plaintext is read if the transport ended without `close_notify`.
    #[pyo3(signature = (n = 65536))]
    fn read(&self, n: usize) -> PyResult<Option<Bytes>> {
        if n > MAX_READ {
            return Err(PyValueError::new_err(format!(
                "read takes at most {MAX_READ} bytes at a time, got {n}"
            )));
        }
        let mut inner = lock(&self.inner)?;
        inner.refuse_after_stop()?;
        inner.refuse_after_end_in_handshake()?;
        let mut buf = vec![0u8; n];
        match inner.conn.reader().read(&mut buf) {
            // `Ok(0)` for a non-empty buffer means `close_notify`.
            Ok(0) if n > 0 => Ok(None),
            Ok(got) => {
                buf.truncate(got);
                // A failure is not raised with this plaintext but by a later
                // `read`: rustls keeps a failed state, and ciphertext that
                // cannot be framed stays queued and fails again.
                let _ = inner.feed();
                Ok(Some(bytes(buf)))
            }
            // A failed connection raises its error here instead of `b""`.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                inner.feed().map_err(io_err)?;
                Ok(Some(bytes(Vec::new())))
            }
            // The transport ended without `close_notify`.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(
                PyConnectionResetError::new_err("the transport ended without close_notify"),
            ),
            Err(e) => Err(io_err(e)),
        }
    }

    /// Plaintext to send; returns how much rustls took. Before the handshake
    /// lets it send, rustls holds at most 64 KiB of plaintext (its default);
    /// after that it takes only as much as keeps the ciphertext not yet taken
    /// out with `take_outgoing` within 64 KiB, counted in plaintext bytes.
    /// Once `send_close_notify` has been called, it takes nothing, also when
    /// given nothing, and raises `BrokenPipeError`, or the failure the
    /// connection keeps (0.12.0).
    fn write(&self, data: &[u8]) -> PyResult<usize> {
        let mut inner = lock(&self.inner)?;
        inner.refuse_after_stop()?;
        inner.refuse_after_end_in_handshake()?;
        inner.refuse_after_close_notify()?;
        inner.conn.writer().write(data).map_err(io_err)
    }

    /// All ciphertext to send, including the alert after a failure. After a
    /// panic from rustls it raises that failure and gives nothing (0.12.0).
    fn take_outgoing(&self) -> PyResult<Bytes> {
        let mut inner = lock(&self.inner)?;
        inner.refuse_after_stop()?;
        let mut out = Vec::new();
        while inner.conn.wants_write() {
            inner.conn.write_tls(&mut out).map_err(io_err)?;
        }
        Ok(bytes(out))
    }

    /// Does nothing after `close_notify` or a fatal alert was queued. After a
    /// panic from rustls it raises that failure (0.12.0).
    fn send_close_notify(&self) -> PyResult<()> {
        let mut inner = lock(&self.inner)?;
        inner.refuse_after_stop()?;
        inner.conn.send_close_notify();
        inner.close_notify_sent = true;
        Ok(())
    }

    fn is_handshaking(&self) -> PyResult<bool> {
        Ok(lock(&self.inner)?.conn.is_handshaking())
    }

    fn peer_closed(&self) -> PyResult<bool> {
        Ok(lock(&self.inner)?.peer_closed)
    }

    /// Plaintext rustls holds plus queued ciphertext, which uvloop relies on:
    /// it reads again only while `SSLObject.pending()` or its incoming buffer
    /// is not zero.
    fn pending(&self) -> PyResult<usize> {
        let mut inner = lock(&self.inner)?;
        inner.refuse_after_stop()?;
        inner.refuse_after_end_in_handshake()?;
        let plaintext = match inner.process() {
            Ok(state) => state.plaintext_bytes_to_read(),
            // rustls is not asked for plaintext after a panic (0.12.0).
            Err(e) if inner.stopped => return Err(io_err(e)),
            // After a failure rustls gives no total, but plaintext from before
            // it is still to be read; `read` raises the failure afterwards.
            Err(e) => match inner.plaintext_waiting() {
                0 => return Err(io_err(e)),
                first => first,
            },
        };
        Ok(plaintext + inner.queue.len())
    }

    fn alpn_protocol(&self) -> PyResult<Option<Bytes>> {
        Ok(lock(&self.inner)?
            .conn
            .alpn_protocol()
            .map(|p| bytes(p.to_vec())))
    }

    /// The leaf as DER.
    fn peer_certificate(&self) -> PyResult<Option<Bytes>> {
        Ok(lock(&self.inner)?
            .conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|leaf| bytes(leaf.as_ref().to_vec())))
    }

    /// `"TLSv1.3"` or `"TLSv1.2"`, as Python's `ssl` writes them.
    fn protocol_version(&self) -> PyResult<Option<String>> {
        Ok(lock(&self.inner)?.conn.protocol_version().map(|v| match v {
            ProtocolVersion::TLSv1_3 => "TLSv1.3".to_owned(),
            ProtocolVersion::TLSv1_2 => "TLSv1.2".to_owned(),
            other => format!("{other:?}"),
        }))
    }

    /// rustls's name for the suite; one it has no name for, such as nettls's
    /// AEGIS-256 suite, is its code point (`"0xff06"`).
    fn cipher_suite(&self) -> PyResult<Option<String>> {
        Ok(lock(&self.inner)?
            .conn
            .negotiated_cipher_suite()
            .map(|suite| {
                let id = suite.suite();
                id.as_str()
                    .map_or_else(|| format!("{:#06x}", u16::from(id)), str::to_owned)
            }))
    }
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ClientConfig>()?;
    m.add_class::<ServerConfig>()?;
    m.add_class::<Stream>()?;
    m.add_class::<TlsConnection>()?;
    m.add("MAX_READ", MAX_READ)?;
    let py = m.py();
    m.add("UntrustedPeerError", py.get_type::<UntrustedPeerError>())?;
    m.add(
        "CertificateExpiredError",
        py.get_type::<CertificateExpiredError>(),
    )?;
    m.add(
        "CertificateNotYetValidError",
        py.get_type::<CertificateNotYetValidError>(),
    )?;
    m.add(
        "HandshakeSignatureError",
        py.get_type::<HandshakeSignatureError>(),
    )?;
    Ok(())
}
