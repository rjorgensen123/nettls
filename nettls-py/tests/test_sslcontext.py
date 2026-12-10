# SPDX-License-Identifier: MIT OR Apache-2.0
"""`nettls_py.sslcontext.SSLContext` with unchanged libraries: asyncio streams,
uvicorn (`ssl_context_factory`) and httpx (`verify=`), sync and async, and with
the rest of nettls: `Trust`, enrollment, the transport policy and `Stream`. Only
127.0.0.1, on ports the system picks.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import itertools
import os
import socket
import ssl
import threading
import time

import httpx
import nettls_py as nettls
import pytest
import uvicorn

from nettls_py.generations import Generation, Received, Trust
from nettls_py.sslcontext import SSLContext
from nettls_py.stream import (
    CertificateExpiredError,
    CertificateNotYetValidError,
    HandshakeSignatureError,
    Stream,
    TlsConnection,
    UntrustedPeerError,
)
from test_stream import EXPIRED, NOT_YET_VALID, resigned
from test_tls_connection import STOPPED, garbage_record, showing


def identity(name: str, key: nettls.KeyKind | None = None) -> nettls.TlsMaterial:
    params = nettls.SelfSignedParams.new(name, ["localhost", "127.0.0.1"])
    params.valid_days = 30
    if key is not None:
        params.key = key
    return nettls.TlsMaterial.load(nettls.CertSource.self_signed(params))


SERVER = identity("server")
PIN = SERVER.fingerprint_sha256()
# The default server config offers h2 first; uvicorn speaks HTTP/1.1 only.
HTTP11 = SERVER.server_config_with_alpn([b"http/1.1"])


def client_context(pin: str = PIN) -> SSLContext:
    return SSLContext(nettls.pinned_client_config(pin))


def causes(exc: BaseException | None) -> list[BaseException]:
    """`exc` and the exceptions it came from. httpcore re-raises `from None`,
    which keeps only `__context__`."""
    chain = []
    while exc is not None:
        chain.append(exc)
        exc = exc.__cause__ or exc.__context__
    return chain


# --------------------------------------------------------------------------- #
# uvicorn
# --------------------------------------------------------------------------- #


async def app(scope, receive, send):
    """`/echo` returns the body; other paths the scheme and the client's port."""
    body = b""
    more = True
    while more:
        message = await receive()
        body += message.get("body", b"")
        more = message.get("more_body", False)
    out = body if scope["path"] == "/echo" else f"{scope['scheme']} {scope['client'][1]}".encode()
    headers = [(b"content-length", str(len(out)).encode())]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": out})


@contextlib.contextmanager
def serving(server_config, **options):
    """uvicorn on a free port with `SSLContext(server_config)`; yields its URL."""
    sock = socket.create_server(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    config = uvicorn.Config(
        app,
        lifespan="off",
        log_level="warning",
        ssl_context_factory=lambda _config, _default: SSLContext(server_config),
        **options,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline, "uvicorn did not start"
            time.sleep(0.01)
        yield f"https://localhost:{port}"
    finally:
        server.should_exit = True
        thread.join(10)
        sock.close()
    assert not thread.is_alive(), "uvicorn did not shut down"


@pytest.fixture(scope="module")
def site():
    with serving(HTTP11) as url:
        yield url


# --------------------------------------------------------------------------- #
# asyncio
# --------------------------------------------------------------------------- #


async def start_server(handler, config=HTTP11):
    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=SSLContext(config))
    return server, server.sockets[0].getsockname()[1]


def test_asyncio_streams_carry_200_kb_each_way_and_close_cleanly():
    payload = os.urandom(200_000)

    async def main():
        served = asyncio.get_running_loop().create_future()

        async def handle(reader, writer):
            data = await reader.readexactly(len(payload))
            writer.write(data[::-1])
            await writer.drain()
            rest = await reader.read()
            writer.close()
            await writer.wait_closed()
            served.set_result((data, rest))

        server, port = await start_server(handle)
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=client_context(), server_hostname="localhost"
        )
        negotiated = writer.get_extra_info("ssl_object").version(), writer.get_extra_info("cipher")
        writer.write(payload)
        await writer.drain()
        back = await reader.readexactly(len(payload))
        writer.close()
        await writer.wait_closed()
        data, rest = await asyncio.wait_for(served, 5)
        server.close()
        await server.wait_closed()
        return negotiated, back, data, rest

    negotiated, back, data, rest = asyncio.run(main())
    assert negotiated == ("TLSv1.3", ("TLS13_AES_256_GCM_SHA384", "TLSv1.3", 256))
    assert data == payload and back == payload[::-1]
    assert rest == b"", "the server saw the client's close_notify as the end"


def test_asyncio_reports_a_refused_certificate_as_both_ssl_and_nettls_errors():
    expired = resigned(identity("server"), *EXPIRED)
    not_yet_valid = resigned(identity("server"), *NOT_YET_VALID)
    cases = [
        (SERVER, identity("other").fingerprint_sha256(), UntrustedPeerError),
        (expired, expired.fingerprint_sha256(), CertificateExpiredError),
        (not_yet_valid, not_yet_valid.fingerprint_sha256(), CertificateNotYetValidError),
    ]

    async def refused(m, pin):
        server, port = await start_server(lambda reader, writer: writer.close(), m.server_config())
        try:
            with pytest.raises(ssl.SSLError) as e:
                await asyncio.open_connection(
                    "127.0.0.1", port, ssl=client_context(pin), server_hostname="localhost"
                )
            return e.value
        finally:
            server.close()
            await server.wait_closed()

    for m, pin, nettls_class in cases:
        error = asyncio.run(refused(m, pin))
        assert isinstance(error, ssl.SSLCertVerificationError)
        assert isinstance(error, nettls_class) and isinstance(error.__cause__, nettls_class)
        assert error.errno == ssl.SSL_ERROR_SSL and str(error) == str(error.__cause__)
        if nettls_class is CertificateExpiredError:
            assert error.not_after == expired.not_after() < error.now
        if nettls_class is CertificateNotYetValidError:
            assert error.now < error.not_before == not_yet_valid.not_before()


def test_asyncio_a_record_that_cannot_be_opened_after_the_servers_close_notify_is_no_panic():
    # 0.12.0: the peer answers the server's close_notify with one record that cannot be opened.
    config = nettls.pinned_client_config(PIN)
    reported = []

    async def main():
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _loop, context: reported.append(context.get("exception")))
        closed = loop.create_future()

        async def handle(reader, writer):
            writer.close()
            try:
                await writer.wait_closed()
            except BaseException as exc:
                closed.set_result(exc)
            else:
                closed.set_result(None)

        server, port = await start_server(handle)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        conn = TlsConnection.client(config, "localhost")
        while True:
            writer.write(conn.take_outgoing())
            data = await asyncio.wait_for(reader.read(65536), 5)
            assert data, "the server ended the connection before its close_notify"
            conn.receive(data)
            if conn.read() is None:  # The server's close_notify.
                break
        writer.write(garbage_record())
        outcome = await asyncio.wait_for(closed, 5)
        after = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        server.close()
        await server.wait_closed()
        return outcome, after

    outcome, after = asyncio.run(main())
    assert outcome is None or isinstance(outcome, Exception), repr(outcome)
    assert all(exc is None or isinstance(exc, Exception) for exc in reported), reported
    if STOPPED in str(outcome):
        assert after == b"", "nothing is put out"


def test_a_certificate_shown_without_its_key_is_both_ssl_and_nettls_errors():
    # TLS 1.2 takes an ECDSA P-256 certificate (0.12.0).
    p256 = identity("server", nettls.KeyKind.EcdsaP256)
    shown = identity("shown", nettls.KeyKind.EcdsaP256)
    v, g, c = nettls.TransportVersion, nettls.TransportGroup, nettls.TransportCipher
    tls12 = nettls.TransportPolicy.exactly([v.Tls12], [g.X25519], [c.Aes256Gcm])
    config = nettls.pinned_client_config_with(
        shown.fingerprint_sha256(), [], tls12, nettls.Expiry.Enforce
    )
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = SSLContext(config).wrap_bio(incoming, outgoing, server_hostname="localhost")
    server = TlsConnection.server(p256.server_config_with([], tls12))
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    server.receive(outgoing.read())
    incoming.write(showing(server.take_outgoing(), shown.cert_chain()[0]))
    with pytest.raises(ssl.SSLCertVerificationError) as e:
        client.do_handshake()
    assert isinstance(e.value, HandshakeSignatureError)


# --------------------------------------------------------------------------- #
# uvicorn and httpx
# --------------------------------------------------------------------------- #


def test_httpx_reaches_uvicorn_and_reuses_the_connection(site):
    body = os.urandom(1024 * 1024)
    with httpx.Client(verify=client_context()) as client:
        first = client.get(f"{site}/").text.split()
        echoed = client.post(f"{site}/echo", content=body)
        second = client.get(f"{site}/").text.split()
    assert first[0] == "https", "the app sees TLS"
    assert echoed.http_version == "HTTP/1.1" and echoed.content == body
    assert first[1] == second[1], "one connection carried all three requests"


def test_async_httpx_reaches_uvicorn_and_reuses_the_connection(site):
    body = os.urandom(1024 * 1024)

    async def main():
        async with httpx.AsyncClient(verify=client_context()) as client:
            first = (await client.get(f"{site}/")).text.split()
            echoed = await client.post(f"{site}/echo", content=body)
            second = (await client.get(f"{site}/")).text.split()
        return first, echoed, second

    first, echoed, second = asyncio.run(main())
    assert first[0] == "https"
    assert echoed.http_version == "HTTP/1.1" and echoed.content == body
    assert first[1] == second[1]


def test_a_wrong_pin_is_a_connect_error_caused_by_the_nettls_refusal(site):
    wrong = client_context(identity("other").fingerprint_sha256())

    with pytest.raises(httpx.ConnectError) as e:
        httpx.get(f"{site}/", verify=wrong)
    assert any(isinstance(x, UntrustedPeerError) for x in causes(e.value))

    async def main():
        async with httpx.AsyncClient(verify=wrong) as client:
            with pytest.raises(httpx.ConnectError) as e:
                await client.get(f"{site}/")
            return e.value

    assert any(isinstance(x, UntrustedPeerError) for x in causes(asyncio.run(main())))

    # The refused handshakes left nothing behind on the server.
    assert httpx.get(f"{site}/", verify=client_context()).status_code == 200


def test_a_client_uvicorn_refuses_sees_the_connection_end_instead_of_the_alert(site):
    # 0.12.0: asyncio closes the connection when the handshake fails, before the
    # alert the nettls server queued is sent.
    v, g, c = nettls.TransportVersion, nettls.TransportGroup, nettls.TransportCipher
    tls12 = nettls.TransportPolicy.exactly([v.Tls12], [g.X25519], [c.Aes256Gcm])
    config = nettls.pinned_client_config_with(PIN, [], tls12, nettls.Expiry.Enforce)
    sock = socket.create_connection(("127.0.0.1", int(site.rsplit(":", 1)[1])), timeout=5)
    with pytest.raises(OSError) as e:
        Stream.connect(sock, config, "localhost")
    assert "the peer refused the handshake" not in str(e.value), e.value
    assert "alert" not in str(e.value), e.value


def test_a_rotation_shows_the_new_certificate_to_new_connections():
    old, new = identity("server"), identity("server")
    resolver = nettls.RotatingResolver(old)
    with serving(resolver.server_config_with_alpn([b"http/1.1"])) as url:
        assert httpx.get(url, verify=client_context(old.fingerprint_sha256())).status_code == 200
        resolver.swap(new)
        assert httpx.get(url, verify=client_context(new.fingerprint_sha256())).status_code == 200
        with pytest.raises(httpx.ConnectError):
            httpx.get(url, verify=client_context(old.fingerprint_sha256()))


def test_a_keep_alive_connection_the_server_closed_is_replaced():
    async def go(url):
        async with httpx.AsyncClient(verify=client_context()) as client:
            first = await client.get(f"{url}/")
            await asyncio.sleep(0.6)
            return first, await client.get(f"{url}/")

    with serving(HTTP11, timeout_keep_alive=0.2) as url:
        with httpx.Client(verify=client_context()) as client:
            first = client.get(f"{url}/")
            time.sleep(0.6)
            second = client.get(f"{url}/")
        pairs = [(first, second), asyncio.run(go(url))]
    for first, second in pairs:
        assert first.status_code == second.status_code == 200
        assert first.text.split()[1] != second.text.split()[1], "a new connection, a new port"


# --------------------------------------------------------------------------- #
# Robustness
# --------------------------------------------------------------------------- #


def test_garbage_and_a_client_that_leaves_mid_handshake_do_not_stop_the_server(site):
    address = ("127.0.0.1", int(site.rsplit(":", 1)[1]))

    # Plain HTTP instead of a ClientHello: the server refuses it and hangs up.
    with socket.create_connection(address, timeout=5) as raw:
        raw.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        while raw.recv(4096):
            pass

    # Half a ClientHello, and then the client is gone.
    hello = TlsConnection.client(nettls.pinned_client_config(PIN), "localhost").take_outgoing()
    with socket.create_connection(address, timeout=5) as raw:
        raw.sendall(hello[: len(hello) // 2])

    assert httpx.get(f"{site}/", verify=client_context()).status_code == 200


def test_a_server_that_hangs_up_mid_body_is_an_error_not_a_hang():
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve():
        for _ in range(2):
            conn, _ = listener.accept()
            conn.settimeout(5)
            tls = SSLContext(HTTP11).wrap_socket(conn, server_side=True)
            request = b""
            while b"\r\n\r\n" not in request:
                request += tls.recv(4096)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + b"x" * 1000)
            # Gone without close_notify, 99 000 bytes short.
            conn.shutdown(socket.SHUT_RDWR)
            conn.close()

    async def go():
        async with httpx.AsyncClient(verify=client_context(), timeout=5) as client:
            with pytest.raises(httpx.RemoteProtocolError):
                await client.get(f"https://localhost:{port}/")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with httpx.Client(verify=client_context(), timeout=5) as client:
            with pytest.raises(httpx.ReadError) as e:
                client.get(f"https://localhost:{port}/")
            assert any(isinstance(x, ssl.SSLEOFError) for x in causes(e.value))
        asyncio.run(go())
    finally:
        thread.join(5)
        listener.close()


def test_a_transport_that_ends_during_the_handshake_is_an_eof_error():
    listener = socket.create_server(("127.0.0.1", 0))

    def hang_up():
        conn, _ = listener.accept()
        conn.recv(65536)  # The ClientHello, so that closing sends no reset.
        conn.close()

    thread = threading.Thread(target=hang_up, daemon=True)
    thread.start()
    try:
        sock = socket.create_connection(listener.getsockname(), timeout=5)
        with pytest.raises(ssl.SSLEOFError) as e:
            client_context().wrap_socket(sock, server_hostname="localhost")
        assert e.value.errno == ssl.SSL_ERROR_EOF
        assert sock.fileno() == -1, "the socket is closed after a failed handshake"
    finally:
        thread.join(5)
        listener.close()


def tls_pair():
    """A client and a server from `wrap_socket` over a socket pair."""
    a, b = socket.socketpair()
    server = {}
    thread = threading.Thread(
        target=lambda: server.update(tls=SSLContext(HTTP11).wrap_socket(b, server_side=True))
    )
    thread.start()
    client = client_context().wrap_socket(a, server_hostname="localhost")
    thread.join(5)
    return client, server["tls"]


def test_a_wrapped_bio_whose_transport_ends_during_the_handshake_raises_eof_from_then_on():
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context().wrap_bio(incoming, outgoing, server_hostname="localhost")
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    incoming.write_eof()
    with pytest.raises(ssl.SSLEOFError, match="the transport ended during the TLS handshake") as e:
        client.do_handshake()
    assert e.value.errno == ssl.SSL_ERROR_EOF
    for call in (client.read, client.pending, lambda: client.write(b"x")):
        with pytest.raises(ssl.SSLEOFError):
            call()


def test_a_wrapped_bio_write_first_after_an_end_in_the_handshake_raises_eof():
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context().wrap_bio(incoming, outgoing, server_hostname="localhost")
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    incoming.write_eof()
    for data in (b"x", b""):
        with pytest.raises(ssl.SSLEOFError, match="the transport ended during the TLS handshake"):
            client.write(data)


def test_a_wrapped_bio_raises_a_failed_handshake_again():
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    context = client_context(identity("other").fingerprint_sha256())
    client = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
    server = TlsConnection.server(HTTP11)
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    server.receive(outgoing.read())
    incoming.write(server.take_outgoing())
    # The second `do_handshake` finds nothing new in `incoming`.
    for call in (client.do_handshake, client.do_handshake, lambda: client.write(b"")):
        with pytest.raises(ssl.SSLCertVerificationError) as e:
            call()
        assert isinstance(e.value, UntrustedPeerError)
    # An end that comes after the failure is left unread.
    incoming.write_eof()
    calls = (client.do_handshake, client.read, lambda: client.write(b"x"), client.pending)
    for call in (*calls, client.unwrap):
        with pytest.raises(UntrustedPeerError):
            call()
    assert not client._ended


def connected_bio():
    """A `wrap_bio` client whose handshake with a `TlsConnection` server has
    completed: the client, its incoming and outgoing BIOs, and the server."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context().wrap_bio(incoming, outgoing, server_hostname="localhost")
    server = TlsConnection.server(HTTP11)
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    server.receive(outgoing.read())
    incoming.write(server.take_outgoing())
    client.do_handshake()
    server.receive(outgoing.read())
    return client, incoming, outgoing, server


def test_a_wrapped_bio_write_after_the_handshake_leaves_incoming_alone():
    sent = os.urandom(100_000)
    for ended in (False, True):
        client, incoming, outgoing, server = connected_bio()
        # Several records, over 64 KiB in all, and then an end without close_notify.
        for start in range(0, len(sent), 20_000):
            server.write(sent[start : start + 20_000])
            incoming.write(server.take_outgoing())
        if ended:
            incoming.write_eof()
        waiting = incoming.pending
        assert client.write(b"x") == 1
        assert client.write(b"") == 0
        assert incoming.pending == waiting, "asyncio throttles on what waits in incoming"
        received = b""
        while len(received) < len(sent):
            received += client.read(65536)
        assert received == sent
        if ended:
            with pytest.raises(ssl.SSLEOFError):
                client.read()


def test_a_wrapped_bio_write_after_a_reported_end_without_close_notify_raises_eof():
    client, incoming, outgoing, server = connected_bio()
    incoming.write_eof()
    with pytest.raises(ssl.SSLEOFError):
        client.read()
    for data in (b"x", b""):
        with pytest.raises(ssl.SSLEOFError, match="the transport ended without close_notify"):
            client.write(data)


def test_a_wrapped_bio_write_after_unwrap_raises_and_sends_nothing():
    client, incoming, outgoing, server = connected_bio()
    with pytest.raises(ssl.SSLWantReadError):
        client.unwrap()
    outgoing.read()  # The close_notify.
    for data in (b"x", b""):
        with pytest.raises(ssl.SSLError, match="shut down"):
            client.write(data)
    assert outgoing.pending == 0
    # An end reported after `unwrap` wins over the shut-down error.
    incoming.write_eof()
    with pytest.raises(ssl.SSLEOFError):
        client.unwrap()
    with pytest.raises(ssl.SSLEOFError, match="the transport ended without close_notify"):
        client.write(b"x")


class TakingInFails:
    """A connection whose `receive` raises an error rustls does not keep."""

    def __init__(self, conn):
        self._conn = conn

    def receive(self, data):
        raise OSError("message buffer full")

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_a_wrapped_bio_raises_a_failure_in_taking_in_data_again_from_every_call():
    # The 16 MiB bound of `TlsConnection.receive`, and an error the connection does not keep.
    for data, failing in ((bytes(16 * 1024 * 1024 + 1), False), (b"x", True)):
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = client_context().wrap_bio(incoming, outgoing, server_hostname="localhost")
        with pytest.raises(ssl.SSLWantReadError):
            client.do_handshake()
        outgoing.read()
        if failing:
            client._conn = TakingInFails(client._conn)
        incoming.write(data)
        with pytest.raises((ValueError, ssl.SSLError)) as first:
            client.do_handshake()
        calls = (
            client.do_handshake,
            client.read,
            lambda: client.write(b"x"),
            lambda: client.write(b""),
            client.pending,
            client.unwrap,
        )
        for call in calls:
            with pytest.raises(type(first.value)) as again:
                call()
            assert type(again.value) is type(first.value)
            assert str(again.value) == str(first.value)
        assert outgoing.pending == 0


def dead_bios():
    """Two `wrap_bio` clients after the handshake whose `read` has raised: for an end
    without close_notify, and for the peer's fatal alert. Each with its outgoing BIO
    and the error `read` raised."""
    ended, incoming, ended_outgoing, server = connected_bio()
    incoming.write_eof()
    alerted, incoming, alerted_outgoing, server = connected_bio()
    with pytest.raises(OSError):
        server.receive(b"\x17\x03\x03\x00\x05hello")  # A record the server cannot decrypt.
    incoming.write(server.take_outgoing())
    dead = []
    for client, outgoing in ((ended, ended_outgoing), (alerted, alerted_outgoing)):
        with pytest.raises(ssl.SSLError) as e:
            client.read()
        dead.append((client, outgoing, e.value))
    return dead


def test_a_wrapped_bio_handshake_on_a_dead_connection_raises_what_read_raised():
    for client, _, error in dead_bios():
        with pytest.raises(ssl.SSLError) as e:
            client.do_handshake()
        assert type(e.value) is type(error) and str(e.value) == str(error)


def test_a_wrapped_bio_unwrap_on_a_dead_connection_raises_and_sends_nothing():
    for client, outgoing, error in dead_bios():
        waiting = outgoing.pending
        with pytest.raises(ssl.SSLError) as e:
            client.unwrap()
        assert type(e.value) is type(error) and str(e.value) == str(error)
        assert outgoing.pending == waiting


def test_a_wrapped_bio_raises_a_record_that_cannot_be_opened_after_unwrap_as_its_failure():
    # 0.12.0: rustls panics there in a build with debug assertions and the binding catches it;
    # without debug assertions rustls gives its own error and queues an alert.
    client, incoming, outgoing, server = connected_bio()
    with pytest.raises(ssl.SSLWantReadError):
        client.unwrap()
    outgoing.read()  # The close_notify.
    incoming.write(garbage_record())
    with pytest.raises(ssl.SSLError) as first:
        client.unwrap()
    assert type(first.value) is ssl.SSLError and first.value.errno == ssl.SSL_ERROR_SSL
    for call in (client.unwrap, client.read, client.pending, lambda: client.write(b"x")):
        with pytest.raises(ssl.SSLError) as again:
            call()
        assert type(again.value) is ssl.SSLError and str(again.value) == str(first.value)
    if STOPPED in str(first.value):
        assert outgoing.pending == 0, "nothing is put out"


def test_a_wrapped_bio_unwrap_during_the_handshake_raises_and_the_handshake_goes_on():
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context().wrap_bio(incoming, outgoing, server_hostname="localhost")
    server = TlsConnection.server(HTTP11)
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    server.receive(outgoing.read())
    incoming.write(server.take_outgoing())
    waiting = incoming.pending
    with pytest.raises(ssl.SSLError, match="cannot be shut down during the handshake") as e:
        client.unwrap()
    assert type(e.value) is ssl.SSLError
    assert outgoing.pending == 0 and incoming.pending == waiting
    client.do_handshake()
    server.receive(outgoing.read())
    assert not server.is_handshaking() and not server.peer_closed()


# A record that does not decrypt.
BAD_RECORD = b"\x17\x03\x03\x00\x05hello"


def test_a_wrapped_bio_refuses_bad_read_arguments_before_it_takes_anything():
    client, incoming, outgoing, server = connected_bio()
    server.write(b"data")
    incoming.write(server.take_outgoing())
    waiting = incoming.pending
    with pytest.raises(TypeError):
        client.read(1.5)
    with pytest.raises(TypeError, match="writable buffer"):
        client.read(4, b"read")
    assert incoming.pending == waiting, "nothing was taken in"
    assert client.read() == b"data"
    assert client.write(b"x") == 1


def test_a_remembered_failure_keeps_no_frame_alive():
    read_into, written = bytearray(100), bytearray(b"x" * 100)
    reader, incoming, _, _ = connected_bio()
    incoming.write(BAD_RECORD)
    # The failure comes in behind data, so `write` is the call that meets it.
    writer, incoming, _, server = connected_bio()
    server.write(b"data")
    incoming.write(server.take_outgoing() + BAD_RECORD)
    assert writer.read() == b"data"
    for call in (lambda: reader.read(100, read_into), lambda: writer.write(written)):
        try:
            call()
        except ssl.SSLError:
            pass
        else:
            pytest.fail("the bad record was not reported")
    gc.collect()
    # A bytearray cannot be resized while a view of it is alive.
    read_into.extend(b"x")
    written.extend(b"x")
    for client in (reader, writer):
        failure = client._failure
        assert failure.__traceback__ is None
        assert failure.__cause__ is None and failure.__context__ is None
    # The bound's ValueError is raised by the connection itself, not made anew.
    bounded, incoming, _, _ = connected_bio()
    incoming.write(bytes(16 * 1024 * 1024 + 1))
    with pytest.raises(ValueError):
        bounded.pending()
    raised = []
    for _ in range(2):
        with pytest.raises(ValueError) as e:
            bounded.write(b"x")
        raised.append(e.value)
    assert raised[0] is not raised[1]
    assert type(raised[0]) is type(raised[1]) and str(raised[0]) == str(raised[1])
    assert bounded._failure.__traceback__ is None


def test_a_wrapped_bio_gives_out_data_from_before_a_failure_first():
    client, incoming, outgoing, server = connected_bio()
    server.write(b"data")
    incoming.write(server.take_outgoing() + BAD_RECORD)
    assert client.pending() == len(b"data")
    with pytest.raises(ssl.SSLError) as first:
        client.write(b"")
    assert client.pending() == len(b"data")
    assert client.read() == b"data"
    for call in (client.pending, client.read):
        with pytest.raises(ssl.SSLError) as again:
            call()
        assert type(again.value) is type(first.value) and str(again.value) == str(first.value)


def test_a_send_after_close_is_refused_as_shut_down_for_writing():
    # 0.12.0: close has sent close_notify, and the connection takes nothing after it.
    client, server = tls_pair()
    client.close()
    shut_down = "the TLS connection is shut down for writing: close_notify has been sent"
    with pytest.raises(ssl.SSLError, match=shut_down):
        client.send(b"x")
    server.close()


def test_a_failed_send_leaves_the_socket_unusable():
    client, server = tls_pair()
    client.settimeout(0.3)
    with pytest.raises(TimeoutError):
        client.sendall(bytes(4 * 1024 * 1024))  # The server reads nothing.
    for call in (lambda: client.sendall(b"x"), lambda: client.send(b"x"), lambda: client.recv(1)):
        with pytest.raises(ssl.SSLError, match="unusable"):
            call()
    client.close()
    server.close()


def test_a_failed_send_in_the_handshake_leaves_the_socket_unusable():
    a, b = socket.socketpair()
    b.close()
    tls = client_context().wrap_socket(a, server_hostname="localhost", do_handshake_on_connect=False)
    with pytest.raises(BrokenPipeError):
        tls.do_handshake()
    assert a.fileno() >= 0, "a handshake that fails later leaves the socket to the caller"
    for call in (tls.do_handshake, lambda: tls.send(b"x"), lambda: tls.sendall(b"x"), lambda: tls.recv(1)):
        with pytest.raises(ssl.SSLError, match="unusable"):
            call()
    tls.close()


def test_close_wakes_a_thread_blocked_in_sendall():
    client, server = tls_pair()
    failed = []

    def send():
        try:
            client.sendall(bytes(4 * 1024 * 1024))  # The server reads nothing.
        except OSError as exc:
            failed.append(exc)

    sender = threading.Thread(target=send, daemon=True)
    sender.start()
    time.sleep(0.2)
    closer = threading.Thread(target=client.close, daemon=True)
    closer.start()
    closer.join(2)
    sender.join(2)
    server.close()
    assert not closer.is_alive() and not sender.is_alive() and failed


def test_close_closes_the_socket_also_when_the_tls_side_raises():
    client, server = tls_pair()

    class Refusing:
        """Answers as a connection whose lock is poisoned."""

        def send_close_notify(self):
            raise nettls.LockPoisonedError("this object's lock is poisoned")

    client._conn = Refusing()
    with pytest.raises(nettls.LockPoisonedError):
        client.close()
    assert client.fileno() == -1
    server.close()


def ended_without_close_notify(context: SSLContext, **options):
    """A client from `context.wrap_socket(..., **options)` whose peer sent
    b"data" and then closed the transport without close_notify."""
    a, b = socket.socketpair()
    a.settimeout(5)

    def serve():
        SSLContext(HTTP11).wrap_socket(b, server_side=True).sendall(b"data")
        b.shutdown(socket.SHUT_RDWR)
        b.close()

    thread = threading.Thread(target=serve)
    thread.start()
    client = context.wrap_socket(a, server_hostname="localhost", **options)
    thread.join(5)
    return client


def test_an_end_without_close_notify_is_an_eof_error_by_default():
    client = ended_without_close_notify(client_context())
    assert client.recv(100) == b"data"
    with pytest.raises(ssl.SSLEOFError):
        client.recv(100)
    client.close()

    # The same on the server side.
    client, server = tls_pair()
    client.sendall(b"data")
    client._sock.shutdown(socket.SHUT_RDWR)  # Gone without close_notify.
    assert server.recv(100) == b"data"
    with pytest.raises(ssl.SSLEOFError):
        server.recv(100)
    client.close()
    server.close()


def test_a_context_that_suppresses_ragged_eofs_reads_the_end_as_empty():
    context = client_context()
    context.suppress_ragged_eofs = True
    client = ended_without_close_notify(context)
    assert client.recv(100) == b"data"
    assert client.recv(100) == b""
    client.close()


def test_suppress_ragged_eofs_given_to_wrap_socket_wins_over_the_context():
    lenient = client_context()
    lenient.suppress_ragged_eofs = True
    strict = ended_without_close_notify(lenient, suppress_ragged_eofs=False)
    assert strict.recv(100) == b"data"
    with pytest.raises(ssl.SSLEOFError):
        strict.recv(100)
    strict.close()

    suppressed = ended_without_close_notify(client_context(), suppress_ragged_eofs=True)
    assert suppressed.recv(100) == b"data"
    assert suppressed.recv(100) == b""
    suppressed.close()


def test_a_suppress_ragged_eofs_that_is_not_a_bool_is_refused():
    context = client_context()
    for value in (None, 1):
        with pytest.raises(TypeError, match="must be True or False"):
            context.suppress_ragged_eofs = value
    assert context.suppress_ragged_eofs is False
    with socket.socket() as sock:
        with pytest.raises(TypeError, match="must be True, False or None"):
            context.wrap_socket(sock, server_hostname="localhost", suppress_ragged_eofs=1)
        assert sock.fileno() >= 0, "a refused socket stays the caller's"


UNSTATED_LENGTH = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello"


@pytest.mark.parametrize(
    ("response", "lenient", "expected"),
    [
        (UNSTATED_LENGTH, False, httpx.ReadError),
        (UNSTATED_LENGTH, True, b"hello"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", False, b"hello"),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            False,
            b"hello",
        ),
    ],
    ids=["unstated-length", "unstated-length-lenient", "content-length", "chunked"],
)
def test_sync_httpx_and_a_response_followed_by_an_end_without_close_notify(
    response, lenient, expected
):
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        conn.settimeout(5)
        tls = SSLContext(HTTP11).wrap_socket(conn, server_side=True)
        request = b""
        while b"\r\n\r\n" not in request:
            request += tls.recv(4096)
        tls.sendall(response)
        # Gone without close_notify.
        conn.shutdown(socket.SHUT_RDWR)
        conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    context = client_context()
    if lenient:
        context.suppress_ragged_eofs = True
    try:
        with httpx.Client(verify=context, timeout=5) as client:
            if expected is httpx.ReadError:
                with pytest.raises(httpx.ReadError) as e:
                    client.get(f"https://localhost:{port}/")
                assert any(isinstance(x, ssl.SSLEOFError) for x in causes(e.value))
            else:
                answer = client.get(f"https://localhost:{port}/")
                assert answer.status_code == 200 and answer.content == expected
    finally:
        thread.join(5)
        listener.close()


def test_async_httpx_reads_an_end_without_close_notify_as_a_clean_end():
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        conn.settimeout(5)
        tls = SSLContext(HTTP11).wrap_socket(conn, server_side=True)
        request = b""
        while b"\r\n\r\n" not in request:
            request += tls.recv(4096)
        tls.sendall(UNSTATED_LENGTH)
        # Gone without close_notify.
        conn.shutdown(socket.SHUT_RDWR)
        conn.close()

    async def go():
        async with httpx.AsyncClient(verify=client_context(), timeout=5) as client:
            return await client.get(f"https://localhost:{port}/")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        answer = asyncio.run(go())
    finally:
        thread.join(5)
        listener.close()
    assert answer.status_code == 200 and answer.content == b"hello"


# --------------------------------------------------------------------------- #
# The socket form and ALPN
# --------------------------------------------------------------------------- #


def test_the_socket_form_serves_connects_and_does_not_offer_h2():
    listener = socket.create_server(("127.0.0.1", 0))
    seen = {}

    def serve():
        conn, _ = listener.accept()
        conn.settimeout(5)
        # The default server config: h2 first, then http/1.1.
        with SSLContext(SERVER.server_config()).wrap_socket(conn, server_side=True) as tls:
            seen["alpn"] = tls.selected_alpn_protocol()
            tls.sendall(tls.recv(100))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        context = client_context()
        context.set_alpn_protocols(["h2", "http/1.1"])
        sock = socket.create_connection(listener.getsockname(), timeout=5)
        with context.wrap_socket(sock, server_hostname="localhost") as tls:
            assert tls.selected_alpn_protocol() == "http/1.1"
            assert tls.version() == "TLSv1.3"
            assert tls.cipher() == ("TLS13_AES_256_GCM_SHA384", "TLSv1.3", 256)
            assert tls.getpeercert(binary_form=True) == SERVER.cert_chain()[0]
            assert tls.getpeercert() == {}
            tls.sendall(b"hello")
            assert tls.recv(100) == b"hello"
            assert tls.recv(100) == b"", "the server closed"
        tls.close()
    finally:
        thread.join(5)
        listener.close()
    assert seen == {"alpn": "http/1.1"}


# --------------------------------------------------------------------------- #
# What the context refuses
# --------------------------------------------------------------------------- #


def test_configuring_the_unused_openssl_context_is_refused():
    context = client_context()
    calls = [
        lambda: context.load_cert_chain("cert.pem"),
        lambda: context.load_verify_locations(cafile="ca.pem"),
        context.load_default_certs,
        context.set_default_verify_paths,
        lambda: context.set_ciphers("ALL"),
        lambda: context.set_ecdh_curve("prime256v1"),
        lambda: context.load_dh_params("dh.pem"),
        lambda: context.set_servername_callback(None),
    ]
    for call in calls:
        with pytest.raises(ValueError, match="does not take"):
            call()
    assignments = {
        "verify_mode": ssl.CERT_NONE,
        "check_hostname": False,
        "minimum_version": ssl.TLSVersion.TLSv1_3,
        "maximum_version": ssl.TLSVersion.TLSv1_3,
        "options": ssl.OP_ALL,
        "verify_flags": ssl.VERIFY_DEFAULT,
        "sni_callback": None,
        "post_handshake_auth": True,
        "keylog_filename": os.devnull,
        "num_tickets": 0,
    }
    for name, value in assignments.items():
        with pytest.raises(ValueError, match=f"does not take {name}"):
            setattr(context, name, value)
    # Reading keeps working, as libraries read some of these.
    assert context.check_hostname is True
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.options == ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).options
    assert context


def test_more_than_16_alpn_protocols_are_refused():
    # 0.12.0: by the config builders in Rust, by `TlsConnection.client`, and
    # by `set_alpn_protocols`.
    with pytest.raises(nettls.ParamsError, match="has 17 entries, over the bound of 16"):
        SERVER.server_config_with_alpn([b"h2"] * 17)
    with pytest.raises(nettls.ParamsError, match="has 17 entries, over the bound of 16"):
        TlsConnection.client(nettls.pinned_client_config(PIN), "localhost", [b"h2"] * 17)
    context = client_context()
    context.set_alpn_protocols(["http/1.1"] * 16)
    # An iterable without an end shows that the refusal comes at the 17th.
    with pytest.raises(ValueError, match="was given more than 16 protocols"):
        context.set_alpn_protocols(itertools.repeat("http/1.1"))


def test_each_context_keeps_its_side_and_a_server_its_alpn():
    client, server = client_context(), SSLContext(HTTP11)
    bios = ssl.MemoryBIO(), ssl.MemoryBIO()

    with pytest.raises(ValueError, match="server_config_with_alpn"):
        server.set_alpn_protocols(["h2"])
    with pytest.raises(ssl.SSLError) as e:
        client.wrap_bio(*bios, server_side=True)
    assert e.value.errno == ssl.SSL_ERROR_SSL
    with pytest.raises(ssl.SSLError):
        server.wrap_bio(*bios, server_side=False, server_hostname="localhost")
    with pytest.raises(ValueError, match="server_hostname"):
        client.wrap_bio(*bios)
    with pytest.raises(ValueError, match="session"):
        client.wrap_bio(*bios, server_hostname="localhost", session=object())
    with pytest.raises(TypeError):
        SSLContext(SERVER)

    with socket.socket() as sock:
        sock.setblocking(False)
        with pytest.raises(ValueError, match="non-blocking"):
            client.wrap_socket(sock, server_hostname="localhost")
        assert sock.fileno() >= 0, "a refused socket stays the caller's"
    with pytest.raises(TypeError, match="socket.socket"):
        client.wrap_socket(b"x", server_hostname="localhost")


# --------------------------------------------------------------------------- #
# With the rest of nettls: Trust, enrollment, the transport policy, and Stream
# --------------------------------------------------------------------------- #


def test_trust_accepts_and_promotes_the_next_certificate_through_httpx():
    old, new = identity("server"), identity("server")
    resolver = nettls.RotatingResolver(old)
    trust = Trust.from_approval(Generation.from_der(old.cert_chain()[0]))
    context = SSLContext(trust.client_config())
    with serving(resolver.server_config_with_alpn([b"http/1.1"])) as url:
        assert httpx.get(url, verify=context).status_code == 200
        pem = nettls.pem.encode("CERTIFICATE", new.cert_chain()[0]).decode()
        announcement = nettls.announcement.Announcement.new(
            "server", None, (old.fingerprint_sha256(), old.anchor_pkcs8()), pem, int(time.time())
        )
        assert trust.receive(announcement, "server") == Received.Stored
        resolver.swap(new)
        # The same context: the config reads the trust state at every handshake.
        assert httpx.get(url, verify=context).status_code == 200
    state = trust.state()
    assert state.current().fingerprint() == new.fingerprint_sha256()
    assert state.previous().fingerprint() == old.fingerprint_sha256()


def test_trust_refuses_a_stranger_through_async_httpx():
    trust = Trust.from_approval(Generation.from_der(SERVER.cert_chain()[0]))

    async def get(url):
        async with httpx.AsyncClient(verify=SSLContext(trust.client_config())) as client:
            return (await client.get(url)).status_code

    with serving(HTTP11) as url:
        assert asyncio.run(get(url)) == 200
    with serving(identity("stranger").server_config_with_alpn([b"http/1.1"])) as url:
        with pytest.raises(httpx.ConnectError) as refused:
            asyncio.run(get(url))
    assert any(isinstance(e, UntrustedPeerError) for e in causes(refused.value))


def test_the_enrollment_config_reads_an_unknown_peers_certificate(site):
    context = SSLContext(nettls.unverified_client_config())
    assert httpx.get(f"{site}/", verify=context).status_code == 200
    port = int(site.rsplit(":", 1)[1])
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    with context.wrap_socket(sock, server_hostname="localhost") as tls:
        assert tls.getpeercert(binary_form=True) == SERVER.cert_chain()[0]


def test_the_aegis_transport_policy_holds_on_both_sides():
    policy = nettls.TransportPolicy.only(nettls.TransportCipher.Aegis256)
    aegis_client = SSLContext(
        nettls.pinned_client_config_with(PIN, [], policy, nettls.Expiry.Enforce)
    )
    with serving(SERVER.server_config_with([b"http/1.1"], policy)) as url:
        assert httpx.get(url, verify=aegis_client).status_code == 200
        port = int(url.rsplit(":", 1)[1])
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        with aegis_client.wrap_socket(sock, server_hostname="localhost") as tls:
            assert tls.cipher() == (f"{nettls.aegis.CODEPOINT:#06x}", "TLSv1.3", 256)
    # A server with the default policy has no suite in common with it.
    with serving(HTTP11) as url:
        with pytest.raises(httpx.ConnectError):
            httpx.get(url, verify=aegis_client)
        assert httpx.get(url, verify=client_context()).status_code == 200


def test_a_stream_client_reaches_a_server_on_the_context():
    async def go():
        async def upper(reader, writer):
            writer.write((await reader.readline()).upper())
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server, port = await start_server(upper, SERVER.server_config())

        def client():
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            with Stream.connect(sock, nettls.pinned_client_config(PIN), "localhost") as tls:
                tls.write(b"hello\n")
                return tls.read()

        answer = await asyncio.to_thread(client)
        server.close()
        await server.wait_closed()
        return answer

    assert asyncio.run(go()) == b"HELLO\n"


def test_a_client_on_the_context_reaches_a_stream_server():
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve():
        sock, _ = listener.accept()
        sock.settimeout(5)
        with Stream.accept(sock, SERVER.server_config()) as tls:
            tls.write(tls.read().upper())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        with client_context().wrap_socket(sock, server_hostname="localhost") as tls:
            tls.sendall(b"hello")
            assert tls.recv(100) == b"HELLO"
    finally:
        thread.join(5)
        listener.close()
