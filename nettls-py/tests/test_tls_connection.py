# SPDX-License-Identifier: MIT OR Apache-2.0
"""`nettls_py.stream.TlsConnection`: client and server wired together in memory."""

from __future__ import annotations

import os

import nettls_py as nettls
import pytest

from nettls_py.stream import HandshakeSignatureError, TlsConnection, UntrustedPeerError


def identity(name: str, key: nettls.KeyKind | None = None) -> nettls.TlsMaterial:
    params = nettls.SelfSignedParams.new(name, ["localhost", "127.0.0.1"])
    params.valid_days = 30
    if key is not None:
        params.key = key
    return nettls.TlsMaterial.load(nettls.CertSource.self_signed(params))


def connect(client: TlsConnection, server: TlsConnection) -> None:
    """Moves each side's output to the other until neither has any."""
    while True:
        moved = False
        for sender, receiver in ((client, server), (server, client)):
            data = sender.take_outgoing()
            if data:
                receiver.receive(data)
                moved = True
        if not moved:
            return


def write_all(conn: TlsConnection, data: bytes) -> bytes:
    """The ciphertext for all of `data`."""
    out = b""
    view = memoryview(data)
    while view:
        taken = conn.write(bytes(view))
        assert taken > 0
        view = view[taken:]
        out += conn.take_outgoing()
    return out


@pytest.fixture(scope="module")
def server_identity() -> nettls.TlsMaterial:
    return identity("server")


def pair(m: nettls.TlsMaterial) -> tuple[TlsConnection, TlsConnection]:
    client = TlsConnection.client(
        nettls.pinned_client_config(m.fingerprint_sha256()), "localhost", [b"nettls/1"]
    )
    server = TlsConnection.server(m.server_config_with_alpn([b"h2", b"nettls/1"]))
    connect(client, server)
    return client, server


def test_a_handshake_in_memory_carries_bytes_both_ways(server_identity):
    m = server_identity
    client, server = pair(m)
    assert not client.is_handshaking() and not server.is_handshaking()
    assert client.peer_certificate() == m.cert_chain()[0]
    assert server.peer_certificate() is None
    assert client.alpn_protocol() == server.alpn_protocol() == b"nettls/1"
    assert client.protocol_version() == server.protocol_version() == "TLSv1.3"
    assert client.cipher_suite() == server.cipher_suite() == "TLS13_AES_256_GCM_SHA384"

    assert client.read() == b"", "nothing has arrived yet"
    server.receive(write_all(client, b"ping"))
    assert server.read() == b"ping"
    client.receive(write_all(server, b"pong"))
    assert client.read() == b"pong"
    assert client.pending() == 0 and client.read() == b""


def test_a_large_payload_arrives_whole_and_pending_counts_what_waits(server_identity):
    client, server = pair(server_identity)
    payload = os.urandom(300 * 1024)
    taken = server.write(payload)
    assert 0 < taken < len(payload), "rustls takes a limited amount at a time"
    client.receive(server.take_outgoing() + write_all(server, payload[taken:]))

    # Most of it waits as ciphertext; pending() counts it.
    assert client.pending() > 64 * 1024
    got = b""
    while len(got) < len(payload):
        chunk = client.read()
        assert chunk, f"read stalled after {len(got)} bytes with pending()={client.pending()}"
        got += chunk
        if len(got) < len(payload):
            assert client.pending() > 0
    assert got == payload
    assert client.pending() == 0 and client.read() == b""


def test_close_notify_reads_as_none(server_identity):
    client, server = pair(server_identity)
    client.receive(write_all(server, b"last words"))
    server.send_close_notify()
    client.receive(server.take_outgoing())
    assert client.read() == b"last words"
    assert client.read() is None
    assert client.peer_closed()


def test_a_write_after_own_close_notify_raises_and_reading_goes_on(server_identity):
    # 0.12.0: the data would go after the close_notify, where the peer drops it.
    client, server = pair(server_identity)
    client.send_close_notify()
    assert client.take_outgoing(), "the close_notify"
    for data in (b"x", b""):
        with pytest.raises(BrokenPipeError, match="shut down for writing"):
            client.write(data)
    assert client.take_outgoing() == b""
    client.receive(write_all(server, b"still read"))
    assert client.read() == b"still read"


def test_a_transport_that_ends_without_close_notify_is_a_reset(server_identity):
    client, server = pair(server_identity)
    client.receive(write_all(server, b"cut"))
    client.receive_eof()
    assert client.read() == b"cut", "what arrived is read first"
    with pytest.raises(ConnectionResetError):
        client.read()
    assert not client.peer_closed()


@pytest.mark.parametrize("side", ["client", "server"])
def test_a_transport_that_ends_during_the_handshake_is_raised_and_ends_the_connection(
    server_identity, side
):
    client = TlsConnection.client(
        nettls.pinned_client_config(server_identity.fingerprint_sha256()), "localhost"
    )
    server = TlsConnection.server(server_identity.server_config())
    server.receive(client.take_outgoing())
    conn = client if side == "client" else server
    ended = "the transport ended during the TLS handshake"
    with pytest.raises(ConnectionResetError, match=ended):
        conn.receive_eof()
    assert conn.is_handshaking()
    # From then on it refuses use, as after a failed handshake.
    for call in (
        lambda: conn.receive(b"\x16\x03\x03"),
        conn.receive_eof,
        conn.read,
        lambda: conn.write(b"x"),
        conn.pending,
    ):
        with pytest.raises(ConnectionResetError, match=ended):
            call()


def test_a_wrong_pin_is_refused_and_leaves_an_alert_to_send(server_identity):
    other = identity("other")
    client = TlsConnection.client(
        nettls.pinned_client_config(other.fingerprint_sha256()), "localhost"
    )
    server = TlsConnection.server(server_identity.server_config())
    server.receive(client.take_outgoing())
    with pytest.raises(UntrustedPeerError):
        client.receive(server.take_outgoing())
    alert = client.take_outgoing()
    assert alert, "the client tells the server why"
    with pytest.raises(OSError):
        server.receive(alert)
    with pytest.raises(UntrustedPeerError):
        client.read()


def showing(flight: bytes, cert: bytes) -> bytes:
    """A TLS 1.2 server's first flight with its Certificate message replaced by one holding
    `cert`. TLS 1.2 sends that message in the clear; TLS 1.3 encrypts it."""
    payload, i = b"", 0
    while i < len(flight):
        assert flight[i] == 22, "the first flight holds handshake records only"
        n = int.from_bytes(flight[i + 3 : i + 5], "big")
        payload, i = payload + flight[i + 5 : i + 5 + n], i + 5 + n
    out, i = b"", 0
    while i < len(payload):
        kind, n = payload[i], int.from_bytes(payload[i + 1 : i + 4], "big")
        body = payload[i + 4 : i + 4 + n]
        if kind == 11:
            entry = len(cert).to_bytes(3, "big") + cert
            body = len(entry).to_bytes(3, "big") + entry
        out, i = out + bytes([kind]) + len(body).to_bytes(3, "big") + body, i + 4 + n
    return b"\x16\x03\x03" + len(out).to_bytes(2, "big") + out


def test_a_certificate_shown_without_its_key_is_a_handshake_signature_error():
    # The client pins the certificate it is shown; the server signs with another key.
    # TLS 1.2 takes an ECDSA P-256 certificate (0.12.0).
    server_identity = identity("server", nettls.KeyKind.EcdsaP256)
    shown = identity("shown", nettls.KeyKind.EcdsaP256)
    v, g, c = nettls.TransportVersion, nettls.TransportGroup, nettls.TransportCipher
    tls12 = nettls.TransportPolicy.exactly([v.Tls12], [g.X25519], [c.Aes256Gcm])
    client = TlsConnection.client(
        nettls.pinned_client_config_with(
            shown.fingerprint_sha256(), [], tls12, nettls.Expiry.Enforce
        ),
        "localhost",
    )
    server = TlsConnection.server(server_identity.server_config_with([], tls12))
    server.receive(client.take_outgoing())
    with pytest.raises(HandshakeSignatureError) as e:
        client.receive(showing(server.take_outgoing(), shown.cert_chain()[0]))
    assert str(e.value).startswith(
        "the peer's handshake signature does not verify against the key in the certificate it "
        "showed: the peer has not shown that it holds that key ("
    )


def test_no_common_cipher_suite_is_named_on_both_ends(server_identity):
    # 0.12.0: a plain OSError whose message says what is missing, from each end.
    chacha = nettls.TransportPolicy.only(nettls.TransportCipher.ChaCha20Poly1305)
    client = TlsConnection.client(
        nettls.pinned_client_config_with(
            server_identity.fingerprint_sha256(), [], chacha, nettls.Expiry.Enforce
        ),
        "localhost",
    )
    server = TlsConnection.server(server_identity.server_config())
    with pytest.raises(OSError) as e:
        server.receive(client.take_outgoing())
    assert type(e.value) is OSError
    assert str(e.value).startswith(
        "no cipher suite in common: the peer offers none that this end can use with its certificate ("
    )
    with pytest.raises(OSError) as e:
        client.receive(server.take_outgoing())
    assert type(e.value) is OSError
    assert str(e.value).startswith("the peer refused the handshake with handshake_failure: ")


def test_a_server_for_browsers_on_normal_serves_a_client_with_only_a_classical_group(
    server_identity,
):
    # 0.12.0: the three ready-made policies; Strict has the default's lists.
    policy, mode = nettls.TransportPolicy, nettls.BrowserSupport
    modes = [mode.Strict, mode.Normal, mode.Legacy]
    assert [m.token() for m in modes] == ["strict", "normal", "legacy"]
    strict, default = policy.browsers(mode.Strict), policy()
    assert (strict.versions(), strict.groups(), strict.ciphers()) == (
        default.versions(),
        default.groups(),
        default.ciphers(),
    )
    v, g, c = nettls.TransportVersion, nettls.TransportGroup, nettls.TransportCipher
    classical = policy.exactly([v.Tls13], [g.X25519], [c.Aes256Gcm])
    client = TlsConnection.client(
        nettls.pinned_client_config_with(
            server_identity.fingerprint_sha256(), [], classical, nettls.Expiry.Enforce
        ),
        "localhost",
    )
    server = TlsConnection.server(
        server_identity.server_config_with([], policy.browsers(mode.Normal))
    )
    connect(client, server)
    assert not client.is_handshaking() and not server.is_handshaking()
    assert client.protocol_version() == server.protocol_version() == "TLSv1.3"


def test_receive_holds_at_most_16_mib_and_takes_nothing_over_it(server_identity):
    # 0.12.0: had the zero bytes been taken, rustls would refuse them as a
    # record; the start of a record header that follows is taken quietly.
    client = TlsConnection.client(
        nettls.pinned_client_config(server_identity.fingerprint_sha256()), "localhost"
    )
    with pytest.raises(ValueError, match=r"at most 16777216 bytes .*: 0 are waiting and 16777217"):
        client.receive(bytes(16 * 1024 * 1024 + 1))
    client.receive(b"\x16\x03\x03")
    assert client.is_handshaking()


def test_a_server_name_over_253_bytes_is_refused_without_being_shown(server_identity):
    # 0.12.0: refused before it is copied or handed to rustls; 253 bytes are taken.
    config = nettls.pinned_client_config(server_identity.fingerprint_sha256())
    labels = ".".join(c * 63 for c in "abc")
    over_bound = "server_name is 254 bytes, over the bound of 253"
    with pytest.raises(nettls.ParamsError, match=over_bound) as e:
        TlsConnection.client(config, f"{labels}.marker{'d' * 56}")
    assert "marker" not in str(e.value)
    TlsConnection.client(config, f"{labels}.{'d' * 61}")


def test_garbage_instead_of_a_client_hello_is_refused(server_identity):
    server = TlsConnection.server(server_identity.server_config())
    with pytest.raises(OSError) as e:
        server.receive(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert not isinstance(e.value, UntrustedPeerError)
    assert server.is_handshaking()


# 100 bytes: the good and the bad record reach rustls in one `receive`.
# 40 KiB: the bad record waits in the queue until `read` has made room.
@pytest.mark.parametrize("size", [100, 40 * 1024])
def test_plaintext_that_arrived_before_a_bad_record_is_read_first(server_identity, size):
    client, server = pair(server_identity)
    good = os.urandom(size)
    bad = write_all(server, good) + write_all(server, b"tampered")
    client.receive(bad[:-1] + bytes([bad[-1] ^ 1]))
    got = b""
    with pytest.raises(OSError):
        while True:
            chunk = client.read()
            assert chunk, "the failure is raised, not reported as nothing"
            got += chunk
    assert got == good
    assert client.take_outgoing(), "the alert for the bad record"


def garbage_record() -> bytes:
    """A record that cannot be opened: a well-formed header for 32 bytes of application data,
    and 32 random bytes."""
    return b"\x17\x03\x03\x00\x20" + os.urandom(32)


STOPPED = "the TLS library stopped on an internal check while it read a record"


def test_a_record_that_cannot_be_opened_after_own_close_notify_ends_the_connection(
    server_identity,
):
    # 0.12.0: rustls panics there in a build with debug assertions and the binding catches it;
    # without debug assertions rustls gives its own error and queues an alert.
    _, before = pair(server_identity)
    with pytest.raises(OSError) as without_close_notify:
        before.receive(garbage_record())
    _, server = pair(server_identity)
    server.send_close_notify()
    assert server.take_outgoing()
    with pytest.raises(OSError) as first:
        server.receive(garbage_record())
    assert type(first.value) is type(without_close_notify.value)
    # The same failure from every later call, not a LockPoisonedError.
    later = [
        lambda: server.receive(b"x"),
        server.receive_eof,
        server.read,
        lambda: server.write(b"x"),
        server.pending,
    ]
    if STOPPED in str(first.value):
        # Nothing more is put out.
        later += [server.take_outgoing, server.send_close_notify]
    for call in later:
        with pytest.raises(OSError) as again:
            call()
        assert type(again.value) is type(first.value)
        assert str(again.value) == str(first.value)
    assert not server.is_handshaking() and server.alpn_protocol() == b"nettls/1"
