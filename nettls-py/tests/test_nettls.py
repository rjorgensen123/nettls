# SPDX-License-Identifier: MIT OR Apache-2.0
"""nettls from Python, through nettls_py: the Rust code, run from Python (0.11.0).

The behaviour is the crate's and is tested there. What these tests show is that
Python gets it: the vectors come out byte for byte, the messages sign and verify,
the state machines answer the same, and every failure is the exception for its
`TlsError` variant.

The vectors in `testvectors/canonical.json` are normative. The hybrid
signatures in them, ML-DSA-65 with Ed25519, are made with krypto, as
`tests/testvectors.rs` does, and are verified, not compared: the ML-DSA half is
randomized.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys

import krypto_py
import nettls_py as nettls
import pytest
from support import ROOT, TESTVECTORS, ed25519_public, hybrid_public, material

from nettls_py import canonical as c

VECTORS = json.loads((TESTVECTORS / "canonical.json").read_text())

# The hybrid private key the Rust side signs the vectors with.
SIGNING_KEY = bytes(range(1, 65))

FP_A = "aa00112233445566778899aabbccddeeff00112233445566778899aabbccddee"
FP_B = "bb00112233445566778899aabbccddeeff00112233445566778899aabbccddee"
FP_C = "cc00112233445566778899aabbccddeeff00112233445566778899aabbccddee"


def build_vectors() -> dict[str, bytes]:
    """The same set as `tests/testvectors.rs`, built from Python."""
    return {
        "approve-01-plain": c.approve_v2("gateway", FP_A, "operator", 1_700_000_000),
        "approve-02-non-ascii": c.approve_v2("gateway", FP_A, "bjørn-øyvind", 1_700_000_000),
        "approve-03-time-zero": c.approve_v2("service", FP_B, "a", 0),
        "approve-04-time-negative": c.approve_v2("service", FP_B, "a", -1),
        "approve-05-max-lengths": c.approve_v2("p" * 32, FP_C, "u" * 64, 1),
        "rotate-01-double-signed": c.rotate_v2("gateway", FP_A, FP_B, FP_C, 1_700_000_000),
        "rotate-02-bootstrap": c.rotate_v2("gateway", None, FP_B, FP_C, 1_700_000_000),
        "ack-01-plain": c.rotate_ack_v3("service", "gateway", FP_C, 1_700_000_000),
        "handled-01-plain": c.rotate_handled_v2("service", "gateway", FP_C, 1_700_000_000),
        "keychange-01-component": c.keychange_v1("component", "service", FP_A, FP_B, 1_700_000_000),
        "keychange-02-key-id": c.keychange_v1("key-id", "op:alice", FP_B, FP_C, 1_700_000_000),
        "pairsecret-01-plain": c.pairsecret_v1("service", "gateway", FP_A, FP_B, 1_700_000_000),
        "algsupport-01-python-bridge": c.algsupport_v1("service", "aes256gcm", 1_700_000_000),
    }


# --------------------------------------------------------------------------- #
# The vectors
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("name", sorted(VECTORS))
def test_vectors_match_byte_for_byte(name):
    expected = VECTORS[name]
    actual = build_vectors()[name]
    assert actual.hex() == expected["canonical_hex"], (
        f"vector '{name}' ({expected['what']}) does not match"
    )


def test_no_vector_is_missing():
    assert set(VECTORS) == set(build_vectors())


def test_the_vector_signatures_verify_and_nettls_signs_as_they_are_made():
    # The stored signatures verify through nettls, under the vectors' key; and
    # nettls's own signature verifies with krypto over the vector's bytes, under
    # its first line as the context. The ML-DSA half is randomized, so no bytes
    # are compared.
    public = hybrid_public(SIGNING_KEY)
    approval = nettls.approval.Approval.new(
        "gateway", FP_A, "operator", 1_700_000_000, "portal", SIGNING_KEY
    ).to_json()
    approval.sig = VECTORS["approve-01-plain"]["hybrid_sig_hex"]
    nettls.approval.Approval.from_json(approval).verify(
        "gateway", lambda key_id: public if key_id == "portal" else None
    )
    receipt = Receipt.new("service", "gateway", FP_C, 1_700_000_000, SIGNING_KEY).to_json()
    receipt.sig = VECTORS["ack-01-plain"]["hybrid_sig_hex"]
    Receipt.from_json(receipt).verify("service", public, FP_C)

    canonical = bytes.fromhex(VECTORS["handled-01-plain"]["canonical_hex"])
    sig = Handled.new("service", "gateway", FP_C, 1_700_000_000, SIGNING_KEY).to_json().sig
    krypto_py.sign.mldsa65_ed25519_verify(
        public, canonical.split(b"\n")[0], canonical, bytes.fromhex(sig)
    )


# --------------------------------------------------------------------------- #
# The earlier form (0.12.0)
# --------------------------------------------------------------------------- #

EARLIER = json.loads((TESTVECTORS / "canonical-earlier.json").read_text())

# The Ed25519 private key the earlier vectors are signed with.
ED25519_SEED = bytes(range(1, 33))
ED25519 = nettls.signature.SignatureKind.Ed25519


def test_the_earlier_vectors_come_out_byte_for_byte_and_verify():
    # Ed25519 is deterministic: the canonical bytes and the signature nettls
    # makes by choice are the ones it made before the hybrid signature, and they
    # verify with the 32-byte key.
    public = ed25519_public(ED25519_SEED)
    approvals = {
        "approve-01-plain": ("gateway", FP_A, "operator", 1_700_000_000),
        "approve-02-non-ascii": ("gateway", FP_A, "bjørn-øyvind", 1_700_000_000),
        "approve-03-time-zero": ("service", FP_B, "a", 0),
        "approve-04-time-negative": ("service", FP_B, "a", -1),
        "approve-05-max-lengths": ("p" * 32, FP_C, "u" * 64, 1),
    }
    made = {}
    for name, (peer, fp, approved_by, timestamp) in approvals.items():
        a = nettls.approval.Approval.new_with(
            peer, fp, approved_by, timestamp, "portal", ED25519_SEED, ED25519
        )
        assert a.canonical() == c.approve_v1(peer, fp, approved_by, timestamp)
        nettls.approval.Approval.from_json(a.to_json()).verify(
            peer, lambda key_id: public if key_id == "portal" else None
        )
        made[name] = a
    made["ack-01-plain"] = Receipt.new_with(
        "service", "gateway", FP_C, 1_700_000_000, ED25519_SEED, ED25519
    )
    made["handled-01-plain"] = Handled.new_with(
        "service", "gateway", FP_C, 1_700_000_000, ED25519_SEED, ED25519
    )
    assert made["ack-01-plain"].canonical() == c.rotate_ack_v2(
        "service", "gateway", FP_C, 1_700_000_000
    )
    assert made["handled-01-plain"].canonical() == c.rotate_handled_v1(
        "service", "gateway", FP_C, 1_700_000_000
    )
    Receipt.from_json(made["ack-01-plain"].to_json()).verify("service", public, FP_C)
    Handled.from_json(made["handled-01-plain"].to_json()).verify("service", public, FP_C)

    assert set(made) == set(EARLIER)
    for name, message in made.items():
        assert message.kind() == ED25519
        assert message.canonical().hex() == EARLIER[name]["canonical_hex"], name
        assert message.to_json().sig == EARLIER[name]["ed25519_sig_hex"], name


def test_the_earlier_form_and_the_hybrid_are_not_confused():
    # A message is verified only with the kind of key held for its sender.
    ed25519_key = ed25519_public(ED25519_SEED)
    hybrid_key = hybrid_public(SIGNING_KEY)
    earlier = Receipt.new_with("service", "gateway", FP_C, 1, ED25519_SEED, ED25519)
    newest = Receipt.new("service", "gateway", FP_C, 1, SIGNING_KEY)
    assert newest.to_json().v == c.ROTATE_ACK_V3
    with pytest.raises(nettls.ProofInvalidError, match="a message weaker than the key held"):
        earlier.verify("service", hybrid_key, FP_C)
    with pytest.raises(nettls.ProofInvalidError, match="only with the kind of key held"):
        newest.verify("service", ed25519_key, FP_C)


def test_a_key_change_from_an_ed25519_key_gives_the_new_key_and_only_to_its_holder():
    kc = nettls.keychange
    change = kc.KeyChange.new(
        kc.KeyOwner.Component, "service", 1, ED25519_SEED, ED25519, SIGNING_KEY
    )
    read = kc.KeyChange.from_json(kc.KeyChangeJson.loads(change.to_json().dumps()))
    assert read == change
    assert read.old_kind() == ED25519
    held = ed25519_public(ED25519_SEED)
    assert read.verify(kc.KeyOwner.Component, "service", held) == hybrid_public(SIGNING_KEY)
    with pytest.raises(nettls.ProofInvalidError, match="not from the key the program holds"):
        read.verify(kc.KeyOwner.Component, "service", ed25519_public(bytes(32)))
    with pytest.raises(nettls.ProofInvalidError, match="but the key id"):
        read.verify(kc.KeyOwner.KeyId, "service", held)


def test_the_stored_key_change_verifies_and_nettls_makes_it_again():
    # The vector `tests/testvectors.rs` reads: the Ed25519 key of the earlier
    # vectors vouches for the hybrid key of the others (0.12.0). The new
    # signature is randomized, so it is verified, not compared.
    kc = nettls.keychange
    stored = json.loads((TESTVECTORS / "keychange.json").read_text())["message"]
    read = kc.KeyChange.from_json(kc.KeyChangeJson.loads(json.dumps(stored)))
    held = ed25519_public(ED25519_SEED)
    assert read.verify(kc.KeyOwner.Component, "service", held) == hybrid_public(SIGNING_KEY)
    made = kc.KeyChange.new(
        kc.KeyOwner.Component, "service", 1_700_000_000, ED25519_SEED, ED25519, SIGNING_KEY
    ).to_json()
    made.sig_new = stored["sig_new"]
    assert json.loads(made.dumps()) == stored


# --------------------------------------------------------------------------- #
# The form, and the fields
# --------------------------------------------------------------------------- #


def test_newline_in_a_field_is_rejected():
    with pytest.raises(nettls.TlsError):
        c.approve_v2("gateway", FP_A, "rog\ner", 1)
    with pytest.raises(nettls.TlsError):
        c.approve_v2("net\rgw", FP_A, "operator", 1)


def test_require_checks_take_the_field_name_from_python():
    with pytest.raises(nettls.ParamsError, match="my_field"):
        c.require_fingerprint("abc", "my_field")
    with pytest.raises(nettls.ParamsError, match="their_name"):
        c.require_name("", "their_name", 10)


def test_hex_rejects_uppercase_and_garbage():
    assert nettls.signature.from_hex("000fa0ff") == bytes([0, 0x0F, 0xA0, 0xFF])
    for bad in ["000FA0FF", "abc", "", "zz"]:
        with pytest.raises(nettls.ProofError):
            nettls.signature.from_hex(bad)


def test_an_ml_dsa_65_certificate_key_signs_and_verifies():
    # 0.12.0: the answers are Rust's.
    s = nettls.signature
    _, key, _, der = material("c0")
    assert len(s.mldsa65_public_key(der)) == 1952
    sig = s.sign_mldsa65(key, b"message")
    assert len(sig) == 3309
    s.verify_mldsa65(der, b"message", sig)
    with pytest.raises(nettls.ProofInvalidError, match="does not hold against the issuer's"):
        s.verify_mldsa65(der, b"another message", sig)
    with pytest.raises(nettls.ProofInvalidError, match="must be 3309 bytes, got 3308"):
        s.verify_mldsa65(der, b"message", sig[:-1])
    params = nettls.SelfSignedParams(key=nettls.KeyKind.EcdsaP256)
    p256 = nettls.TlsMaterial.load(nettls.CertSource.self_signed(params))
    with pytest.raises(nettls.ProofInvalidError, match="not ML-DSA-65"):
        s.mldsa65_public_key(p256.cert_chain()[0])
    with pytest.raises(nettls.SignError, match="ML-DSA-65 signing failed"):
        s.sign_mldsa65(p256.anchor_pkcs8(), b"message")


# --------------------------------------------------------------------------- #
# Announcement and receipt (§6.5, §6.6)
# --------------------------------------------------------------------------- #

Announcement = nettls.announcement.Announcement
AnnouncementJson = nettls.announcement.AnnouncementJson
Receipt = nettls.announcement.Receipt
Handled = nettls.announcement.Handled
HandledJson = nettls.announcement.HandledJson


def test_bootstrap_accepted_without_previous():
    _, k0, fp0, der0 = material("c0")
    c1, _, _, _ = material("c1")
    k = Announcement.new("gateway", None, (fp0, k0), c1, 100)
    assert k.is_bootstrap()
    k.verify("gateway", None, der0)


def test_single_signature_rejected_when_receiver_has_previous():
    # Asking through with fewer signatures by leaving `prev` out.
    _, _, _, der0 = material("c0")
    _, k1, fp1, der1 = material("c1")
    c2, _, _, _ = material("c2")
    k = Announcement.new("gateway", None, (fp1, k1), c2, 100)
    with pytest.raises(nettls.TlsError, match="single-signed"):
        k.verify("gateway", der0, der1)


def test_swapped_certificate_rejected_even_with_valid_signatures():
    # The signatures cover the fingerprint, not the certificate.
    _, k0, fp0, der0 = material("c0")
    _, k1, fp1, der1 = material("c1")
    c2, _, _, _ = material("c2")
    evil, _, _, _ = material("evil")
    j = Announcement.new("gateway", (fp0, k0), (fp1, k1), c2, 100).to_json()
    j.new_cert_pem = evil
    with pytest.raises(nettls.TlsError, match="swapped in transit"):
        Announcement.from_json(j).verify("gateway", der0, der1)


def test_json_roundtrip_preserves_everything():
    _, k0, fp0, _ = material("c0")
    _, k1, fp1, _ = material("c1")
    c2, _, _, _ = material("c2")
    k = Announcement.new("gateway", (fp0, k0), (fp1, k1), c2, 1_700_000_000)
    text = k.to_json().dumps()
    assert Announcement.from_json(AnnouncementJson.loads(text)) == k
    assert json.loads(text)["new_fingerprint"] == k.new_fingerprint()


def test_a_certificate_text_with_text_outside_its_block_is_a_pem_error():
    # 0.12.0: exactly one CERTIFICATE block, with only white space around it.
    cert, _, fp, _ = material("gateway")
    Mode = nettls.announcer.Mode
    IdentityJson = nettls.announcement.IdentityJson
    with pytest.raises(
        nettls.PemError,
        match="is not exactly one CERTIFICATE block with only white space before and after it",
    ) as e:
        IdentityJson.new(f"sha256:{fp}", "marker\n" + cert, None, Mode.Rolling, 5, None)
    assert "marker" not in str(e.value)


def test_half_announcement_is_rejected():
    _, k0, fp0, _ = material("c0")
    _, k1, fp1, _ = material("c1")
    c2, _, _, _ = material("c2")
    j = Announcement.new("gateway", (fp0, k0), (fp1, k1), c2, 1).to_json()
    j.sig_prev = None
    with pytest.raises(nettls.ProofError):
        Announcement.from_json(j)


def test_invalid_json_is_a_value_error():
    with pytest.raises(ValueError, match="invalid JSON"):
        AnnouncementJson.loads('{"v": 1}')


def test_a_json_text_over_1_mib_is_a_value_error_before_it_is_parsed():
    # 0.12.0: the text is not JSON at all; the bound refuses it before serde.
    with pytest.raises(ValueError, match="is 1048577 bytes, over the bound of 1048576 bytes"):
        AnnouncementJson.loads("x" * (1024 * 1024 + 1))


def test_a_version_over_64_bytes_is_refused_without_being_shown():
    # 0.12.0: `loads` takes the text; `from_json` refuses `v` by its length.
    data = json.loads(Receipt.new("service", "gateway", FP_B, 100, SIGNING_KEY).to_json().dumps())
    data["v"] = "x" * 59 + "marker"
    receipt_json = nettls.announcement.ReceiptJson.loads(json.dumps(data))
    with pytest.raises(nettls.ProofError, match="v is 65 bytes, over the bound of 64 bytes") as e:
        Receipt.from_json(receipt_json)
    assert "marker" not in str(e.value)


def test_an_unknown_key_is_a_value_error_that_names_it():
    data = json.loads(Handled.new("service", "gateway", FP_B, 100, SIGNING_KEY).to_json().dumps())
    data["extra"] = 1
    with pytest.raises(ValueError, match="invalid JSON: unknown field `extra`"):
        HandledJson.loads(json.dumps(data))


def test_receipt_rejects_replay():
    pk = hybrid_public(SIGNING_KEY)
    r = Receipt.new("service", "gateway", FP_B, 100, SIGNING_KEY)
    assert r.announcer() == "gateway"
    r.verify("service", pk, FP_B)
    with pytest.raises(nettls.TlsError, match="a different rotation"):
        r.verify("service", pk, FP_A)


def test_handled_round_trips_and_rejects_replay():
    pk = hybrid_public(SIGNING_KEY)
    h = Handled.new("service", "gateway", FP_B, 100, SIGNING_KEY)
    read_back = Handled.from_json(HandledJson.loads(h.to_json().dumps()))
    assert read_back == h
    assert read_back.announcer() == "gateway"
    read_back.verify("service", pk, FP_B)
    with pytest.raises(nettls.TlsError, match="a different rotation"):
        read_back.verify("service", pk, FP_A)


# --------------------------------------------------------------------------- #
# Generation 0, and one code path for both kinds (M-9)
# --------------------------------------------------------------------------- #

Approval = nettls.approval.Approval


def registry(key_id: str) -> bytes | None:
    return hybrid_public(SIGNING_KEY) if key_id == "portal" else None


def test_approval_verifies_and_rejects_tampering():
    g = Approval.new("gateway", FP_A, "operator", 100, "portal", SIGNING_KEY)
    assert g.timestamp() == 100
    g.verify("gateway", registry)
    j = g.to_json()
    j.approved_by = "someone-else"
    with pytest.raises(nettls.ProofInvalidError):
        Approval.from_json(j).verify("gateway", registry)


def test_unknown_key_id_says_anchor_cannot_be_verified():
    g = Approval.new("gateway", FP_A, "operator", 100, "op:operator", SIGNING_KEY)
    with pytest.raises(nettls.TlsError, match="is not an anchor"):
        g.verify("gateway", lambda key_id: None)


def test_an_exception_in_the_lookup_is_raised_not_swallowed():
    g = Approval.new("gateway", FP_A, "operator", 100, "portal", SIGNING_KEY)

    def broken(key_id):
        raise LookupError("the registry is down")

    with pytest.raises(LookupError, match="the registry is down"):
        g.verify("gateway", broken)


def test_recognition_verifies_both_kinds():
    ap = nettls.approval
    g = Approval.new("gateway", FP_A, "operator", 100, "portal", SIGNING_KEY)
    ctx = ap.Context("gateway", registry, None, None)
    op = ap.Recognition.Operator(g)
    op.verify(ctx)
    assert op.is_anchor() and op.fingerprint() == FP_A

    _, k0, fp0, der0 = material("c0")
    c1, _, fp1, _ = material("c1")
    k = Announcement.new("gateway", None, (fp0, k0), c1, 1)
    sched = ap.Recognition.Schedule(k)
    sched.verify(ap.Context("gateway", registry, None, der0))
    assert not sched.is_anchor() and sched.fingerprint() == fp1
    assert [op.peer(), sched.peer()] == ["gateway", "gateway"]


def test_every_verify_refuses_a_message_about_another_peer():
    # 0.12.0: the binding's calls take the expected name first, and refuse another.
    pk = hybrid_public(SIGNING_KEY)
    _, k0, fp0, der0 = material("c0")
    c1, _, _, _ = material("c1")

    g = Approval.new("gateway", FP_A, "operator", 100, "portal", SIGNING_KEY)
    k = Announcement.new("gateway", None, (fp0, k0), c1, 1)
    r = Receipt.new("service", "gateway", FP_B, 100, SIGNING_KEY)
    h = Handled.new("service", "gateway", FP_B, 100, SIGNING_KEY)

    def recognition(name):
        ap = nettls.approval
        ap.Recognition.Operator(g).verify(ap.Context(name, registry, None, None))

    for call, own, other in [
        (lambda name: g.verify(name, registry), "gateway", "service"),
        (recognition, "gateway", "service"),
        (lambda name: k.verify(name, None, der0), "gateway", "service"),
        (lambda name: r.verify(name, pk, FP_B), "service", "gateway"),
        (lambda name: h.verify(name, pk, FP_B), "service", "gateway"),
    ]:
        with pytest.raises(nettls.ProofInvalidError, match="was expected"):
            call(other)
        call(own)

    t = G.Trust.from_approval(G.Generation.from_der(der0))
    with pytest.raises(nettls.ProofInvalidError, match="was expected"):
        t.receive(k, "service")
    assert t.state().next() is None
    assert t.receive(k, "gateway") == G.Received.Stored

    # An operator key signs only approvals by its own operator; `portal` is not affected.
    keys = {"portal": pk, "op:bob": pk}.get
    with pytest.raises(nettls.ProofInvalidError, match="may sign only approvals by"):
        Approval.new("gateway", FP_A, "alice", 100, "op:bob", SIGNING_KEY).verify("gateway", keys)
    Approval.new("gateway", FP_A, "bob", 100, "op:bob", SIGNING_KEY).verify("gateway", keys)
    Approval.new("gateway", FP_A, "alice", 100, "portal", SIGNING_KEY).verify("gateway", keys)


# --------------------------------------------------------------------------- #
# The generations (§6.3) and restore (§6.8)
# --------------------------------------------------------------------------- #

G = nettls.generations


def test_the_two_roles_are_not_the_same():
    _, k0, fp0, der0 = material("c0")
    c1, k1, fp1, _ = material("c1")
    c2, _, fp2, _ = material("c2")
    g = G.Generations.from_approval(G.Generation.from_der(der0))
    g.receive(Announcement.new("gateway", None, (fp0, k0), c1, 1), "gateway")
    assert g.observed(fp1)
    g.receive(Announcement.new("gateway", (fp0, k0), (fp1, k1), c2, 2), "gateway")
    in_handshake = [x.fingerprint() for x in g.accepted_in_handshake()]
    assert fp1 in in_handshake and fp2 in in_handshake
    assert fp0 not in in_handshake, "previous must NOT be accepted in a handshake"
    assert g.for_signing()[0].fingerprint() == fp0


def test_receive_is_idempotent():
    _, k0, fp0, der0 = material("c0")
    c1, _, _, _ = material("c1")
    g = G.Generations.from_approval(G.Generation.from_der(der0))
    k = Announcement.new("gateway", None, (fp0, k0), c1, 1)
    assert g.receive(k, "gateway") == G.Received.Stored
    assert g.receive(k, "gateway") == G.Received.Known


def test_restored_state_accepts_double_signed_announcement():
    p0, k0, fp0, _ = material("c0")
    p1, k1, fp1, _ = material("c1")
    p2, _, _, _ = material("c2")
    g0, g1 = G.Generation.from_pem(p0), G.Generation.from_pem(p1)
    k = Announcement.new("gateway", (fp0, k0), (fp1, k1), p2, 1_700_000_000)
    # A8: an anchor-only receiver accepts what it can verify.
    assert G.Generations.from_approval(g1).receive(k, "gateway") == G.Received.Stored
    assert G.Generations.restore(g0, g1, None).receive(k, "gateway") == G.Received.Stored


def test_restored_next_accepted_in_handshake_and_promoted():
    g0, g1, g2 = (G.Generation.from_pem(material(n)[0]) for n in ("c0", "c1", "c2"))
    g = G.Generations.restore(g0, g1, g2)
    fps = [x.fingerprint() for x in g.accepted_in_handshake()]
    assert g1.fingerprint() in fps and g2.fingerprint() in fps
    assert g.observed(g2.fingerprint())
    assert g.current() == g2 and g.previous() == g1


def test_restore_rejects_impossible_states():
    g0, g1 = (G.Generation.from_pem(material(n)[0]) for n in ("c0", "c1"))
    for previous, current, nxt in [(g1, g1, None), (None, g1, g1), (g0, g1, g0)]:
        with pytest.raises(nettls.TlsError):
            G.Generations.restore(previous, current, nxt)


def test_trust_shares_its_state():
    _, k0, fp0, der0 = material("c0")
    c1, _, fp1, _ = material("c1")
    t = G.Trust.from_approval(G.Generation.from_der(der0))
    k = Announcement.new("gateway", None, (fp0, k0), c1, 1)
    assert t.receive(k, "gateway") == G.Received.Stored
    assert t.state().next().fingerprint() == fp1


# --------------------------------------------------------------------------- #
# Modes, lifetimes and warnings (M-11, M-12, M-21)
# --------------------------------------------------------------------------- #

A = nettls.announcer


def test_a_trust_failure_shows_a_value_outside_its_rule_by_its_length():
    m = A.Deviation.UnknownCertificate(observed="ab" * 32).message("peer")
    assert "(abababababababab…)" in m
    for observed in ("æøå" * 10, "a" * 15 + "ø"):
        m = A.Deviation.UnknownCertificate(observed=observed).message("peer")
        assert f"(a value of {len(observed.encode())} bytes, not a fingerprint)" in m
        assert "must go back to mode 1" in m
    m = A.Deviation.InvalidSignature("ø" * 1025).message("Gateway.Example")
    assert m.startswith("TRUST FAILURE against Gateway.Example:")
    assert "… (cut after 1024 characters; 2050 bytes in all)" in m
    m = A.Deviation.InvalidSignature("no").message("p" * 65)
    assert m.startswith("TRUST FAILURE against (a name of 65 bytes, not shown):")


def test_mode_is_never_negotiated():
    assert A.check_mode(A.Mode.Rolling, A.Mode.Rolling) == A.ModeCheck.Agree(A.Mode.Rolling)
    m = A.check_mode(A.Mode.Rolling, A.Mode.Pinning)
    assert isinstance(m, A.ModeCheck.Disagree) and not m.can_roll()
    text = m.message("peer")
    assert "rolling" in text and "pinning" in text
    assert str(A.Mode.Pinning) == "pinning"


def test_mode2_lifetime_is_thirty_days_and_backdated_one_hour(tmp_path):
    assert A.MODE2_LIFETIME_DAYS == 30
    params = A.mode2_params("x", ["x"])
    assert params.valid_days == 30
    m = nettls.TlsMaterial.load(nettls.CertSource.self_signed(params))
    assert m.not_after() - m.not_before() == 30 * A.DAY_S + 3600
    # 0.12.0: a clean load through `auto` repaired nothing.
    loaded = nettls.TlsMaterial.load(nettls.CertSource.auto(tmp_path / "tls", params))
    assert loaded.repaired() == []


def test_mode1_warns_at_thirty_days_left():
    expires = 1_000 * A.DAY_S
    assert not A.mode1_should_warn(expires - 31 * A.DAY_S, expires)
    assert A.mode1_should_warn(expires - 30 * A.DAY_S, expires)
    assert A.mode1_should_warn(expires + A.DAY_S, expires)


def test_mode1_lifetime_has_floor_and_ceiling():
    assert A.mode1_params("x", ["x"], None).valid_days == A.MODE1_DEFAULT_DAYS == 90
    assert A.mode1_params("x", ["x"], 47).valid_days == 47
    assert A.mode1_params("x", ["x"], 365).valid_days == 365
    with pytest.raises(nettls.ParamsError, match="below the floor"):
        A.mode1_params("x", ["x"], 46)
    with pytest.raises(nettls.ParamsError, match="above the ceiling"):
        A.mode1_params("x", ["x"], 366)


def test_is_valid_san_takes_a_wildcard_only_above_two_labels():
    assert nettls.is_valid_san("portal.example.no")
    assert nettls.is_valid_san("*.example.no")
    for name in ["", "*", "*.", "*.no", "example.*.no"]:
        assert not nettls.is_valid_san(name), name


def test_empty_san_list_is_rejected():
    with pytest.raises(nettls.ParamsError, match="the SAN list is empty"):
        nettls.TlsMaterial.load(nettls.CertSource.self_signed(nettls.SelfSignedParams.new("x", [])))


def test_the_kind_of_key_is_asked_for_and_read_back():
    # 0.12.0: ML-DSA-65 unless asked; the answers are Rust's.
    k = nettls.KeyKind
    assert nettls.SelfSignedParams().key == k.MlDsa65
    assert nettls.SelfSignedParams.new("x", ["x"]).key == k.MlDsa65
    assert k.of_certificate(material("x")[3]) == k.MlDsa65
    params = nettls.SelfSignedParams(key=k.EcdsaP256)
    assert params.key == k.EcdsaP256
    m = nettls.TlsMaterial.load(nettls.CertSource.self_signed(params))
    assert m.key_kind() == k.EcdsaP256
    p256 = m.cert_chain()[0]
    assert k.of_certificate(p256) == k.EcdsaP256
    # The curve OID with its last arc set to 1: an EC key on another curve.
    p256_curve = bytes.fromhex("06082a8648ce3d030107")
    assert k.of_certificate(p256.replace(p256_curve, p256_curve[:-1] + b"\x01")) is None
    assert (str(k.EcdsaP256), str(k.MlDsa65)) == ("ECDSA P-256", "ML-DSA-65")
    assert k.EcdsaP256 < k.MlDsa65
    with pytest.raises(nettls.CertificateError):
        k.of_certificate(b"not a certificate")


def test_a_broken_pin_is_an_error():
    with pytest.raises(nettls.FingerprintError):
        nettls.pinned_client_config("")


def test_transport_policy_exactly_getters_and_refusal():
    # 0.12.0: the default is TLS 1.3 with the hybrid; a program writes more.
    v, g, c = nettls.TransportVersion, nettls.TransportGroup, nettls.TransportCipher
    default = nettls.TransportPolicy()
    assert default.versions() == [v.Tls13]
    assert default.groups() == [g.X25519Mlkem768]
    assert default.ciphers() == [c.Aes256Gcm]
    wider = nettls.TransportPolicy.exactly(
        [v.Tls13, v.Tls12], [g.X25519Mlkem768, g.X25519], [c.Aes256Gcm]
    )
    assert wider.versions() == [v.Tls13, v.Tls12]
    assert wider.groups() == [g.X25519Mlkem768, g.X25519]
    with pytest.raises(nettls.ParamsError, match="no key-exchange group in the policy works on TLS 1.2"):
        nettls.TransportPolicy.exactly([v.Tls12], [g.X25519Mlkem768], [c.Aes256Gcm])


# --------------------------------------------------------------------------- #
# The schedule: alarm, retries and the countdown (M-7c, M-7d, M-7e)
# --------------------------------------------------------------------------- #

# The key pinned for every peer in these tests; their receipts are signed with SIGNING_KEY.
PEER_KEY = hybrid_public(SIGNING_KEY)


def receipt_for(peer, new_fp):
    """A receipt from `peer` to "gw" for the announcement of `new_fp`, which
    verifies against PEER_KEY."""
    return Receipt.new(peer, "gw", new_fp, 100, SIGNING_KEY)


def test_a_peer_name_outside_the_component_rule_is_refused():
    # 0.12.0
    with pytest.raises(nettls.ParamsError, match=r"peer 0: the character 'S' is outside \[a-z0-9-\]"):
        A.Schedule(["Service"], 0)
    r = A.Schedule(["service"], 0)
    with pytest.raises(nettls.ParamsError, match="outside"):
        r.add_peer("Portal")
    r.announced(0)
    assert r.waiting_for() == ["service"]


def test_alarm_fires_after_twelve_hours_not_before():
    r = A.Schedule(["service"], 0)
    r.announced(1000)
    assert not r.alarm(1000)
    assert not r.alarm(1000 + A.ALARM_AFTER_S - 1)
    assert r.alarm(1000 + A.ALARM_AFTER_S)


def test_receipt_stops_the_alarm():
    r = A.Schedule(["service"], 0)
    r.announced(1000)
    r.acked("service", receipt_for("service", FP_A), PEER_KEY, FP_A)
    assert not r.alarm(1000 + A.ALARM_AFTER_S)
    assert isinstance(r.state(), A.ChainState.Announced)
    assert r.state().waiting_for == []


def test_retries_continue_after_the_alarm():
    r = A.Schedule(["service"], 0)
    r.announced(0)
    for elapsed in (0, 15 * 60, 3600, 24 * 3600):
        assert r.next_retry(elapsed) is not None


def test_retry_cadence_is_dense_at_the_start():
    assert A.interval_after(0) == 60
    assert A.interval_after(15 * 60 - 1) == 60
    assert A.interval_after(15 * 60) == 5 * 60
    assert A.interval_after(3600 - 1) == 5 * 60
    assert A.interval_after(3600) == 3600


def test_countdown_changes_as_time_passes():
    r = A.Schedule(["service"], 0)
    r.announced(0)
    expires = 30 * A.DAY_S
    a = r.status(0, expires).countdown()
    b = r.status(10 * A.DAY_S, expires).countdown()
    assert a and b and a != b


def test_clock_drift():
    d = A.ClockDrift()
    assert d.observe(1000, 1000) == A.Drift.Normal
    assert d.observe(1000, 1000 + A.DRIFT_WARNING_S + 1) == A.Drift.Warning
    assert d.max() >= A.DRIFT_WARNING_S


def test_an_extreme_time_raises_params_error_or_warns_and_never_panics():
    i64_max, i64_min = 2**63 - 1, -(2**63)
    r = A.Schedule(["service"], 0)
    r.announced(0)
    with pytest.raises(nettls.ParamsError, match="cannot be used to schedule the next retry"):
        r.next_retry(i64_max)
    with pytest.raises(nettls.ParamsError, match="cannot be used for the countdown"):
        r.status(i64_min, i64_max)
    assert A.ClockDrift().observe(i64_max, i64_min) == A.Drift.Warning


# --------------------------------------------------------------------------- #
# Lock at rest (§8.4) and the sealed envelope (§8.5)
# --------------------------------------------------------------------------- #

L = nettls.lockbox
E = nettls.envelope


def test_lock_roundtrip_with_every_algorithm():
    for alg in (nettls.Alg.Aegis256, nettls.Alg.XChaCha20Poly1305, nettls.Alg.Aes256Gcm):
        f = L.lock_with("secret-password", b"peer registry + keys", alg)
        assert L.unlock("secret-password", f) == b"peer registry + keys"


def test_wrong_password_gives_authentication_failure():
    f = L.lock("secret-password", b"x")
    with pytest.raises(nettls.TlsError, match="wrong password"):
        L.unlock("another-password", f)


def test_wrong_format_says_it_is_the_format():
    with pytest.raises(nettls.EnvelopeError, match="unknown file format"):
        L.unlock("x", b"this is quite definitely not a locked file at all")


def test_password_over_krypto_limit_is_params():
    # 0.12.0: refused before Argon2 runs, and before the file is looked at.
    limit = krypto_py.password.MAX_PASSWORD_BYTES
    with pytest.raises(nettls.ParamsError, match=f"max {limit}"):
        L.lock("p" * (limit + 1), b"x")
    with pytest.raises(nettls.ParamsError, match=f"max {limit}"):
        L.unlock("p" * (limit + 1), b"short")


NO_LOCKED_MEMORY = """
import resource, sys
import krypto_py
import nettls_py as nettls

L = nettls.lockbox
resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, resource.getrlimit(resource.RLIMIT_MEMLOCK)[1]))
try:
    L.lock("pw", b"x")
    sys.exit(77)
except nettls.LockedMemoryError:
    pass
plaintext = bytes(krypto_py.MAX_DATA_BYTES + 1)
file = b"NETTLS\\x01\\x00" + bytes(32 + krypto_py.MAX_DATA_BYTES + 87)
for call in (
    lambda: L.lock("pw", plaintext),
    lambda: L.lock_with("pw", plaintext, nettls.Alg.Aes256Gcm),
    lambda: L.unlock("pw", file),
):
    try:
        call()
    except nettls.TlsError as e:
        print(type(e).__name__, e)
"""


def test_an_input_over_the_bound_is_refused_by_size_also_without_locked_memory():
    # A child with a memlock limit of zero cannot hold the password, so it
    # gets the size refusal only if that comes first. With CAP_IPC_LOCK, as
    # root outside a container has, no limit binds and the test is skipped.
    done = subprocess.run(
        [sys.executable, "-I", "-c", NO_LOCKED_MEMORY],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if done.returncode == 77:
        pytest.skip("no memlock limit binds this process")
    assert done.returncode == 0, done.stderr
    max_data = krypto_py.MAX_DATA_BYTES
    lock, lock_with, unlock = done.stdout.splitlines()
    for line in (lock, lock_with):
        assert line.startswith("ParamsError "), line
        assert "the plaintext was not accepted" in line, line
        assert f"secret is {max_data + 1} bytes — max {max_data}" in line, line
    assert unlock.startswith("EnvelopeError "), unlock
    assert "the locked file is too long" in unlock, unlock


def test_envelope_roundtrip_and_public_part():
    key, public = E.RecipientKey.generate()
    assert len(public) == E.XWING_PUBLIC_LEN
    assert key.public() == public
    k = E.seal(public, b"something only the recipient may see")
    assert E.open(key, k) == b"something only the recipient may see"


def test_wrong_recipient_does_not_get_in():
    _, public = E.RecipientKey.generate()
    other, _ = E.RecipientKey.generate()
    with pytest.raises(nettls.ProofInvalidError, match="not sealed to this"):
        E.open(other, E.seal(public, b"x"))


def test_envelope_wrong_format_and_length():
    key, _ = E.RecipientKey.generate_with(nettls.Kem.X25519)
    with pytest.raises(nettls.EnvelopeError, match="not a krypto HPKE envelope"):
        E.open(key, b"NETTLS\x01\x00 this is a locked file, not an envelope")
    with pytest.raises(nettls.ParamsError, match="1216 bytes, got 9"):
        E.seal(b"too short", b"x")


def test_the_envelopes_of_the_earlier_form_open_with_their_x25519_key():
    # Made by the released code, one per AEAD; an X-Wing key does not open them.
    v = json.loads((TESTVECTORS / "envelope-earlier.json").read_text())
    key = E.RecipientKey.from_bytes_with(
        bytes.fromhex(v["x25519_private_hex"]),
        bytes.fromhex(v["x25519_public_hex"]),
        nettls.Kem.X25519,
    )
    envelopes = [bytes.fromhex(e["hex"]) for e in v["envelopes"]]
    for envelope in envelopes:
        assert E.open(key, envelope) == bytes.fromhex(v["plaintext_hex"])
    xwing, _ = E.RecipientKey.generate()
    with pytest.raises(nettls.EnvelopeError, match="magic NETENV"):
        E.open(xwing, envelopes[0])


def test_an_x25519_key_is_used_by_choice():
    key, public = E.RecipientKey.generate_with(nettls.Kem.X25519)
    assert len(public) == E.X25519_LEN
    with pytest.raises(nettls.ParamsError, match="only by choice"):
        E.seal(public, b"x")
    k = E.seal_with(public, b"x", nettls.Kem.X25519)
    assert E.open(key, k) == b"x"


def test_an_existing_x25519_key_opens_what_is_sealed_to_it_by_choice():
    private = bytes([0x42] * 32)
    public = krypto_py.exchange.x25519_public(krypto_py.SecretBuf.from_vec(bytearray(private)))
    key = E.RecipientKey.from_bytes_with(private, public, nettls.Kem.X25519)
    k = E.seal_with(public, b"pair-secret", nettls.Kem.X25519)
    assert E.open(key, k) == b"pair-secret"


def test_a_recipient_key_from_its_private_key_alone():
    # 0.12.0: the public key is computed from the private key.
    private, public = krypto_py.hpke.hpke_kem_keypair()
    key = E.RecipientKey.from_private(private.expose(bytes))
    assert key.public() == public
    assert E.open(key, E.seal(public, b"pair-secret")) == b"pair-secret"
    # The private key is taken as bytes; a krypto_py.SecretBuf is refused.
    with pytest.raises(TypeError):
        E.RecipientKey.from_private(private)


def test_an_x25519_recipient_key_from_its_private_key_alone():
    # 0.12.0: the public key is the one krypto's key agreement gives.
    private = bytes([0x42] * 32)
    public = krypto_py.exchange.x25519_public(krypto_py.SecretBuf.from_vec(bytearray(private)))
    key = E.RecipientKey.from_private_with(private, nettls.Kem.X25519)
    assert key.public() == public
    k = E.seal_with(public, b"pair-secret", nettls.Kem.X25519)
    assert E.open(key, k) == b"pair-secret"
    # The private key is taken as bytes; a krypto_py.SecretBuf is refused.
    with pytest.raises(TypeError):
        E.RecipientKey.from_private_with(
            krypto_py.SecretBuf.from_vec(bytearray(private)), nettls.Kem.X25519
        )


# --------------------------------------------------------------------------- #
# Encoding (0.12.0)
# --------------------------------------------------------------------------- #


def test_der_over_the_limit_raises_encode_error():
    assert issubclass(nettls.EncodeError, nettls.TlsError)
    with pytest.raises(nettls.EncodeError, match="the DER as base64"):
        nettls.pem.encode("CERTIFICATE", bytes(krypto_py.MAX_DATA_BYTES + 1))


# --------------------------------------------------------------------------- #
# The signed support statement (capability), retired (0.12.0)
# --------------------------------------------------------------------------- #

RETIRED = (
    "nettls does not negotiate an algorithm between its ends, and the program chooses the "
    "algorithm in its own code; the signed support statement is retired, and its calls will be "
    "removed"
)


def test_the_support_statement_calls_raise_negotiation_error_with_the_retirement_text():
    cap = nettls.capability
    st = cap.SupportStatement("service", ["aes256gcm"], 1, "00")
    for call in [
        lambda: cap.SupportStatement.signed("service", [], 1, bytes(32)),
        lambda: st.verify("not a name", b""),
        lambda: cap.choose(nettls.Alg.Aegis256, None),
    ]:
        with pytest.raises(nettls.NegotiationError) as raised:
            call()
        assert str(raised.value) == RETIRED
    with pytest.raises(nettls.ParamsError):
        cap.SupportStatement.signed("service", [], 1, bytes(krypto_py.MAX_DATA_BYTES + 1))
    assert cap.alg_token(nettls.Alg.Aegis256) == "aegis256"
    assert cap.alg_from_token("aes256gcm") == nettls.Alg.Aes256Gcm


# --------------------------------------------------------------------------- #
# The announcer keeps its own state on disk (§6.11b)
# --------------------------------------------------------------------------- #


def anchor_material():
    """Generation 0: the identity the operator approved."""
    return nettls.TlsMaterial.load(nettls.CertSource.self_signed(A.mode2_params("gw", ["gw"])))


def announcer_in(path, anchor, peers=("peer",)):
    """An announcer over `path`, as a service builds one at every start."""
    resolver = nettls.RotatingResolver(anchor)
    own = A.OwnMaterial(None, (anchor.fingerprint_sha256(), anchor.anchor_pkcs8()))
    return A.Announcer.new(
        "gw", path, A.mode2_params("gw", ["gw"]), resolver, own, A.Schedule(list(peers), 0), "pw"
    )


def test_the_resolver_gives_the_certificate_it_serves_after_a_swap():
    # 0.12.0: another kind and another lifetime, so each getter tells the two apart.
    old = nettls.TlsMaterial.load(
        nettls.CertSource.self_signed(nettls.SelfSignedParams(key=nettls.KeyKind.EcdsaP256))
    )
    params = nettls.SelfSignedParams(key=nettls.KeyKind.MlDsa65)
    params.valid_days = 30
    new = nettls.TlsMaterial.load(nettls.CertSource.self_signed(params))
    resolver = nettls.RotatingResolver(old)
    resolver.swap(new)

    der = resolver.certificate_der()
    assert der == new.cert_chain()[0]
    assert nettls.KeyKind.of_certificate(der) == new.key_kind()
    assert nettls.announcement.der_from_pem(resolver.certificate_pem()) == der
    assert resolver.not_after() == new.not_after()


def test_peers_can_be_added_and_removed_while_running(tmp_path):
    anchor = anchor_material()
    a = announcer_in(tmp_path, anchor, ["peer", "gone"])
    fp = a.prepare(100).new_fingerprint()
    a.acked("peer", receipt_for("peer", fp), PEER_KEY)
    assert a.roll_if_ready(200) is None, "waits for gone"
    a.remove_peer("gone")
    a.add_peer("new")
    assert a.roll_if_ready(200) is None, "waits for new"
    a.acked("new", receipt_for("new", fp), PEER_KEY)
    assert a.roll_if_ready(200) == anchor.fingerprint_sha256()


def test_acked_verifies_the_message_before_it_strikes(tmp_path):
    # 0.12.0: the acknowledgement calls take the message and the pinned key.
    a = announcer_in(tmp_path, anchor_material(), ["peer", "other"])
    fp = a.prepare(100).new_fingerprint()
    receipt = receipt_for("peer", fp)
    with pytest.raises(nettls.ProofInvalidError, match="does not hold"):
        a.acked("peer", receipt, hybrid_public(bytes(64)))
    assert a.status(0, 0).waiting_for == ["other", "peer"]
    a.acked("peer", receipt, PEER_KEY)
    a.acked_handled("peer", Handled.new("peer", "gw", fp, 100, SIGNING_KEY), PEER_KEY)
    assert a.status(0, 0).waiting_for == ["other"]


def test_the_announcer_says_whether_its_keys_are_locked(tmp_path, capfd):
    # 0.12.0: the fact comes from a call; nothing is written to stderr.
    anchor = anchor_material()
    assert announcer_in(tmp_path / "locked", anchor).keys_locked() is True
    own = A.OwnMaterial(None, (anchor.fingerprint_sha256(), anchor.anchor_pkcs8()))
    cleartext = A.Announcer.new(
        "gw",
        tmp_path / "open",
        A.mode2_params("gw", ["gw"]),
        nettls.RotatingResolver(anchor),
        own,
        A.Schedule(["peer"], 0),
        None,
    )
    assert cleartext.keys_locked() is False
    # 0.12.0: a clean start repaired nothing.
    assert cleartext.repaired() == []
    assert capfd.readouterr().err == ""


def test_the_announcer_survives_a_restart(tmp_path):
    anchor = anchor_material()
    fp = anchor.fingerprint_sha256()
    a = announcer_in(tmp_path, anchor)
    k = a.prepare(100)
    assert a.own_trio().next_fingerprint == k.new_fingerprint()

    # A restart: the promise and who is to ack are on disk. The running
    # announcer is let go first: one announcer per directory (0.12.0).
    del a
    b = announcer_in(tmp_path, anchor)
    assert b.pending() == k
    assert b.roll_if_ready(200) is None, "no receipt yet"
    b.acked("peer", receipt_for("peer", k.new_fingerprint()), PEER_KEY)
    assert b.roll_if_ready(200) == fp
    assert b.own_trio().current_fingerprint == k.new_fingerprint()

    # Another restart: the switch is kept, and so is the 24-hour cap.
    del b
    c = announcer_in(tmp_path, anchor)
    assert c.own_trio().current_fingerprint == k.new_fingerprint()
    next_fp = c.prepare(300).new_fingerprint()
    c.acked("peer", receipt_for("peer", next_fp), PEER_KEY)
    assert c.roll_if_ready(300) is None
    assert c.roll_if_ready(200 + A.MIN_BETWEEN_ROLLS_S) is not None


def test_a_second_announcer_on_the_same_directory_is_refused_until_the_first_is_released(tmp_path):
    # 0.12.0: one announcer per directory; releasing the object releases it.
    anchor = anchor_material()
    a = announcer_in(tmp_path, anchor)
    a.prepare(100)
    with pytest.raises(nettls.IoError, match="another announcer"):
        announcer_in(tmp_path, anchor)
    del a
    assert announcer_in(tmp_path, anchor).pending() is not None


FORKED_COPY = """
import os, sys
import nettls_py as nettls
from nettls_py import announcer as A

anchor = nettls.TlsMaterial.load(nettls.CertSource.self_signed(A.mode2_params("gw", ["gw"])))
own = A.OwnMaterial(None, (anchor.fingerprint_sha256(), anchor.anchor_pkcs8()))
a = A.Announcer.new(
    "gw", sys.argv[1], A.mode2_params("gw", ["gw"]), nettls.RotatingResolver(anchor), own,
    A.Schedule(["peer"], 0), None,
)
a.prepare(100)
pid = os.fork()
if pid == 0:
    try:
        a.save_pending()
        os._exit(1)
    except nettls.IoError as e:
        os._exit(0 if "made in another process" in str(e) else 2)
    except BaseException:
        os._exit(3)
_, status = os.waitpid(pid, 0)
a.save_pending()
sys.exit(os.waitstatus_to_exitcode(status))
"""


def test_a_forked_copy_must_not_use_the_announcer(tmp_path):
    # 0.12.0: run in a fresh interpreter with one thread, where a fork is
    # safe; the forked copy is refused, and the parent goes on.
    done = subprocess.run(
        [sys.executable, "-I", "-c", FORKED_COPY, str(tmp_path / "announcer")],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr


def test_own_material_is_taken_by_the_announcer(tmp_path):
    _, key, fp, _ = material("gw")
    own = A.OwnMaterial(None, (fp, key))
    assert own.current == (fp, key)
    m = nettls.TlsMaterial.load(nettls.CertSource.self_signed(A.mode2_params("gw", ["gw"])))
    A.Announcer.new(
        "gw", tmp_path, A.mode2_params("gw", ["gw"]), nettls.RotatingResolver(m), own,
        A.Schedule([], 0), "pw",
    )
    with pytest.raises(ValueError, match="given to an Announcer"):
        own.current


def test_a_raising_gate_switches_nothing(tmp_path):
    anchor = anchor_material()
    fp = anchor.fingerprint_sha256()
    a = announcer_in(tmp_path, anchor)
    new_fp = a.prepare(100).new_fingerprint()
    a.acked("peer", receipt_for("peer", new_fp), PEER_KEY)

    def gate():
        raise RuntimeError("cannot tell")

    with pytest.raises(RuntimeError, match="cannot tell"):
        a.roll_if_ready_gated(200, gate)
    assert a.own_trio().current_fingerprint == fp
    assert a.roll_if_ready_gated(200, lambda: True) == fp


def test_follow_newer_kind_gives_the_answers_of_rust(tmp_path):
    # 0.12.0: the temporary call for the change from ECDSA P-256 to ML-DSA-65.
    params = nettls.SelfSignedParams(key=nettls.KeyKind.EcdsaP256)
    anchor = nettls.TlsMaterial.load(nettls.CertSource.self_signed(params))
    own = A.OwnMaterial(None, (anchor.fingerprint_sha256(), anchor.anchor_pkcs8()))
    a = A.Announcer.new(
        "gw", tmp_path, A.mode2_params("gw", ["gw"]), nettls.RotatingResolver(anchor), own,
        A.Schedule(["peer"], 10 * A.DAY_S), None,
    )
    same = G.Generation.from_der(anchor.cert_chain()[0])
    assert a.follow_newer_kind(same, 1000) is None
    newer = G.Generation.from_der(material("peer")[3])
    t = a.follow_newer_kind(newer, 1000)
    assert 1000 <= t <= 1300
    assert a.should_announce(t)
    assert a.follow_newer_kind(newer, 1000) == t
    with pytest.raises(nettls.ParamsError):
        a.follow_newer_kind(newer, 2**63 - 1)


# --------------------------------------------------------------------------- #
# The status report, and the version
# --------------------------------------------------------------------------- #


def test_status_report_is_the_rust_json():
    st = nettls.status
    m = nettls.TlsMaterial.load(nettls.CertSource.self_signed(A.mode2_params("gw", ["gw"])))
    g = G.Generations.from_approval(G.Generation.from_der(material("peer")[3]))
    report = st.Report.collect(m.not_before(), m, None, [st.PeerReport.from_generations("peer", g)])
    data = json.loads(report.dumps())
    assert data["version"] == nettls.VERSION
    assert data["identity"]["fingerprint_sha256"] == m.fingerprint_sha256()
    assert data["peers"][0]["state"] == "ok"
    assert data["level"] == "ok", data["headline"]  # a fresh mode 2 certificate is green
    assert report.summary().level == report.level


def test_a_peer_that_does_not_answer_is_alert():
    st = nettls.status
    m = nettls.TlsMaterial.load(nettls.CertSource.self_signed(A.mode2_params("gw", ["gw"])))
    peer = st.PeerReport.unreachable("peer", "aa" * 32)
    assert peer.state == st.PeerState.Unreachable
    report = st.Report.collect(m.not_before(), m, None, [peer])
    data = json.loads(report.dumps())
    assert data["level"] == "alert" and data["headline"] == "no answer from peer"
    assert data["peers"][0]["state"] == "unreachable"


def test_a_countdown_of_zero_does_not_make_the_report_say_expired():
    st = nettls.status
    m = nettls.TlsMaterial.load(nettls.CertSource.self_signed(A.mode2_params("gw", ["gw"])))
    report = st.Report.collect(m.not_before(), m, A.Status([], False, 0), [])
    data = json.loads(report.dumps())
    assert data["level"] == "ok" and data["headline"] == "TLS ok"
    assert data["rotation"]["seconds_until_stop"] == 0


def test_the_summary_names_no_peer_after_the_peers_are_reversed():
    st = nettls.status
    m = nettls.TlsMaterial.load(nettls.CertSource.self_signed(A.mode2_params("gw", ["gw"])))
    peers = [st.PeerReport.unreachable(name, "aa" * 32) for name in ("charlie", "echo")]
    report = st.Report.collect(m.not_before(), m, None, peers)
    assert report.headline == "no answer from charlie, echo"
    report.peers = report.peers[::-1]
    headline = report.summary().headline
    assert headline == "no answer from a peer"
    assert "charlie" not in headline and "echo" not in headline


def test_report_collect_raises_params_error_for_a_value_outside_its_rule():
    st = nettls.status
    m = nettls.TlsMaterial.load(nettls.CertSource.self_signed(A.mode2_params("gw", ["gw"])))
    peer = st.PeerReport.unreachable("x" * 64, "aa" * 32)
    st.Report.collect(m.not_before(), m, None, [peer])
    peer.name = "x" * 65
    with pytest.raises(nettls.ParamsError, match=r"peer 0: name: too long \(max 64 characters\)"):
        st.Report.collect(m.not_before(), m, None, [peer])
    peers = [st.PeerReport.unreachable(f"p{i}", "aa" * 32) for i in range(1025)]
    with pytest.raises(nettls.ParamsError, match="more than 1024 peers were given"):
        st.Report.collect(m.not_before(), m, None, peers)


def test_the_version_is_the_crates():
    manifest = (ROOT / "Cargo.toml").read_text()
    declared = re.search(r'^version\s*=\s*"([^"]+)"', manifest, re.M).group(1)
    assert nettls.VERSION == nettls.__version__ == declared
