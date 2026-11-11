"""Тесты криптоядра. Эталоны (hashlib, встроенный pow) используются только здесь."""

import hashlib

import pytest

from elgamal.arith import ext_gcd, iroot, jacobi, mod_inverse, mod_pow
from elgamal.primes import (fermat_test, generate_prime, generate_safe_prime,
                            is_probable_prime, miller_rabin_test, sieve_of_eratosthenes,
                            solovay_strassen_test, trial_division_test)
from elgamal.protocol import (Channel, Packet, Participant, ProtocolError, PublicBundle,
                              distribute_keys, receive_message, send_message)
from elgamal.rng import SecureRandom
from elgamal.scheme import (Signature, blocks_to_bytes, bytes_to_blocks, decrypt, encrypt,
                            generate_domain, generate_keypair, sign, verify)
from elgamal.sha256 import sha256

CARMICHAEL = 1296005097246682578520326409  # 600000787 · 1200001573 · 1800002359


@pytest.fixture
def rng() -> SecureRandom:
    return SecureRandom(b"deterministic test seed")


# ------------------------------------------------------------------ arith / sha
@pytest.mark.parametrize("data", [b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 64,
                                  b"x" * 1000, "Привет, Боб!".encode()])
def test_sha256_matches_reference(data: bytes) -> None:
    assert sha256(data) == hashlib.sha256(data).digest()


def test_mod_pow_matches_builtin(rng: SecureRandom) -> None:
    for _ in range(200):
        m = rng.randbits(300) | 1
        b, e = rng.randbits(310), rng.randbits(rng.randint(0, 400))
        assert mod_pow(b, e, m) == pow(b, e, m)
    assert mod_pow(3, -1, 7) == 5


def test_inverse_gcd_root_jacobi() -> None:
    d, x, y = ext_gcd(240, 46)
    assert d == 2 and 240 * x + 46 * y == 2
    assert mod_inverse(17, 3120) * 17 % 3120 == 1
    with pytest.raises(ValueError):
        mod_inverse(6, 9)
    for n in (0, 1, 15, 16, 17, 10**40 + 12345):
        r = iroot(n, 2)
        assert r * r <= n < (r + 1) ** 2
        c = iroot(n, 3)
        assert c ** 3 <= n < (c + 1) ** 3
    assert [jacobi(a, 7) for a in range(1, 7)] == [1, 1, -1, 1, -1, -1]
    assert jacobi(6, 15) == 0


def test_rng_range(rng: SecureRandom) -> None:
    values = {rng.randint(3, 7) for _ in range(300)}
    assert values == {3, 4, 5, 6, 7}
    assert rng.randbits(77).bit_length() <= 77
    assert SecureRandom(b"s").random_bytes(40) == SecureRandom(b"s").random_bytes(40)
    assert SecureRandom().random_bytes(32) != SecureRandom().random_bytes(32)


# ------------------------------------------------------------------ primes
def test_sieve() -> None:
    assert sieve_of_eratosthenes(30) == [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]


@pytest.mark.parametrize("n", [2, 3, 5, 97, 7919, (1 << 61) - 1, (1 << 127) - 1])
def test_primes_pass_all_tests(n: int, rng: SecureRandom) -> None:
    for result in (fermat_test(n, 20, rng), miller_rabin_test(n, 20, rng),
                   solovay_strassen_test(n, 20, rng)):
        assert result.is_prime
    assert trial_division_test(n).is_prime


@pytest.mark.parametrize("n", [0, 1, 4, 9, 91, 7917, (1 << 128) + 1, 2**61 * 3 - 3])
def test_composites_rejected(n: int, rng: SecureRandom) -> None:
    assert not miller_rabin_test(n, 20, rng).is_prime
    assert not solovay_strassen_test(n, 20, rng).is_prime
    assert not is_probable_prime(n, rng)


def test_carmichael_fools_fermat_only(rng: SecureRandom) -> None:
    assert fermat_test(CARMICHAEL, 20, rng).is_prime          # тест Ферма обманут
    assert not miller_rabin_test(CARMICHAEL, 20, rng).is_prime
    assert not solovay_strassen_test(CARMICHAEL, 20, rng).is_prime
    td = trial_division_test(CARMICHAEL)
    assert td.is_prime and not td.certain                       # делители > 10^6


def test_trial_division_finds_divisor() -> None:
    r = trial_division_test(1009 * 1013)
    assert not r.is_prime and "1009" in r.detail


@pytest.mark.parametrize("bits", [8, 16, 20, 21, 64, 256])
def test_generate_prime(bits: int, rng: SecureRandom) -> None:
    p = generate_prime(bits, rng)
    assert p.bit_length() == bits and is_probable_prime(p, rng)


@pytest.mark.parametrize("bits", [8, 20, 24, 128])
def test_generate_safe_prime(bits: int, rng: SecureRandom) -> None:
    p, q = generate_safe_prime(bits, rng)
    assert p == 2 * q + 1 and p.bit_length() == bits
    assert is_probable_prime(p, rng) and is_probable_prime(q, rng)


# ------------------------------------------------------------------ ElGamal
@pytest.fixture(scope="module")
def domain():
    return generate_domain(128, SecureRandom(b"domain"))


def test_generator_is_primitive_root(domain) -> None:
    p, q, g = domain.p, domain.q, domain.g
    assert pow(g, 2, p) != 1 and pow(g, q, p) != 1 and pow(g, 2 * q, p) == 1


@pytest.mark.parametrize("data", [b"\x00\x00leading zeros", "Документ № 1".encode(),
                                  bytes(range(256))])
def test_encrypt_decrypt_roundtrip(domain, data: bytes, rng: SecureRandom) -> None:
    kp = generate_keypair(domain, rng)
    steps = encrypt(data, kp.public, rng)
    assert len(steps) == len(bytes_to_blocks(data, domain.p))
    _, recovered = decrypt([(s.a, s.b) for s in steps], kp.private)
    assert recovered == data


def test_wrong_key_detected(domain, rng: SecureRandom) -> None:
    kp, other = generate_keypair(domain, rng), generate_keypair(domain, rng)
    steps = encrypt(b"secret", kp.public, rng)
    with pytest.raises(ValueError):
        decrypt([(s.a, s.b) for s in steps], other.private)
    with pytest.raises(ValueError):
        blocks_to_bytes([0x02FF])
    assert blocks_to_bytes([0x02FF], 1 << 40)[1] == [1]


def test_sign_verify(domain, rng: SecureRandom) -> None:
    kp = generate_keypair(domain, rng)
    trace = sign(b"document", kp.private, rng)
    assert verify(b"document", trace.signature, kp.public).valid
    assert not verify(b"documenT", trace.signature, kp.public).valid
    sig = trace.signature
    assert not verify(b"document", Signature(sig.r, sig.s + 1), kp.public).valid
    assert not verify(b"document", Signature(0, sig.s), kp.public).valid
    other = generate_keypair(domain, rng)
    assert not verify(b"document", sig, other.public).valid


# ------------------------------------------------------------------ protocol
@pytest.fixture(scope="module")
def parties():
    rng = SecureRandom(b"protocol")
    alice, bob = Participant("Алиса"), Participant("Боб")
    alice.generate_keys(128, rng)
    bob.generate_keys(128, rng)
    distribute_keys([alice, bob], Channel(), rng)
    return alice, bob


def test_full_exchange(parties, rng: SecureRandom) -> None:
    alice, bob = parties
    assert "Боб" in alice.keyring and "Алиса" in bob.keyring
    text = "Боб, привет! Договор № 42, сумма 1 000 000 руб."
    report = send_message(alice, "Боб", text, rng)
    received = receive_message(bob, report.packet.serialize())
    assert received.ok and received.text == text
    back = receive_message(alice, send_message(bob, "Алиса", "ответ", rng).packet.serialize())
    assert back.ok and back.text == "ответ"


def test_tampering_detected(parties, rng: SecureRandom) -> None:
    alice, bob = parties
    armored = send_message(alice, "Боб", "pay 100", rng).packet.serialize()
    lines = armored.splitlines()
    for i, ln in enumerate(lines):
        if ln.startswith("Signature-S"):
            last = ln[-1]
            lines[i] = ln[:-1] + ("0" if last != "0" else "1")
    assert not receive_message(bob, "\n".join(lines)).ok

    pkt = Packet.parse(armored)
    a, b = pkt.blocks[0]
    pkt.blocks[0] = (a, b ^ 1)
    assert not receive_message(bob, pkt.serialize()).ok


def test_protocol_errors(parties, rng: SecureRandom) -> None:
    alice, bob = parties
    stranger = Participant("Ева")
    with pytest.raises(ProtocolError):
        send_message(stranger, "Боб", "x", rng)
    assert receive_message(bob, "garbage").error
    armored = send_message(alice, "Боб", "x", rng).packet.serialize()
    assert receive_message(alice, armored).error   # адресовано не Алисе


def test_bundle_validation(parties, rng: SecureRandom) -> None:
    alice, _ = parties
    bundle = alice.public_bundle()
    parsed = PublicBundle.parse(bundle.serialize())
    assert parsed.fingerprint() == bundle.fingerprint()
    assert parsed.validate(rng) == []
    bad = bundle.serialize().replace(f"P: {bundle.params.p:X}", f"P: {bundle.params.p + 2:X}")
    assert PublicBundle.parse(bad).validate(rng)
