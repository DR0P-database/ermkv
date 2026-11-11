"""Хэш-функция SHA-256 (FIPS 180-4), реализованная с нуля.

Константы не «зашиты» вручную, а вычисляются по определению стандарта:
  H0 — первые 32 бита дробных частей квадратных корней первых 8 простых;
  K  — первые 32 бита дробных частей кубических корней первых 64 простых.
"""

from .arith import iroot

_MASK32 = 0xFFFFFFFF


def _first_primes(count: int) -> list[int]:
    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        if all(candidate % p for p in primes if p * p <= candidate):
            primes.append(candidate)
        candidate += 1
    return primes


def _frac_root_bits(p: int, k: int) -> int:
    # floor(frac(p^(1/k)) * 2^32) == floor((p * 2^(32k))^(1/k)) mod 2^32
    return iroot(p << (32 * k), k) & _MASK32


_PRIMES = _first_primes(64)
_H0 = tuple(_frac_root_bits(p, 2) for p in _PRIMES[:8])
_K = tuple(_frac_root_bits(p, 3) for p in _PRIMES)


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _compress(state: list[int], block: bytes) -> None:
    w = [int.from_bytes(block[4 * i:4 * i + 4], "big") for i in range(16)]
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & _MASK32)

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + s1 + ch + _K[i] + w[i]) & _MASK32
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & _MASK32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & _MASK32, c, b, a, (t1 + t2) & _MASK32

    for i, v in enumerate((a, b, c, d, e, f, g, h)):
        state[i] = (state[i] + v) & _MASK32


def sha256(data: bytes) -> bytes:
    """Возвращает 32-байтовый дайджест SHA-256."""
    message = bytearray(data)
    bit_len = len(data) * 8
    message.append(0x80)
    message.extend(b"\x00" * ((56 - len(message) % 64) % 64))
    message.extend(bit_len.to_bytes(8, "big"))

    state = list(_H0)
    for offset in range(0, len(message), 64):
        _compress(state, bytes(message[offset:offset + 64]))
    return b"".join(v.to_bytes(4, "big") for v in state)


def sha256_hex(data: bytes) -> str:
    return sha256(data).hex()
