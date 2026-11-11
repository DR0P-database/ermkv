"""Криптографический генератор псевдослучайных чисел на основе собственного SHA-256.

Схема — упрощённый Hash_DRBG (NIST SP 800-90A):
    блок_i  = SHA-256(0x00 || K || счётчик)
    после каждого запроса ключ обновляется: K = SHA-256(0x01 || K)
(обновление ключа даёт «прямую секретность»: утечка текущего состояния
не раскрывает ранее выданные числа).

Энтропия для начального зерна собирается без модулей os/random/secrets:
  * /dev/urandom через встроенную функцию open() (если доступен);
  * адреса только что созданных объектов (id) — зависят от ASLR;
  * рандомизированный на каждый запуск интерпретатора hash() строк.
"""

from .sha256 import sha256


def gather_entropy() -> bytes:
    parts: list[bytes] = []
    try:
        with open("/dev/urandom", "rb") as device:
            parts.append(device.read(64))
    except OSError:
        pass
    probes = [object() for _ in range(32)]
    parts.append(repr([id(o) for o in probes]).encode())
    parts.append(repr((hash("elgamal-seed"), hash(b"x".hex()), id(parts))).encode())
    return b"".join(parts)


class SecureRandom:
    """ГПСЧ: случайные байты, биты и числа в диапазоне."""

    __slots__ = ("_key", "_counter")

    def __init__(self, seed: bytes | None = None) -> None:
        material = gather_entropy() if seed is None else seed
        self._key = sha256(b"\x02" + material)
        self._counter = 0

    def reseed(self, extra: bytes) -> None:
        """Подмешать дополнительную энтропию."""
        self._key = sha256(b"\x03" + self._key + extra)

    def random_bytes(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            self._counter += 1
            out += sha256(b"\x00" + self._key + self._counter.to_bytes(8, "big"))
        self._key = sha256(b"\x01" + self._key)
        return bytes(out[:n])

    def randbits(self, k: int) -> int:
        """Случайное число из k бит: 0 <= r < 2^k."""
        if k <= 0:
            return 0
        n_bytes = (k + 7) // 8
        return int.from_bytes(self.random_bytes(n_bytes), "big") >> (8 * n_bytes - k)

    def randbelow(self, n: int) -> int:
        """Равномерно распределённое число 0 <= r < n (метод отбраковки)."""
        if n <= 0:
            raise ValueError("n должно быть положительным")
        k = n.bit_length()
        while True:
            r = self.randbits(k)
            if r < n:
                return r

    def randint(self, a: int, b: int) -> int:
        """Равномерно распределённое число a <= r <= b."""
        if a > b:
            raise ValueError("пустой диапазон")
        return a + self.randbelow(b - a + 1)
