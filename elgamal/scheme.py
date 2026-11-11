"""Криптосистема Эль-Гамаля: генерация ключей, шифрование и электронная подпись.

Параметры домена: безопасное простое p = 2q + 1 и первообразный корень g mod p.
Ключевая пара: секретный x ∈ [2, p-2], открытый y = g^x mod p.

Шифрование блока m (1 < m < p) на открытом ключе y:
    k — случайное, a = g^k mod p, b = y^k · m mod p, шифртекст (a, b).
Расшифрование секретным ключом x:
    m = b · a^(p-1-x) mod p.

Подпись сообщения M секретным ключом x (h = H(M) mod (p-1), H = SHA-256):
    k — случайное, НОД(k, p-1) = 1,
    r = g^k mod p,  s = (h - x·r) · k^(-1) mod (p-1).
Проверка подписи (r, s) открытым ключом y:
    0 < r < p, 0 < s < p-1 и  y^r · r^s ≡ g^h (mod p).
"""

from .arith import gcd, mod_inverse, mod_pow
from .primes import GenerationStats, generate_safe_prime
from .rng import SecureRandom
from .sha256 import sha256


class DomainParameters:
    """Общие параметры (p, q, g)."""

    __slots__ = ("p", "q", "g")

    def __init__(self, p: int, q: int, g: int) -> None:
        self.p, self.q, self.g = p, q, g

    @property
    def bits(self) -> int:
        return self.p.bit_length()

    def __eq__(self, other: object) -> bool:
        return (isinstance(other, DomainParameters)
                and (self.p, self.q, self.g) == (other.p, other.q, other.g))

    def __hash__(self) -> int:
        return hash((self.p, self.q, self.g))


class PublicKey:
    __slots__ = ("params", "y")

    def __init__(self, params: DomainParameters, y: int) -> None:
        self.params, self.y = params, y

    def __eq__(self, other: object) -> bool:
        return isinstance(other, PublicKey) and (self.params, self.y) == (other.params, other.y)

    def __hash__(self) -> int:
        return hash((self.params, self.y))


class PrivateKey:
    __slots__ = ("params", "x")

    def __init__(self, params: DomainParameters, x: int) -> None:
        self.params, self.x = params, x

    def public_key(self) -> PublicKey:
        return PublicKey(self.params, mod_pow(self.params.g, self.x, self.params.p))


class KeyPair:
    __slots__ = ("private", "public")

    def __init__(self, private: PrivateKey) -> None:
        self.private = private
        self.public = private.public_key()


# --------------------------------------------------------------------------- #
#                              Генерация ключей                               #
# --------------------------------------------------------------------------- #

def find_primitive_root(p: int, q: int, rng: SecureRandom) -> int:
    """Первообразный корень по модулю безопасного простого p = 2q + 1.

    Порядок Z_p* = 2q, его простые делители — 2 и q. Элемент g — образующая,
    если g^2 ≠ 1 и g^q ≠ 1 (mod p).
    """
    while True:
        g = rng.randint(2, p - 2)
        if mod_pow(g, 2, p) != 1 and mod_pow(g, q, p) != 1:
            return g


def generate_domain(bits: int, rng: SecureRandom,
                    stats: GenerationStats | None = None) -> DomainParameters:
    p, q = generate_safe_prime(bits, rng, stats)
    return DomainParameters(p, q, find_primitive_root(p, q, rng))


def generate_keypair(params: DomainParameters, rng: SecureRandom) -> KeyPair:
    x = rng.randint(2, params.p - 2)
    return KeyPair(PrivateKey(params, x))


# --------------------------------------------------------------------------- #
#                         Шифрование / расшифрование                          #
# --------------------------------------------------------------------------- #

class EncryptionStep:
    """Шифрование одного блока — для вывода промежуточных значений."""

    __slots__ = ("m", "k", "a", "b")

    def __init__(self, m: int, k: int, a: int, b: int) -> None:
        self.m, self.k, self.a, self.b = m, k, a, b


def encrypt_block(m: int, key: PublicKey, rng: SecureRandom) -> EncryptionStep:
    p, g = key.params.p, key.params.g
    if not 0 < m < p:
        raise ValueError("блок открытого текста должен удовлетворять 0 < m < p")
    k = rng.randint(2, p - 2)  # новый сеансовый k для каждого блока
    a = mod_pow(g, k, p)
    b = mod_pow(key.y, k, p) * m % p
    return EncryptionStep(m, k, a, b)


def decrypt_block(a: int, b: int, key: PrivateKey) -> int:
    p = key.params.p
    if not (0 < a < p and 0 <= b < p):
        raise ValueError("компоненты шифртекста вне диапазона [1, p)")
    return b * mod_pow(a, p - 1 - key.x, p) % p


def block_payload_size(p: int) -> int:
    """Сколько байт полезных данных помещается в блок (1 байт — маркер)."""
    return (p.bit_length() - 1) // 8 - 1


def bytes_to_blocks(data: bytes, p: int) -> list[int]:
    """Разбиение на блоки m < p. Каждый блок = 0x01 || фрагмент (маркер сохраняет
    ведущие нулевые байты и позволяет обнаружить повреждение при расшифровании)."""
    size = block_payload_size(p)
    if size < 1:
        raise ValueError("модуль p слишком мал (нужно не менее 17 бит)")
    return [int.from_bytes(b"\x01" + data[i:i + size], "big")
            for i in range(0, len(data), size)]


def blocks_to_bytes(blocks: list[int], p: int | None = None) -> tuple[bytes, list[int]]:
    """Сборка байтов из блоков. Возвращает (данные, номера повреждённых блоков).

    Без p повреждённый блок (нет маркера 0x01) — ошибка ValueError.
    С p повреждённые блоки восстанавливаются «как есть» (младшие байты),
    чтобы получатель увидел искажённый текст и проверка подписи его отвергла.
    """
    out = bytearray()
    damaged: list[int] = []
    for idx, m in enumerate(blocks, 1):
        raw = m.to_bytes((m.bit_length() + 7) // 8, "big")
        if raw and raw[0] == 0x01:
            out += raw[1:]
            continue
        if p is None:
            raise ValueError(f"блок {idx} повреждён: нет маркера 0x01 "
                             "(неверный ключ или искажённый шифртекст)")
        damaged.append(idx)
        size = block_payload_size(p)
        out += (m % (1 << (8 * size))).to_bytes(size, "big")
    return bytes(out), damaged


def encrypt(data: bytes, key: PublicKey, rng: SecureRandom) -> list[EncryptionStep]:
    return [encrypt_block(m, key, rng) for m in bytes_to_blocks(data, key.params.p)]


def decrypt(blocks: list[tuple[int, int]], key: PrivateKey) -> tuple[list[int], bytes]:
    plain = [decrypt_block(a, b, key) for a, b in blocks]
    return plain, blocks_to_bytes(plain)[0]


# --------------------------------------------------------------------------- #
#                           Электронная подпись                               #
# --------------------------------------------------------------------------- #

class Signature:
    __slots__ = ("r", "s")

    def __init__(self, r: int, s: int) -> None:
        self.r, self.s = r, s


class SigningTrace:
    """Промежуточные значения подписания."""

    __slots__ = ("digest", "h", "k", "k_inv", "signature")

    def __init__(self, digest: bytes, h: int, k: int, k_inv: int, signature: Signature) -> None:
        self.digest, self.h, self.k, self.k_inv, self.signature = digest, h, k, k_inv, signature


class VerificationResult:
    __slots__ = ("valid", "digest", "h", "lhs", "rhs", "reason")

    def __init__(self, valid: bool, digest: bytes, h: int, lhs: int | None,
                 rhs: int | None, reason: str) -> None:
        self.valid, self.digest, self.h = valid, digest, h
        self.lhs, self.rhs, self.reason = lhs, rhs, reason


def message_digest(data: bytes, p: int) -> tuple[bytes, int]:
    digest = sha256(data)
    return digest, int.from_bytes(digest, "big") % (p - 1)


def sign(data: bytes, key: PrivateKey, rng: SecureRandom) -> SigningTrace:
    p, g, x = key.params.p, key.params.g, key.x
    digest, h = message_digest(data, p)
    while True:
        k = rng.randint(2, p - 2)
        if gcd(k, p - 1) != 1:
            continue
        r = mod_pow(g, k, p)
        k_inv = mod_inverse(k, p - 1)
        s = (h - x * r) * k_inv % (p - 1)
        if s != 0:  # при s = 0 подпись не зависела бы от k — выбираем новое k
            return SigningTrace(digest, h, k, k_inv, Signature(r, s))


def verify(data: bytes, signature: Signature, key: PublicKey) -> VerificationResult:
    p, g, y = key.params.p, key.params.g, key.y
    r, s = signature.r, signature.s
    digest, h = message_digest(data, p)
    if not 0 < r < p:
        return VerificationResult(False, digest, h, None, None, "r вне диапазона (0, p)")
    if not 0 < s < p - 1:
        return VerificationResult(False, digest, h, None, None, "s вне диапазона (0, p-1)")
    lhs = mod_pow(y, r, p) * mod_pow(r, s, p) % p
    rhs = mod_pow(g, h, p)
    if lhs == rhs:
        return VerificationResult(True, digest, h, lhs, rhs, "y^r · r^s ≡ g^h (mod p)")
    return VerificationResult(False, digest, h, lhs, rhs, "y^r · r^s ≢ g^h (mod p)")
