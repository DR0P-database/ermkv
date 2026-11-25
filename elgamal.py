"""
Схема Эль-Гамаля: генерация ключей, шифрование, электронная подпись.

У каждого абонента:
  p — большое простое (p = 2q + 1), g — первообразный корень по модулю p;
  пара ключей для ПОДПИСИ:     x_sign (секретный), y_sign = g^x_sign mod p;
  пара ключей для ШИФРОВАНИЯ:  x_enc  (секретный), y_enc  = g^x_enc  mod p.
Собеседнику отправляются только открытые p, g, y_sign, y_enc.
"""

from primes import (find_generator, gcd, generate_safe_prime, is_prime, mod_inverse,
                    mod_pow, random_range)
from sha256 import sha256


class Keys:
    """Ключи одного абонента. У ключей собеседника x_sign и x_enc равны None."""

    def __init__(self, p, g, y_sign, y_enc, x_sign=None, x_enc=None):
        self.p, self.g = p, g
        self.y_sign, self.y_enc = y_sign, y_enc
        self.x_sign, self.x_enc = x_sign, x_enc


def generate_keys(bits):
    """Шаг 3 задания: генерация ключей."""
    p, q, _ = generate_safe_prime(bits)
    g = find_generator(p, q)
    x_sign = random_range(2, p - 2)
    x_enc = random_range(2, p - 2)
    return Keys(p, g,
                y_sign=mod_pow(g, x_sign, p), y_enc=mod_pow(g, x_enc, p),
                x_sign=x_sign, x_enc=x_enc)


# ---------------------------------------------------------------------------
# Пересылка открытых ключей (в виде текста)
# ---------------------------------------------------------------------------

def public_keys_to_text(keys):
    return (f"p = {keys.p}\n"
            f"g = {keys.g}\n"
            f"y_sign = {keys.y_sign}\n"
            f"y_enc = {keys.y_enc}")


def public_keys_from_text(text):
    """Разобрать присланные ключи и проверить, что они разумные."""
    values = {}
    for line in text.splitlines():
        if "=" in line:
            name, value = line.split("=")
            values[name.strip()] = int(value)
    keys = Keys(values["p"], values["g"], values["y_sign"], values["y_enc"])
    if not is_prime(keys.p):
        raise ValueError("присланное p не простое")
    for v in (keys.g, keys.y_sign, keys.y_enc):
        if not 1 < v < keys.p - 1:
            raise ValueError("число в ключе вне диапазона (1, p-1)")
    return keys


# ---------------------------------------------------------------------------
# Текст ↔ числа
# ---------------------------------------------------------------------------

def block_size(p):
    """Сколько байт текста помещается в один блок (блок должен быть < p)."""
    return (p.bit_length() - 1) // 8 - 1


def text_to_numbers(text, p):
    """Текст → байты UTF-8 → блоки → числа.

    В начало каждого блока дописываем байт 0x01 («маркер»), чтобы
    не потерять нулевые байты в начале блока при переводе в число.
    """
    data = text.encode("utf-8")
    size = block_size(p)
    numbers = []
    for i in range(0, len(data), size):
        m = 1
        for byte in data[i:i + size]:
            m = m * 256 + byte
        numbers.append(m)
    return numbers


def numbers_to_text(numbers):
    """Обратное преобразование: числа → байты → текст."""
    data = []
    for m in numbers:
        chunk = []
        while m >= 256:              # всё, кроме маркера в старшем разряде
            chunk.append(m % 256)
            m //= 256
        data.extend(reversed(chunk))
    return bytes(data).decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Шифрование (ключом ПОЛУЧАТЕЛЯ) и расшифрование (своим секретным ключом)
# ---------------------------------------------------------------------------

def encrypt(text, receiver):
    """Каждый блок m превращается в пару (a, b):
         k — случайное, свое для каждого блока;
         a = g^k mod p,  b = m · y^k mod p.
    """
    p, g, y = receiver.p, receiver.g, receiver.y_enc
    blocks = []
    for m in text_to_numbers(text, p):
        k = random_range(2, p - 2)
        a = mod_pow(g, k, p)
        b = m * mod_pow(y, k, p) % p
        blocks.append((a, b))
    return blocks


def decrypt(blocks, me):
    """m = b · (a^x)^(-1) mod p.

    a^x = g^(k·x) = y^k — та самая «маска», на которую умножили m.
    Обратный к a^x считаем как a^(p-1-x): по малой теореме Ферма a^(p-1) = 1.
    """
    p, x = me.p, me.x_enc
    numbers = [b * mod_pow(a, p - 1 - x, p) % p for a, b in blocks]
    return numbers_to_text(numbers)


# ---------------------------------------------------------------------------
# Электронная подпись (своим секретным ключом) и её проверка
# ---------------------------------------------------------------------------

def message_hash(text, p):
    """h = SHA-256(текст) mod (p - 1)."""
    return sha256(text.encode("utf-8")) % (p - 1)


def sign(text, me):
    """Подпись (r, s):
         k — случайное, НОД(k, p-1) = 1 (иначе нет обратного к k);
         r = g^k mod p;
         s = (h - x·r) · k^(-1) mod (p - 1).
    """
    p, g, x = me.p, me.g, me.x_sign
    h = message_hash(text, p)
    while True:
        k = random_range(2, p - 2)
        if gcd(k, p - 1) != 1:
            continue
        r = mod_pow(g, k, p)
        s = (h - x * r) * mod_inverse(k, p - 1) % (p - 1)
        if s != 0:
            return r, s


def verify(text, signature, sender):
    """Подпись верна, если  y^r · r^s ≡ g^h (mod p).

    Почему: y^r · r^s = g^(x·r) · g^(k·s) = g^(x·r + k·s),
    а k·s ≡ h - x·r (mod p-1), значит показатель ≡ h.
    """
    r, s = signature
    p, g, y = sender.p, sender.g, sender.y_sign
    if not (0 < r < p and 0 < s < p - 1):
        return False
    h = message_hash(text, p)
    return mod_pow(y, r, p) * mod_pow(r, s, p) % p == mod_pow(g, h, p)


# ---------------------------------------------------------------------------
# Пакет «шифртекст + подпись» в текстовом виде
# ---------------------------------------------------------------------------

def packet_to_text(blocks, signature):
    lines = ["ШИФРТЕКСТ (a b):"]
    lines += [f"{a} {b}" for a, b in blocks]
    lines += ["ПОДПИСЬ (r s):", f"{signature[0]} {signature[1]}"]
    return "\n".join(lines)


def packet_from_text(text):
    blocks, signature, part = [], None, None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("ШИФРТЕКСТ"):
            part = "cipher"
        elif line.startswith("ПОДПИСЬ"):
            part = "signature"
        elif line:
            x, y = line.split()
            if part == "cipher":
                blocks.append((int(x), int(y)))
            elif part == "signature":
                signature = (int(x), int(y))
    if not blocks or signature is None:
        raise ValueError("пакет повреждён: нет шифртекста или подписи")
    return blocks, signature
