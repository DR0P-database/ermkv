"""
Схема Эль-Гамаля: шифрование и электронная подпись (с хешем SHA-256).

Это ДВЕ РАЗНЫЕ операции с разными ключами:
  * шифрование прячет текст — шифруют открытым ключом ПОЛУЧАТЕЛЯ (y_enc),
    расшифровывает только он своим секретным x_enc;
  * подпись доказывает автора и целостность — подписывают СВОИМ секретным x_sign,
    проверяют открытым y_sign отправителя. Подпись — не «зашифрованный хеш»,
    а пара чисел (r, s), вычисленная из хеша.

У каждого абонента:
  p — большое простое (p = 2q + 1), g — первообразный корень по модулю p;
  пара ключей для ПОДПИСИ:     x_sign (секретный), y_sign = g^x_sign mod p;
  пара ключей для ШИФРОВАНИЯ:  x_enc  (секретный), y_enc  = g^x_enc  mod p.
Собеседнику отправляются только открытые p, g, y_sign, y_enc.

По сети идёт пакет из трёх частей:
  зашифрованный текст (пары a b) + хеш H = SHA-256(исходного текста) + подпись (r, s).
"""

from primes import (CARMICHAEL, check_prime, fermat_test, find_generator, gcd,
                    generate_safe_prime, is_prime, miller_rabin_test, mod_inverse,
                    mod_pow, note, random_range, short)
from sha256 import sha256


class Keys:
    """Ключи одного абонента. У ключей собеседника q и оба x равны None."""

    def __init__(self, p, q, g, y_sign, y_enc, x_sign=None, x_enc=None):
        self.p, self.q, self.g = p, q, g
        self.y_sign, self.y_enc = y_sign, y_enc
        self.x_sign, self.x_enc = x_sign, x_enc


def generate_keys(bits, log=None):
    """Шаг 3 задания: генерация ключей. Ход генерации пишется в log."""
    p, q, _ = generate_safe_prime(bits, log)
    note(log, "")
    note(log, f"q = {q}   ({q.bit_length()} бит)")
    note(log, f"p = 2q + 1 = {p}   ({p.bit_length()} бит)")

    if log is not None:          # подробная повторная проверка — только для показа
        for name, n in (("q", q), ("p", p)):
            note(log, "")
            note(log, f"===== Проверка {name} на простоту =====")
            check_prime(n, 5, log)
        note(log, "")
        note(log, "===== Зачем нужен Миллер — Рабин: число Кармайкла =====")
        note(log, f"n = {CARMICHAEL} = 600000787 · 1200001573 · 1800002359 (составное)")
        note(log, "Тест Ферма:")
        fermat_test(CARMICHAEL, 3, log)
        note(log, "Тест Миллера — Рабина:")
        miller_rabin_test(CARMICHAEL, 3, log)
        note(log, "→ Ферма обманут, Миллер — Рабин — нет. p и q прошли Миллера — Рабина,")
        note(log, "  значит они не числа Кармайкла.")

    note(log, "")
    note(log, "===== Первообразный корень g (g² ≠ 1 и g^q ≠ 1 по модулю p) =====")
    g = find_generator(p, q, log)
    x_sign = random_range(2, p - 2)
    x_enc = random_range(2, p - 2)
    keys = Keys(p, q, g, mod_pow(g, x_sign, p), mod_pow(g, x_enc, p), x_sign, x_enc)
    note(log, "")
    note(log, "===== Ключи =====")
    note(log, f"g = {g}")
    note(log, "Для подписи:")
    note(log, f"  x_sign = {x_sign}   — секретный (случайное от 2 до p−2)")
    note(log, f"  y_sign = g^x_sign mod p = {keys.y_sign}   — открытый")
    note(log, "Для шифрования:")
    note(log, f"  x_enc = {x_enc}   — секретный (случайное от 2 до p−2)")
    note(log, f"  y_enc = g^x_enc mod p = {keys.y_enc}   — открытый")
    return keys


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
    keys = Keys(values["p"], None, values["g"], values["y_sign"], values["y_enc"])
    if not is_prime(keys.p):
        raise ValueError("присланное p не простое")
    for v in (keys.g, keys.y_sign, keys.y_enc):
        if not 1 < v < keys.p - 1:
            raise ValueError("число в ключе вне диапазона (1, p-1)")
    return keys


# ---------------------------------------------------------------------------
# Текст ↔ числа (шифровать можно только числа меньше p)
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
# Шифрование (открытым ключом ПОЛУЧАТЕЛЯ) и расшифрование (своим секретным)
# ---------------------------------------------------------------------------

def encrypt(text, receiver, log=None):
    """Каждый блок m превращается в пару (a, b):
         k — случайное, своё для каждого блока;
         a = g^k mod p          — «подсказка» для получателя;
         b = m · y_enc^k mod p  — блок под «маской» y_enc^k.
    Возвращает список пар — это и есть зашифрованный текст.
    """
    p, g, y = receiver.p, receiver.g, receiver.y_enc
    numbers = text_to_numbers(text, p)
    note(log, f"Текст → {len(numbers)} блок(ов) по {block_size(p)} байт, ключ y_enc получателя")
    blocks = []
    for i, m in enumerate(numbers, 1):
        k = random_range(2, p - 2)
        a = mod_pow(g, k, p)
        b = m * mod_pow(y, k, p) % p
        blocks.append((a, b))
        note(log, f"  блок {i}: m = {short(m)},  k = {short(k)}")
        note(log, f"    a = g^k mod p = {short(a)}")
        note(log, f"    b = m·y^k mod p = {short(b)}")
    return blocks


def decrypt(blocks, me, log=None):
    """m = b · (a^x)^(-1) mod p.

    a^x = g^(k·x) = y^k — та самая «маска», на которую умножили m.
    Обратный к a^x считаем как a^(p-1-x): по малой теореме Ферма a^(p-1) = 1.
    """
    p, x = me.p, me.x_enc
    note(log, f"Расшифрование своим x_enc: {len(blocks)} блок(ов)")
    numbers = []
    for i, (a, b) in enumerate(blocks, 1):
        m = b * mod_pow(a, p - 1 - x, p) % p
        numbers.append(m)
        note(log, f"  блок {i}: m = b · a^(p−1−x) mod p = {short(m)}")
    return numbers_to_text(numbers)


def blocks_to_text(blocks):
    """Зашифрованный текст в окне и в пакете: по строке «a b» на блок."""
    return "\n".join(f"{a} {b}" for a, b in blocks)


def blocks_from_text(text):
    blocks = []
    for line in text.splitlines():
        if line.strip():
            parts = line.split()
            if len(parts) != 2:
                raise ValueError("в каждой строке зашифрованного текста должно быть два числа: a b")
            blocks.append((int(parts[0]), int(parts[1])))
    if not blocks:
        raise ValueError("зашифрованный текст пуст")
    return blocks


# ---------------------------------------------------------------------------
# Хеш
# ---------------------------------------------------------------------------

def hash_message(text):
    """H = SHA-256(текст) — число длиной 256 бит."""
    return sha256(text.encode("utf-8"))


def hash_hex(H):
    """Хеш в виде 64 шестнадцатеричных цифр (64 · 4 = 256 бит)."""
    return f"{H:064x}"


def short_hex(H):
    s = hash_hex(H)
    return f"{s[:8]}…{s[-6:]}"


# ---------------------------------------------------------------------------
# Подпись (своим секретным x_sign) и её проверка (открытым y_sign отправителя)
# ---------------------------------------------------------------------------

def sign(text, me, log=None):
    """Подпись исходного текста. Возвращает (H, (r, s)).

      1) H = SHA-256(текст)              — хеш, 256 бит;
      2) h = H mod (p − 1)               — хеш как показатель степени;
      3) k — случайное, НОД(k, p−1) = 1  (иначе нет k^(-1));
      4) r = g^k mod p;
      5) s = (h − x·r) · k^(-1) mod (p − 1).
    """
    p, g, x = me.p, me.g, me.x_sign
    H = hash_message(text)
    h = H % (p - 1)
    while True:
        k = random_range(2, p - 2)
        if gcd(k, p - 1) != 1:
            continue
        r = mod_pow(g, k, p)
        k_inv = mod_inverse(k, p - 1)
        s = (h - x * r) * k_inv % (p - 1)
        if s != 0:
            break
    note(log, "Подпись своим x_sign:")
    note(log, f"  1) H = SHA-256(текст) = {short_hex(H)} (256 бит)")
    note(log, f"  2) h = H mod (p−1) = {short(h)}")
    note(log, f"  3) k = {short(k)}  (НОД(k, p−1) = 1)")
    note(log, f"  4) r = g^k mod p = {short(r)}")
    note(log, f"  5) k⁻¹ mod (p−1) = {short(k_inv)}")
    note(log, f"  6) s = (h − x·r)·k⁻¹ mod (p−1) = {short(s)}")
    return H, (r, s)


def verify(text, signature, sender, log=None):
    """Подпись верна, если  y^r · r^s ≡ g^h (mod p).

    Почему: y^r · r^s = g^(x·r) · g^(k·s) = g^(x·r + k·s),
    а k·s ≡ h - x·r (mod p-1), значит показатель ≡ h.
    """
    r, s = signature
    p, g, y = sender.p, sender.g, sender.y_sign
    note(log, "Проверка подписи открытым y_sign отправителя:")
    if not (0 < r < p and 0 < s < p - 1):
        note(log, "  r или s вне допустимого диапазона → подпись неверна")
        return False
    H = hash_message(text)
    h = H % (p - 1)
    left = mod_pow(y, r, p) * mod_pow(r, s, p) % p
    right = mod_pow(g, h, p)
    note(log, f"  1) H' = SHA-256(текст) = {short_hex(H)} (256 бит)")
    note(log, f"  2) h = H' mod (p−1) = {short(h)}")
    note(log, f"  3) y^r · r^s mod p = {short(left)}")
    note(log, f"  4) g^h mod p       = {short(right)}")
    note(log, "  → равны: подпись верна" if left == right else "  → НЕ равны: подпись неверна")
    return left == right


# ---------------------------------------------------------------------------
# Пакет «хеш + подпись + зашифрованный текст» в текстовом виде
# ---------------------------------------------------------------------------

def packet_to_text(encrypted_text, hash_text, signature):
    """encrypted_text — строки «a b» (blocks_to_text), hash_text — 64 hex-цифры."""
    r, s = signature
    return f"ХЕШ = {hash_text}\nr = {r}\ns = {s}\nЗАШИФРОВАННЫЙ ТЕКСТ:\n{encrypted_text}"


def packet_from_text(packet):
    """Обратно: (зашифрованный текст строками «a b», хеш строкой hex, (r, s))."""
    head, found, encrypted_text = packet.partition("\nЗАШИФРОВАННЫЙ ТЕКСТ:\n")
    values = {}
    for line in head.splitlines():
        name, _, value = line.partition("=")
        values[name.strip()] = value.strip()
    if not found or "ХЕШ" not in values or "r" not in values or "s" not in values:
        raise ValueError("пакет повреждён: нет хеша, подписи или зашифрованного текста")
    return encrypted_text, values["ХЕШ"], (int(values["r"]), int(values["s"]))
