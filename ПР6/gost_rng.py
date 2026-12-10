"""Второй способ генерации случайных чисел: системная энтропия + ГОСТ Р 34.11-94.

Перенесён из проекта gost-prak6 (только генерация случайных чисел и диагностика системы;
криптография подписи/шифрования остаётся Эль-Гамаль + SHA-256 из ПР5).

Если установлена библиотека pygost, используется её ГОСТ Р 34.11-94 (id-GostR3411-94-TestParamSet);
иначе используется встроенная реализация ГОСТ Р 34.11-94 на чистом Python с теми же
контрольными векторами RFC 5831 (без внешних зависимостей).
"""

import os
import platform
import struct
import time
from dataclasses import dataclass
from threading import Lock

import pr5      # noqa: F401 — гарантирует доступность primes из ПР5
import primes

SBOX_NAME = "id-GostR3411-94-TestParamSet"
BLOCK_SIZE = 32
DIGEST_BITS = 256

# Таблица замен id-GostR3411-94-TestParamSet (RFC 5831)
_SBOX = (
    (4, 10, 9, 2, 13, 8, 0, 14, 6, 11, 1, 12, 7, 15, 5, 3),
    (14, 11, 4, 12, 6, 13, 15, 10, 2, 3, 8, 1, 0, 7, 5, 9),
    (5, 8, 1, 13, 10, 3, 4, 2, 14, 15, 12, 7, 6, 0, 9, 11),
    (7, 13, 10, 1, 0, 8, 9, 15, 14, 4, 6, 12, 11, 2, 5, 3),
    (6, 12, 7, 1, 5, 15, 13, 8, 4, 10, 9, 14, 0, 3, 11, 2),
    (4, 11, 10, 0, 7, 2, 1, 13, 3, 6, 8, 5, 9, 12, 15, 14),
    (13, 11, 4, 1, 3, 15, 5, 9, 0, 10, 14, 7, 6, 8, 2, 12),
    (1, 15, 13, 0, 5, 7, 10, 4, 9, 2, 3, 14, 6, 11, 8, 12),
)

# Предвычисленные 8-битные таблицы подстановки (4 пары по 4 бита) + циклический сдвиг <<< 11
_T0 = [((_SBOX[0][b & 0xF] | (_SBOX[1][b >> 4] << 4)) << 11) & 0xFFFFFFFF for b in range(256)]
_T1 = [((_SBOX[2][b & 0xF] | (_SBOX[3][b >> 4] << 4)) << 19) & 0xFFFFFFFF for b in range(256)]
_T2 = [(((_SBOX[4][b & 0xF] | (_SBOX[5][b >> 4] << 4)) << 27) | ((_SBOX[4][b & 0xF] | (_SBOX[5][b >> 4] << 4)) >> 5)) & 0xFFFFFFFF for b in range(256)]
_T3 = [((_SBOX[6][b & 0xF] | (_SBOX[7][b >> 4] << 4)) << 3) & 0xFFFFFFFF for b in range(256)]

_C3 = bytes.fromhex(
    "ff00ffff000000ffff0000ff00ffff0000ff00ff00ff00ffff00ff00ff00ff00"
)
_KEY_SCHEDULE = (
    0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7,
    0, 1, 2, 3, 4, 5, 6, 7,
    7, 6, 5, 4, 3, 2, 1, 0,
)

try:
    from pygost import gost341194 as _pygost_hash
except ImportError:
    _pygost_hash = None


def _gost28147_encrypt_block(key_bytes: bytes, block: bytes) -> bytes:
    """Шифрование одного 64-битного блока по ГОСТ 28147-89 (режим простой замены)."""
    keys = struct.unpack("<8I", key_bytes)
    n1, n2 = struct.unpack("<2I", block)
    for ki in _KEY_SCHEDULE:
        s = (n1 + keys[ki]) & 0xFFFFFFFF
        f = _T0[s & 0xFF] | _T1[(s >> 8) & 0xFF] | _T2[(s >> 16) & 0xFF] | _T3[s >> 24]
        n1, n2 = n2 ^ f, n1
    return struct.pack("<2I", n2, n1)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _transform_a(y: bytes) -> bytes:
    """A(y4 || y3 || y2 || y1) = (y1 ^ y2) || y4 || y3 || y2 (RFC 5831)."""
    y4, y3, y2, y1 = y[0:8], y[8:16], y[16:24], y[24:32]
    return _xor_bytes(y1, y2) + y4 + y3 + y2


def _transform_p(y: bytes) -> bytes:
    """Перестановка байтов P(y) по RFC 5831."""
    out = bytearray(32)
    for i in range(8):
        out[4 * i] = y[i]
        out[4 * i + 1] = y[i + 8]
        out[4 * i + 2] = y[i + 16]
        out[4 * i + 3] = y[i + 24]
    return bytes(out)


def _psi(block: bytes, rounds: int = 1) -> bytes:
    """Линейное преобразование ψ (LFSR) над 16-битными словами по RFC 5831."""
    w = list(struct.unpack(">16H", block))
    for _ in range(rounds):
        nxt = w[15] ^ w[14] ^ w[13] ^ w[12] ^ w[3] ^ w[0]
        w = [nxt] + w[:15]
    return struct.pack(">16H", *w)


def _step(h: bytes, m: bytes) -> bytes:
    """Функция сжатия f(H, M) ГОСТ Р 34.11-94 (RFC 5831)."""
    u, v = h, m
    k1 = _transform_p(_xor_bytes(u, v))

    u = _transform_a(u)
    v = _transform_a(_transform_a(v))
    k2 = _transform_p(_xor_bytes(u, v))

    u = _xor_bytes(_transform_a(u), _C3)
    v = _transform_a(_transform_a(v))
    k3 = _transform_p(_xor_bytes(u, v))

    u = _transform_a(u)
    v = _transform_a(_transform_a(v))
    k4 = _transform_p(_xor_bytes(u, v))

    h4, h3, h2, h1 = h[0:8], h[8:16], h[16:24], h[24:32]
    s1 = _gost28147_encrypt_block(k1[::-1], h1[::-1])[::-1]
    s2 = _gost28147_encrypt_block(k2[::-1], h2[::-1])[::-1]
    s3 = _gost28147_encrypt_block(k3[::-1], h3[::-1])[::-1]
    s4 = _gost28147_encrypt_block(k4[::-1], h4[::-1])[::-1]
    s = s4 + s3 + s2 + s1

    return _psi(_xor_bytes(h, _psi(_xor_bytes(m, _psi(s, 12)), 1)), 61)


def gost3411_94_pure(data: bytes) -> bytes:
    """256-битный хеш ГОСТ Р 34.11-94 (TestParamSet, RFC 5831) на чистом Python."""
    h = bytes(32)
    checksum = 0
    total_bits = 0
    mod256 = 1 << 256
    for pos in range(0, len(data), 32):
        part = data[pos:pos + 32][::-1]
        total_bits += len(part) * 8
        checksum = (checksum + int.from_bytes(part, "big")) % mod256
        if len(part) < 32:
            part = bytes(32 - len(part)) + part
        h = _step(h, part)
    length_block = bytes(24) + struct.pack(">Q", total_bits)
    h = _step(h, length_block)
    h = _step(h, checksum.to_bytes(32, "big"))
    return h[::-1]


def gost3411_94(data: bytes) -> bytes:
    """256-битный хеш ГОСТ Р 34.11-94 (32 байта)."""
    if _pygost_hash is not None:
        return _pygost_hash.new(bytes(data), sbox=SBOX_NAME).digest()
    return gost3411_94_pure(bytes(data))


def gost3411_94_hex(data: bytes) -> str:
    """Хеш ГОСТ Р 34.11-94 в hex (64 символа, как в pygost)."""
    return gost3411_94(data).hex()


# ---------------------------------------------------------------------------
# Диагностика системы и ГСЧ из gost-prak6/gostlab/system_random.py
# ---------------------------------------------------------------------------

def _plural_ru(count: int, form1: str, form2: str, form5: str) -> str:
    mod100 = abs(count) % 100
    if 11 <= mod100 <= 19:
        return form5
    mod10 = mod100 % 10
    if mod10 == 1:
        return form1
    if 2 <= mod10 <= 4:
        return form2
    return form5


@dataclass(frozen=True)
class SystemProfile:
    """Характеристики разрядности системы перед генерацией параметров p и q."""
    cpu_bits: int
    architecture: str
    word_bytes: int
    hash_block_bits: int = DIGEST_BITS

    def blocks_for(self, bit_count: int) -> int:
        if bit_count <= 0:
            return 0
        return (bit_count + self.hash_block_bits - 1) // self.hash_block_bits

    def words_for(self, bit_count: int) -> int:
        if bit_count <= 0:
            return 0
        return (bit_count + self.cpu_bits - 1) // self.cpu_bits

    def _format_size_line(self, name: str, bit_count: int) -> str:
        byte_count = (bit_count + 7) // 8 if bit_count > 0 else 0
        words = self.words_for(bit_count)
        blocks = self.blocks_for(bit_count)
        bytes_word = _plural_ru(byte_count, "байт", "байта", "байт")
        words_word = _plural_ru(words, "машинное слово", "машинных слова", "машинных слов")
        blocks_word = _plural_ru(blocks, "блок", "блока", "блоков")
        return (
            f"Для {name}={bit_count} бит ({byte_count} {bytes_word}): "
            f"{words} {words_word} по {self.cpu_bits} бит, "
            f"{blocks} {blocks_word} ГОСТ-хеша"
        )

    def summary_lines(self, p_bits: int, q_bits: int) -> list:
        word_bytes_label = _plural_ru(self.word_bytes, "байт", "байта", "байт")
        block_bytes_label = _plural_ru(BLOCK_SIZE, "байт", "байта", "байт")
        impl = "pygost" if _pygost_hash is not None else "встроенная реализация (RFC 5831)"
        return [
            f"Процессор: {self.cpu_bits} бит ({self.architecture}), "
            f"1 машинное слово (регистр) = {self.cpu_bits} бит ({self.word_bytes} {word_bytes_label})",
            f"Формат системных измерений: бинарный ({self.cpu_bits}-битные целые числа, без ASCII)",
            f"Блок генератора (ГОСТ Р 34.11-94, {impl}): {self.hash_block_bits} бит ({BLOCK_SIZE} {block_bytes_label})",
            self._format_size_line("p", p_bits),
            self._format_size_line("q", q_bits),
        ]


def detect_system_profile() -> SystemProfile:
    word_bytes = struct.calcsize("P")
    cpu_bits = word_bytes * 8
    architecture = platform.machine() or platform.architecture()[0]
    return SystemProfile(cpu_bits=cpu_bits, architecture=architecture, word_bytes=word_bytes)


_PROFILE = detect_system_profile()
_WORD_FMT = "<Q" if _PROFILE.cpu_bits >= 64 else "<I"
_WORD_MASK = (1 << (64 if _PROFILE.cpu_bits >= 64 else 32)) - 1

_counter = 0
_state = bytes(BLOCK_SIZE)
_lock = Lock()


def _pack_measurements(values: list) -> bytes:
    return b"".join(struct.pack(_WORD_FMT, value & _WORD_MASK) for value in values)


def _next_block() -> bytes:
    """Собрать системные измерения в бинарном формате и получить 32 байта через ГОСТ Р 34.11-94."""
    global _counter, _state
    with _lock:
        _counter += 1
        measurements = [os.getpid(), time.time_ns(), time.process_time_ns(), _counter]
        previous = time.perf_counter_ns()
        for _ in range(16):
            current = time.perf_counter_ns()
            measurements.append(current - previous)
            previous = current
        data = _pack_measurements(measurements)
        _state = gost3411_94(_state + data)
        return _state


def randbits(bit_count: int) -> int:
    """Случайное число от 0 до 2^bit_count - 1 из блоков ГОСТ Р 34.11-94."""
    if bit_count < 0:
        raise ValueError("Количество битов должно быть неотрицательным")
    if bit_count == 0:
        return 0
    data = bytearray()
    while len(data) * 8 < bit_count:
        data.extend(_next_block())
    value = int.from_bytes(data, "big")
    return value & ((1 << bit_count) - 1)


def randbelow(limit: int) -> int:
    """Равномерное случайное число от 0 до limit - 1 (метод отбрасывания)."""
    if limit <= 0:
        raise ValueError("Верхняя граница должна быть положительной")
    if limit == 1:
        return 0
    bit_count = (limit - 1).bit_length()
    while True:
        value = randbits(bit_count)
        if value < limit:
            return value


# ---------------------------------------------------------------------------
# Переключение ГСЧ для модулей ПР5/ПР6 без изменения файлов ПР5
# ---------------------------------------------------------------------------

MODE_LCG = "lcg"
MODE_GOST = "gost"

_ORIG_RANDOM_BELOW = primes.random_below
_current_mode = MODE_LCG
_saved_lcg_info = ""


def current_mode() -> str:
    return _current_mode


def mode_title(mode: str = None) -> str:
    m = mode or _current_mode
    if m == MODE_GOST:
        return "ГОСТ Р 34.11-94 + системная энтропия (gost-prak6)"
    return "ЛКГ (ПР5 — время суток, без битовых операций)"


def diagnostic_lines(bits: int = 256) -> list:
    """Подробные строки диагностики ГСЧ для вкладки «Создание УЦ»."""
    if _current_mode == MODE_GOST:
        profile = detect_system_profile()
        return [
            "Способ генерации: ГОСТ Р 34.11-94 + системная энтропия (gost-prak6)",
            "Источники энтропии: PID, time_ns, process_time_ns, счётчик, 16 интервалов perf_counter_ns",
            *profile.summary_lines(bits, bits - 1),
        ]
    info = primes.seed_info or _saved_lcg_info or "ЛКГ (ПР5)"
    return [f"Способ генерации: ЛКГ (ПР5) — {info}"]


def configure_rng(mode: str, bits: int = 256, lcg_seed_info: str = None) -> str:
    """Переключить ГСЧ (lcg или gost) без изменения файлов ПР5."""
    global _current_mode, _saved_lcg_info
    if lcg_seed_info is not None:
        _saved_lcg_info = lcg_seed_info
    elif _current_mode == MODE_LCG and primes.seed_info and not _saved_lcg_info:
        _saved_lcg_info = primes.seed_info

    if mode == MODE_GOST:
        _current_mode = MODE_GOST
        primes.random_below = randbelow
        profile = detect_system_profile()
        primes.seed_info = (
            f"ГОСТ Р 34.11-94 + системная энтропия "
            f"({profile.cpu_bits} бит {profile.architecture}, бинарные измерения + джиттер)"
        )
    elif mode == MODE_LCG:
        _current_mode = MODE_LCG
        primes.random_below = _ORIG_RANDOM_BELOW
        if _saved_lcg_info:
            primes.seed_info = _saved_lcg_info
    else:
        raise ValueError(f"Неизвестный режим ГСЧ: {mode} (ожидается 'lcg' или 'gost')")
    return _current_mode
