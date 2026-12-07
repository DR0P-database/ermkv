"""
Хеш-функция SHA-256 (стандарт FIPS 180-4), написана вручную.

Подпись ставится не на весь текст, а на его хеш — короткое число,
которое сильно меняется при изменении хотя бы одного символа.
"""

# Первые 32 бита дробных частей кубических корней первых 64 простых чисел
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# Начальные значения: дробные части квадратных корней первых 8 простых чисел
H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

M32 = 0xFFFFFFFF


def rotr(x, n):
    """Циклический сдвиг 32-битного слова вправо на n бит."""
    return ((x >> n) | (x << (32 - n))) & M32


def sha256(data):
    """Хеш от байтов data. Возвращает 256-битное целое число."""
    # 1) Дополнение: бит 1, нули, и длина сообщения в битах (64 бита).
    #    Итоговая длина кратна 512 битам (64 байтам).
    length = len(data) * 8
    data = bytes(data) + b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    for i in range(7, -1, -1):
        data += bytes([(length >> (8 * i)) & 0xFF])

    h = H0[:]
    # 2) Обрабатываем сообщение блоками по 64 байта
    for start in range(0, len(data), 64):
        block = data[start:start + 64]
        # 16 слов из блока + 48 слов «расширения»
        w = []
        for i in range(16):
            b = block[4 * i:4 * i + 4]
            w.append((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3])
        for i in range(16, 64):
            s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)

        # 64 раунда сжатия
        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            ch = (e & f) ^ (~e & g)
            t1 = (hh + S1 + ch + K[i] + w[i]) & M32
            S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (S0 + maj) & M32
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32

        h = [(x + y) & M32 for x, y in zip(h, [a, b, c, d, e, f, g, hh])]

    # 3) Склеиваем 8 слов по 32 бита в одно число
    result = 0
    for x in h:
        result = (result << 32) | x
    return result
