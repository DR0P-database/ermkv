"""
Удостоверяющий центр (УЦ) и сертификаты ЭЦП — практическая работа № 6.

Обозначения (в методичке открытый ключ — K с чертой, закрытый — K с двумя чертами;
здесь, чтобы знаки читались в любом шрифте):
  K  — открытый ключ,  k — закрытый ключ;
  Y  — удостоверяющий центр, A, B — клиенты;
  I  — формирование ключей,  G — формирование ЭЦП,  V — проверка ЭЦП
       (здесь: схема Эль-Гамаля + SHA-256 из elgamal.py);
  (C_A) s/k_Y — сертификат клиента A, подписанный закрытым ключом УЦ.
  Результат проверки V: 0 — проверка выполнена, 1 — не выполнена.

Что здесь есть:
  * Certificate            — сертификат: поля «имя: значение» + подпись УЦ (H, r, s);
  * CertificationAuthority — создание УЦ (I → k_Y, K_Y), регистрация клиента,
                             выпуск и подпись сертификата, кросс-сертификация с другим УЦ;
  * функции клиента        — проверка своей регистрации и проверка чужого сертификата
                             (тот же УЦ / другой УЦ через кросс-сертификат / подделка / срок).

Закрытые ключи клиента УЦ передаёт по обычному каналу в ЗАШИФРОВАННОМ виде:
клиент присылает временный открытый ключ T = g^t mod p, УЦ шифрует x_sign и x_enc
этим ключом (шифрование Эль-Гамаля), расшифровать может только клиент — он знает t.

Как и в остальных криптографических модулях, библиотеки здесь не используются.
Время (строки вида «2026-12-07 21:00:00») передаёт вызывающий код: такие строки
сравниваются как обычные строки — раньше по времени значит меньше.
"""

from elgamal import (Keys, blocks_from_text, blocks_to_text, decrypt, encrypt, hash_hex,
                     hash_message, short_hex, sign, verify)
from primes import find_generator, generate_safe_prime, mod_pow, note, random_range, short

ALGORITHMS = "Эль-Гамаль: I — ключи (p = 2q + 1), G — подпись, V — проверка; хеш SHA-256"

KIND_CLIENT = "сертификат клиента"
KIND_ROOT = "сертификат УЦ (самоподписанный)"
KIND_SUB_CA = "сертификат дочернего УЦ"
KIND_CROSS = "кросс-сертификат УЦ"

# Поля сертификата — в этом порядке они идут в тексте и подписываются
F_KIND = "Тип"
F_SERIAL = "Серийный номер"
F_OWNER = "Владелец"
F_ROLE = "Полномочия"
F_ISSUER = "Издатель (УЦ)"
F_FROM = "Действует с"
F_TO = "Действует до"
F_ALG = "Алгоритмы"
F_P = "Открытый ключ владельца p"
F_G = "Открытый ключ владельца g"
F_Y_SIGN = "Открытый ключ владельца y_sign"
F_Y_ENC = "Открытый ключ владельца y_enc"
F_CA_P = "Открытый ключ УЦ p"
F_CA_G = "Открытый ключ УЦ g"
F_CA_Y = "Открытый ключ УЦ y"

CERT_BEGIN = "===== СЕРТИФИКАТ ЭЦП ====="
SIGN_BEGIN = "----- ПОДПИСЬ УЦ: (C) s/k_Y -----"
CERT_END = "===== КОНЕЦ СЕРТИФИКАТА ====="
CHAIN_SEP = "===== СЛЕДУЮЩИЙ СЕРТИФИКАТ ЦЕПОЧКИ ====="
SUB_CA_BEGIN = "===== СЕРТИФИКАТ ДОЧЕРНЕГО УЦ (приложен к сообщению) ====="
KEYS_BEGIN = "===== ЗАКРЫТЫЕ КЛЮЧИ КЛИЕНТА (зашифрованы ключом T клиента) ====="
MESSAGE_BEGIN = "===== ПОДПИСАННОЕ СООБЩЕНИЕ (m) s/k_A ====="
NO_VALUE = "—"


def clean(value):
    """Значение поля — одна строка без «:» в начале (иначе сломается разбор)."""
    return " ".join(str(value).split()) or NO_VALUE


# ===========================================================================
# Сертификат
# ===========================================================================

class Certificate:
    """Сертификат: упорядоченные поля + подпись УЦ (H в hex, r, s)."""

    def __init__(self, fields, signature=None):
        self.fields = dict(fields)
        self.signature = signature          # (hash_hex, r, s) или None — ещё не подписан

    # ---------------------------------------------------------- доступ к полям

    def get(self, name):
        return self.fields.get(name, NO_VALUE)

    @property
    def owner(self):
        return self.get(F_OWNER)

    @property
    def issuer(self):
        return self.get(F_ISSUER)

    @property
    def kind(self):
        return self.get(F_KIND)

    @property
    def serial(self):
        return self.get(F_SERIAL)

    def number(self, name):
        try:
            return int(self.get(name))
        except ValueError:
            raise ValueError(f"в сертификате поле «{name}» — не число") from None

    def subject_keys(self):
        """K владельца, записанный в сертификате (у сертификата УЦ y_enc нет)."""
        y_enc = self.get(F_Y_ENC)
        return Keys(self.number(F_P), None, self.number(F_G), self.number(F_Y_SIGN),
                    int(y_enc) if y_enc != NO_VALUE else None)

    def ca_key(self):
        """K_Y — открытый ключ УЦ, записанный в сертификате (проверять им подпись y = y_sign)."""
        return Keys(self.number(F_CA_P), None, self.number(F_CA_G), self.number(F_CA_Y), None)

    # ---------------------------------------------------------- текст

    def body(self):
        """То, что подписывает УЦ: все поля сертификата."""
        lines = [CERT_BEGIN] + [f"{name}: {value}" for name, value in self.fields.items()]
        return "\n".join(lines)

    def to_text(self):
        lines = [self.body()]
        if self.signature is not None:
            H, r, s = self.signature
            lines += [SIGN_BEGIN, f"H = {H}", f"r = {r}", f"s = {s}"]
        lines.append(CERT_END)
        return "\n".join(lines)

    @staticmethod
    def from_text(text):
        lines = text.strip().splitlines()
        if not lines or lines[0].strip() != CERT_BEGIN:
            raise ValueError("это не сертификат: нет строки начала")
        fields, signature, i = {}, None, 1
        while i < len(lines) and lines[i] not in (SIGN_BEGIN, CERT_END):
            name, found, value = lines[i].partition(": ")
            if not found:
                raise ValueError(f"сертификат повреждён: строка «{lines[i]}»")
            fields[name.strip()] = value.strip()
            i += 1
        if i < len(lines) and lines[i] == SIGN_BEGIN:
            values = {}
            for line in lines[i + 1:i + 4]:
                name, _, value = line.partition("=")
                values[name.strip()] = value.strip()
            try:
                signature = (values["H"].lower(), int(values["r"]), int(values["s"]))
            except (KeyError, ValueError):
                raise ValueError("сертификат повреждён: подпись УЦ не читается") from None
        return Certificate(fields, signature)

    def describe(self):
        return f"№{self.serial} «{self.owner}», выдан «{self.issuer}»"


def same_key(a, b):
    """Совпадают ли два открытых ключа УЦ (p, g, y)."""
    return (a.p, a.g, a.y_sign) == (b.p, b.g, b.y_sign)


def key_lines(prefix, keys, with_enc=True):
    lines = [f"{prefix} p = {keys.p}", f"{prefix} g = {keys.g}", f"{prefix} y = {keys.y_sign}"]
    if with_enc and keys.y_enc is not None:
        lines[-1] = f"{prefix} y_sign = {keys.y_sign}"
        lines.append(f"{prefix} y_enc = {keys.y_enc}")
    return lines


def key_to_text(keys):
    """Открытый ключ УЦ (p, g, y) для запроса «доверяешь ли ты этому УЦ?»."""
    return f"p = {keys.p}\ng = {keys.g}\ny = {keys.y_sign}"


def key_from_text(text):
    values = {}
    for line in text.splitlines():
        name, found, value = line.partition("=")
        if found:
            values[name.strip()] = int(value)
    return Keys(values["p"], None, values["g"], values["y"], None)


def pack_certs(certs):
    """Упаковать несколько сертификатов (цепочку) в один текст."""
    return ("\n" + CHAIN_SEP + "\n").join(c.to_text() for c in certs)


def unpack_certs(text):
    """Разобрать цепочку сертификатов из текста."""
    parts = [part.strip() for part in text.split(CHAIN_SEP) if part.strip()]
    if not parts:
        raise ValueError("цепочка сертификатов пуста")
    return [Certificate.from_text(part) for part in parts]


# ===========================================================================
# Алгоритмы G и V для сертификата
# ===========================================================================

def sign_certificate(cert, ca_keys, log=None):
    """(C, k_Y) —G→ (C) s/k_Y : подпись Эль-Гамаля над текстом полей сертификата."""
    note(log, f"G: подписываем сертификат закрытым ключом УЦ k_Y (x = {short(ca_keys.x_sign)})")
    note(log, "   подписывается весь текст полей сертификата (тип, владелец, полномочия,")
    note(log, "   срок действия, открытый ключ владельца K, открытый ключ УЦ K_Y)")
    steps = []
    H, (r, s) = sign(cert.body(), ca_keys, steps)
    for line in steps[1:]:
        note(log, "   " + line)
    cert.signature = (hash_hex(H), r, s)
    note(log, f"   → подпись УЦ: r = {r}")
    note(log, f"                 s = {s}")
    return cert


def verify_certificate(cert, ca_key, log=None, label="K_Y"):
    """((C) s/k_Y, K) —V→ {0; 1}. Возвращает 0, если проверка выполнена, иначе 1."""
    note(log, f"V: проверяем подпись сертификата {cert.describe()} ключом {label}:")
    note(log, f"   {label}: p = {short(ca_key.p)}, g = {short(ca_key.g)}, y = {short(ca_key.y_sign)}")
    if cert.signature is None:
        note(log, "   сертификат не подписан → V = 1")
        return 1
    H_sent, r, s = cert.signature
    H = hash_message(cert.body())
    hash_ok = hash_hex(H) == H_sent
    note(log, f"   H из сертификата        = {short_hex(int(H_sent, 16)) if is_hex(H_sent) else H_sent}")
    note(log, f"   H' = SHA-256(полей)     = {short_hex(H)}   → {'совпадает' if hash_ok else 'НЕ совпадает'}")
    steps = []
    sign_ok = verify(cert.body(), (r, s), ca_key, steps)
    for line in steps[1:]:
        note(log, "   " + line)
    result = 0 if hash_ok and sign_ok else 1
    note(log, f"   → V = {result}" + ("  (проверка выполнена)" if result == 0 else "  (проверка НЕ выполнена)"))
    return result


def is_hex(text):
    return len(text) > 0 and all(ch in "0123456789abcdef" for ch in text)


# ===========================================================================
# Удостоверяющий центр
# ===========================================================================

class CertificationAuthority:
    def __init__(self, name, bits, valid_from, valid_to, log=None, role="root"):
        """Создание УЦ: (i) выбираем алгоритмы (I, G, V); (ii) I → (k_Y, K_Y).
        role: 'root' — корневой/независимый УЦ, 'sub' — дочерний (подчинённый) УЦ."""
        self.name = clean(name)
        self.role = role
        title = "дочернего" if role == "sub" else "удостоверяющего"
        note(log, f"===== Создание {title} центра «{self.name}» =====")
        note(log, f"(i) Алгоритмы УЦ (их же получат все клиенты): {ALGORITHMS}")
        note(log, f"(ii) I → (k_Y, K_Y): генерируем параметры длиной {bits} бит")
        p, q, _ = generate_safe_prime(bits, log)
        note(log, f"   q = {q}")
        note(log, f"   p = 2q + 1 = {p}")
        note(log, "   Первообразный корень g (g² ≠ 1 и g^q ≠ 1 по модулю p):")
        g = find_generator(p, q, log)
        x = random_range(2, p - 2)
        y = mod_pow(g, x, p)
        self.keys = Keys(p, q, g, y, None, x_sign=x)
        note(log, f"   k_Y (закрытый ключ УЦ):  x = {x}")
        note(log, f"   K_Y (открытый ключ УЦ):  p = {p}")
        note(log, f"                            g = {g}")
        note(log, f"                            y = g^x mod p = {y}")
        self.serial = 0
        self.issued = []            # все выпущенные сертификаты (реестр)
        self.cross = []             # кросс-сертификаты, выпущенные НАМИ для других УЦ
        self.sub_certs = []         # сертификаты дочерних УЦ (если мы — Корневой УЦ)
        self.parent_cert = None     # наш сертификат дочернего УЦ, подписанный Корневым УЦ
        self.root_cert = None       # сертификат Корневого УЦ (якорь доверия)
        note(log, "Самоподписанный сертификат УЦ — его получает каждый, кто обращается к УЦ:")
        self.certificate = self.issue(KIND_ROOT, self.name, "выпуск и подпись сертификатов",
                                      self.public_key(), valid_from, valid_to, log)
        self.self_signed = self.certificate     # исходный самоподписанный (до подписания Корнем)

    def public_key(self):
        """K_Y = (p, g, y)."""
        return Keys(self.keys.p, None, self.keys.g, self.keys.y_sign, None)

    def issue(self, kind, owner, role, subject, valid_from, valid_to, log=None):
        """Сформировать сертификат C(K_владельца, K_Y) и подписать его: (C, k_Y) —G→ (C) s/k_Y."""
        self.serial += 1
        fields = {F_KIND: kind, F_SERIAL: self.serial, F_OWNER: clean(owner), F_ROLE: clean(role),
                  F_ISSUER: self.name, F_FROM: valid_from, F_TO: valid_to, F_ALG: ALGORITHMS,
                  F_P: subject.p, F_G: subject.g, F_Y_SIGN: subject.y_sign,
                  F_Y_ENC: subject.y_enc if subject.y_enc is not None else NO_VALUE,
                  F_CA_P: self.keys.p, F_CA_G: self.keys.g, F_CA_Y: self.keys.y_sign}
        cert = Certificate({name: clean(value) for name, value in fields.items()})
        note(log, f"Формируем {kind} №{self.serial}:")
        for line in cert.body().splitlines()[1:]:
            note(log, "   " + line)
        sign_certificate(cert, self.keys, log)
        self.issued.append(cert)
        return cert

    def register(self, owner, role, transport_key, valid_from, valid_to, log=None):
        """Регистрация клиента. Возвращает (сертификат, зашифрованные закрытые ключи)."""
        p, g = self.keys.p, self.keys.g
        note(log, f"===== Регистрация клиента «{clean(owner)}» в УЦ «{self.name}» =====")
        note(log, "(i) I → (k_A, K_A): ключи клиента — в группе УЦ (те же p и g)")
        x_sign, x_enc = random_range(2, p - 2), random_range(2, p - 2)
        client = Keys(p, None, g, mod_pow(g, x_sign, p), mod_pow(g, x_enc, p), x_sign, x_enc)
        note(log, f"   k_A: x_sign = {x_sign}")
        note(log, f"        x_enc  = {x_enc}")
        note(log, f"   K_A: y_sign = g^x_sign mod p = {client.y_sign}")
        note(log, f"        y_enc  = g^x_enc  mod p = {client.y_enc}")
        note(log, "(ii) Формируем сертификат C_A(K_A, K_Y)")
        note(log, "(iii) и подписываем его закрытым ключом УЦ:")
        cert = self.issue(KIND_CLIENT, owner, role, client, valid_from, valid_to, log)
        note(log, "(iv) Отправляем клиенту: (C_A) s/k_Y (внутри — K_A и K_Y) и ключи K_A, k_A.")
        note(log, "     Закрытый ключ k_A по обычному каналу — только в зашифрованном виде:")
        note(log, f"     шифруем его временным открытым ключом клиента T = {short(transport_key)}")
        transport = Keys(p, None, g, None, transport_key)
        steps = []
        blocks = encrypt(private_keys_text(client), transport, steps)
        for line in steps:
            note(log, "     " + line)
        note(log, "     В ответе нет x_sign и x_enc открытым текстом — только пары (a, b).")
        return cert, blocks

    # -------------------------------------------------------- кросс-сертификация

    def cross_certify(self, other, valid_from, valid_to, log=None):
        """Выпустить кросс-сертификат для другого УЦ: «я, УЦ-1, ручаюсь за ключ УЦ-2»."""
        note(log, f"===== Кросс-сертификация: «{self.name}» удостоверяет УЦ «{other.owner}» =====")
        if other.kind not in (KIND_ROOT, KIND_SUB_CA):
            raise ValueError("прислан не сертификат УЦ")
        if other.kind == KIND_ROOT:
            note(log, "1) Проверяем самоподписанный сертификат другого УЦ его же ключом")
            note(log, "   (так он доказывает, что владеет закрытым ключом к своему K_Y):")
            if verify_certificate(other, other.ca_key(), log, label=f"K_Y «{other.owner}»") != 0:
                raise ValueError("самоподписанный сертификат другого УЦ не прошёл проверку")
            target_key = other.ca_key()
        else:
            note(log, f"1) Прислан сертификат дочернего УЦ (выдал «{other.issuer}») — проверяем подпись издателя:")
            issuer_key = self.root_cert.ca_key() if (
                self.root_cert is not None and same_key(self.root_cert.ca_key(), other.ca_key())
            ) else other.ca_key()
            if verify_certificate(other, issuer_key, log, label=f"K_Root «{other.issuer}»") != 0:
                raise ValueError("сертификат дочернего УЦ не прошёл проверку подписи издателя")
            target_key = other.subject_keys()
        for cert in self.cross:
            if same_key(cert.subject_keys(), target_key):
                note(log, f"Кросс-сертификат для этого ключа уже выпущен: {cert.describe()}")
                return cert
        note(log, "2) Выпускаем кросс-сертификат: в нём открытый ключ другого УЦ,")
        note(log, f"   подпись — наш закрытый ключ k_Y «{self.name}»:")
        cert = self.issue(KIND_CROSS, other.owner, "выдача сертификатов клиентам (доверенный УЦ)",
                          target_key, valid_from, valid_to, log)
        self.cross.append(cert)
        return cert

    def find_cross(self, ca_key):
        """Кросс-сертификат на данный открытый ключ УЦ или None."""
        for cert in self.cross:
            if same_key(cert.subject_keys(), ca_key):
                return cert
        return None

    # -------------------------------------------------------- иерархия (Корневой → Дочерний УЦ)

    def certify_sub_ca(self, other, valid_from, valid_to, log=None):
        """Корневой УЦ подписывает открытый ключ дочернего УЦ (выпускает KIND_SUB_CA)."""
        note(log, f"===== Сертификация дочернего УЦ «{other.owner}» Корневым УЦ «{self.name}» =====")
        if other.kind != KIND_ROOT:
            raise ValueError("для сертификации дочернего УЦ нужен его самоподписанный сертификат")
        note(log, "1) Проверяем самоподписанный сертификат дочернего УЦ его же ключом")
        note(log, "   (доказательство владения закрытым ключом дочернего УЦ):")
        if verify_certificate(other, other.ca_key(), log, label=f"K_Sub «{other.owner}»") != 0:
            raise ValueError("самоподписанный сертификат дочернего УЦ не прошёл проверку")
        for cert in self.sub_certs:
            if same_key(cert.subject_keys(), other.ca_key()):
                note(log, f"Сертификат для этого дочернего УЦ уже выпущен: {cert.describe()}")
                return cert
        note(log, "2) Выпускаем сертификат дочернего УЦ (подписан закрытым ключом Корневого УЦ):")
        cert = self.issue(KIND_SUB_CA, other.owner, "дочерний УЦ: выпуск сертификатов клиентам",
                          other.ca_key(), valid_from, valid_to, log)
        self.sub_certs.append(cert)
        return cert

    def find_sub_ca(self, ca_key):
        """Найти выданный Корневым УЦ сертификат дочернего УЦ по его открытому ключу."""
        for cert in self.sub_certs:
            if same_key(cert.subject_keys(), ca_key):
                return cert
        return None

    def install_parent_cert(self, sub_cert, root_cert, log=None):
        """Дочерний УЦ проверяет и сохраняет свой сертификат от Корневого УЦ + якорь Корня."""
        note(log, f"===== Установка сертификата дочернего УЦ от «{root_cert.owner}» =====")
        if root_cert.kind != KIND_ROOT:
            raise ValueError("получен не корневой сертификат")
        if sub_cert.kind != KIND_SUB_CA:
            raise ValueError("получен не сертификат дочернего УЦ")
        if not same_key(sub_cert.subject_keys(), self.public_key()):
            raise ValueError("сертификат дочернего УЦ выдан на чужой открытый ключ")
        note(log, "1) Проверяем самоподписанный сертификат Корневого УЦ:")
        if verify_certificate(root_cert, root_cert.ca_key(), log, label="K_Root") != 0:
            raise ValueError("самоподписанный сертификат Корневого УЦ не прошёл проверку")
        note(log, "2) Проверяем свой сертификат дочернего УЦ ключом Корневого УЦ:")
        if verify_certificate(sub_cert, root_cert.ca_key(), log, label="K_Root") != 0:
            raise ValueError("подпись Корневого УЦ под сертификатом дочернего УЦ неверна")
        self.parent_cert = sub_cert
        self.root_cert = root_cert
        self.certificate = sub_cert
        if self.issued and self.issued[0].kind in (KIND_ROOT, KIND_SUB_CA) and self.issued[0].owner == self.name:
            self.issued[0] = sub_cert
        else:
            self.issued.insert(0, sub_cert)
        note(log, f"✔ Дочерний УЦ «{self.name}» встроен в иерархию «{root_cert.owner}» ({sub_cert.describe()}).")
        note(log, "  Временный самоподписанный сертификат заменён на сертификат дочернего УЦ от Корневого УЦ.")
        return sub_cert


# ===========================================================================
# Пересылка при регистрации
# ===========================================================================

def private_keys_text(keys):
    return f"x_sign = {keys.x_sign}\nx_enc = {keys.x_enc}"


def make_transport_key(ca_key, log=None):
    """Клиент: временная пара (t, T = g^t mod p), чтобы УЦ мог прислать k_A зашифрованным."""
    p, g = ca_key.p, ca_key.g
    t = random_range(2, p - 2)
    T = mod_pow(g, t, p)
    note(log, "Временный ключ для получения закрытых ключей (в группе УЦ):")
    note(log, f"   t = {t}   — секретный, только у меня")
    note(log, f"   T = g^t mod p = {T}   — отправляется в УЦ")
    return t, T


def registration_request(owner, role, transport_key):
    return f"Владелец = {clean(owner)}\nПолномочия = {clean(role)}\nT = {transport_key}"


def parse_registration_request(text):
    values = {}
    for line in text.splitlines():
        name, found, value = line.partition("=")
        if found:
            values[name.strip()] = value.strip()
    try:
        return values["Владелец"], values["Полномочия"], int(values["T"])
    except (KeyError, ValueError):
        raise ValueError("запрос на регистрацию повреждён") from None


def registration_reply(cert, blocks):
    return cert.to_text() + "\n" + KEYS_BEGIN + "\n" + blocks_to_text(blocks)


def parse_registration_reply(text):
    cert_text, found, keys_text = text.partition("\n" + KEYS_BEGIN + "\n")
    if not found:
        raise ValueError("ответ УЦ повреждён: нет зашифрованных ключей")
    return Certificate.from_text(cert_text), blocks_from_text(keys_text)


def accept_registration(cert, blocks, t, my_name, log=None):
    """(v) Клиент проверяет регистрацию. Возвращает свои ключи (с закрытыми)."""
    note(log, "")
    note(log, "===== (v) Проверка правильности регистрации =====")
    note(log, f"Получен сертификат {cert.describe()}:")
    for line in cert.to_text().splitlines()[1:-1]:
        note(log, "   " + line)
    if cert.kind != KIND_CLIENT:
        raise ValueError("УЦ прислал не сертификат клиента")
    if cert.owner != clean(my_name):
        raise ValueError(f"сертификат выписан на «{cert.owner}», а не на «{my_name}»")
    ca_key, mine = cert.ca_key(), cert.subject_keys()
    note(log, "1) Расшифровываем закрытые ключи своим секретным t:")
    steps = []
    text = decrypt(blocks, Keys(ca_key.p, None, ca_key.g, None, None, x_enc=t), steps)
    for line in steps:
        note(log, "   " + line)
    values = {}
    for line in text.splitlines():
        name, found, value = line.partition("=")
        if found:
            values[name.strip()] = value.strip()
    try:
        x_sign, x_enc = int(values["x_sign"]), int(values["x_enc"])
    except (KeyError, ValueError):
        raise ValueError("закрытые ключи не расшифровались") from None
    note(log, f"   k_A: x_sign = {x_sign}")
    note(log, f"        x_enc  = {x_enc}")
    note(log, "2) Закрытые ключи соответствуют открытым из сертификата?")
    ok_sign = mod_pow(mine.g, x_sign, mine.p) == mine.y_sign
    ok_enc = mod_pow(mine.g, x_enc, mine.p) == mine.y_enc
    note(log, f"   g^x_sign mod p = y_sign из сертификата: {'да' if ok_sign else 'НЕТ'}")
    note(log, f"   g^x_enc  mod p = y_enc  из сертификата: {'да' if ok_enc else 'НЕТ'}")
    if not (ok_sign and ok_enc):
        raise ValueError("закрытые ключи не соответствуют сертификату")
    note(log, "3) ((C_A) s/k_Y, K_Y) —V→ ? — ключом УЦ, полученным при регистрации:")
    if verify_certificate(cert, ca_key, log, label="K_Y") != 0:
        raise ValueError("подпись УЦ под сертификатом не прошла проверку")
    note(log, "Результат проверки 0 — регистрация проведена правильно.")
    return Keys(mine.p, None, mine.g, mine.y_sign, mine.y_enc, x_sign, x_enc)


# ===========================================================================
# Проверка сертификата собеседника
# ===========================================================================

class CheckResult:
    def __init__(self):
        self.ok = False             # сертификат принят
        self.same_ca = False        # V((C_A) s/k_Y, K_Y1) = 0
        self.cross = None           # кросс-сертификат, через который построена цепочка
        self.chain = None           # (root_cert, my_sub_cert, their_sub_cert) при иерархии через Корень
        self.date_ok = False
        self.keys = None            # K владельца из сертификата
        self.reason = ""

    def summary(self):
        if self.ok and self.same_ca:
            return "тот же УЦ"
        if self.ok and self.cross is not None:
            return f"доверенный УЦ «{self.cross.owner}» (кросс-сертификат)"
        if self.ok and self.chain is not None:
            return f"доверенный дочерний УЦ «{self.chain[2].owner}» (цепочка через «{self.chain[0].owner}»)"
        return self.reason


def check_certificate(cert, my_cert, now, find_cross=None, log=None,
                      find_hierarchy=None, my_root_cert=None, attached_sub_cert=None):
    """Клиент B проверяет сертификат C_A, полученный от клиента A.

    my_cert           — свой сертификат B: из него берётся K_Y1 (ключ своего УЦ);
    now               — текущее время строкой «ГГГГ-ММ-ДД чч:мм:сс»;
    find_cross        — спросить свой УЦ, есть ли кросс-сертификат на ключ чужого УЦ;
    find_hierarchy    — спросить свой УЦ цепочку через Корневой УЦ: (C_Root, C_MySub, C_TheirSub);
    my_root_cert      — известный клиенту сертификат Корневого УЦ (якорь доверия);
    attached_sub_cert — приложенный сертификат дочернего УЦ (например, при атаке Евы).
    """
    result = CheckResult()
    note(log, f"===== Проверка сертификата {cert.describe()} =====")
    for line in cert.to_text().splitlines()[1:-1]:
        note(log, "   " + line)
    try:
        result.keys = cert.subject_keys()
        their_ca = cert.ca_key()
    except (ValueError, TypeError) as e:
        result.reason = f"сертификат повреждён: {e}"
        note(log, "✘ " + result.reason)
        return result
    my_ca = my_cert.ca_key()
    note(log, "")
    note(log, f"K_Y1 — ключ МОЕГО УЦ «{my_cert.issuer}» (из моего сертификата, полученного при регистрации):")
    for line in key_lines("   ", my_ca):
        note(log, line)
    note(log, f"K_Y — ключ УЦ «{cert.issuer}», записанный в полученном сертификате:")
    for line in key_lines("   ", their_ca):
        note(log, line)
    note(log, "   ключи " + ("совпадают" if same_key(my_ca, their_ca) else "РАЗНЫЕ"))
    note(log, "")
    note(log, "Шаг 1. Тот ли это УЦ? ((C_A) s/k_Y, K_Y1) —V→ {0; 1}")
    v = verify_certificate(cert, my_ca, log, label="K_Y1")
    if v == 0:
        result.same_ca = True
        note(log, "   V = 0: ключ K_Y1 соответствует k_Y, которым подписан сертификат, значит")
        note(log, "   K_Y1 = K_Y — отправитель зарегистрирован в ТОМ ЖЕ УЦ, что и я.")
        chain_ok = True
    elif same_key(my_ca, their_ca):
        result.reason = "сертификат изменён или подделан (ключ УЦ наш, а подпись не сходится)"
        note(log, "   V = 1, хотя в сертификате указан ключ МОЕГО УЦ → " + result.reason)
        chain_ok = False
    else:
        note(log, f"   V = 1: сертификат подписан НЕ моим УЦ (издатель «{cert.issuer}»).")
        note(log, "   (Для сравнения — проверка ключом K_Y, вписанным в сам сертификат:)")
        v_self = verify_certificate(cert, their_ca, log, label="K_Y из сертификата")
        note(log, "   Это ничего не доказывает: подделыватель сам впишет свой ключ УЦ."
                  if v_self == 0 else "   Сертификат не сходится даже с ключом, вписанным в него.")
        chain_ok = check_chain(cert, my_cert, their_ca, now, find_cross, find_hierarchy,
                               my_root_cert, attached_sub_cert, result, log)
    note(log, "")
    note(log, f"Шаг 2. Срок действия: {cert.get(F_FROM)} … {cert.get(F_TO)}, сейчас {now}")
    result.date_ok = cert.get(F_FROM) <= now <= cert.get(F_TO)
    note(log, "   → действует" if result.date_ok else "   → НЕ действует (срок истёк или ещё не начался)")
    note(log, f"Шаг 3. Тип: «{cert.kind}» — " + ("сертификат клиента ✔" if cert.kind == KIND_CLIENT
                                                 else "НЕ сертификат клиента ✘"))
    result.ok = chain_ok and result.date_ok and cert.kind == KIND_CLIENT
    if chain_ok and not result.date_ok:
        result.reason = "срок действия сертификата истёк"
    elif chain_ok and cert.kind != KIND_CLIENT:
        result.reason = "это не сертификат клиента"
    note(log, "")
    if result.ok:
        note(log, f"ИТОГ: сертификат ПРИНЯТ ({result.summary()}).")
        note(log, f"Открытый ключ «{cert.owner}» K_A извлечён из сертификата:")
        for line in key_lines("   ", result.keys):
            note(log, line)
    else:
        note(log, f"ИТОГ: сертификат ОТКЛОНЁН — {result.reason}.")
    return result


def check_hierarchy_chain(cert, my_cert, their_ca, now, chain, my_root_cert, result, log):
    """Проверить иерархическую цепочку доверия: Корневой УЦ → Дочерний УЦ-2 → отправитель."""
    root_cert, my_sub, their_sub = chain
    note(log, "")
    note(log, f"Шаг 1г. Проверка цепочки через Корневой УЦ «{root_cert.owner}»:")
    root_key = root_cert.ca_key()
    if my_root_cert is not None and not same_key(root_key, my_root_cert.ca_key()):
        result.reason = "ключ Корневого УЦ в цепочке не совпадает с доверенным Корневым УЦ"
        note(log, "   ✘ " + result.reason)
        return False
    if root_cert.kind != KIND_ROOT or verify_certificate(root_cert, root_key, log, label="K_Root") != 0:
        result.reason = "самоподписанный сертификат Корневого УЦ не прошёл проверку"
        note(log, "   ✘ " + result.reason)
        return False
    note(log, f"   Проверяем, что МОЙ УЦ «{my_cert.issuer}» подписан этим же Корневым УЦ:")
    if my_sub.kind != KIND_SUB_CA or not same_key(my_sub.subject_keys(), my_cert.ca_key()):
        result.reason = "сертификат моего дочернего УЦ в цепочке не соответствует моему УЦ"
        note(log, "   ✘ " + result.reason)
        return False
    if verify_certificate(my_sub, root_key, log, label="K_Root") != 0:
        result.reason = "сертификат моего дочернего УЦ не подписан Корневым УЦ"
        note(log, "   ✘ " + result.reason)
        return False
    if not (my_sub.get(F_FROM) <= now <= my_sub.get(F_TO)):
        result.reason = "срок действия сертификата моего дочернего УЦ истёк"
        note(log, "   ✘ " + result.reason)
        return False
    note(log, f"   Проверяем сертификат чужого дочернего УЦ «{their_sub.owner}» ключом Корневого УЦ:")
    if their_sub.kind != KIND_SUB_CA or not same_key(their_sub.subject_keys(), their_ca):
        result.reason = "сертификат дочернего УЦ в цепочке выдан на другой ключ"
        note(log, "   ✘ " + result.reason)
        return False
    if verify_certificate(their_sub, root_key, log, label="K_Root") != 0:
        result.reason = f"сертификат дочернего УЦ «{their_sub.owner}» не подписан Корневым УЦ «{root_cert.owner}»"
        note(log, "   ✘ " + result.reason)
        return False
    if not (their_sub.get(F_FROM) <= now <= their_sub.get(F_TO)):
        result.reason = f"срок действия сертификата дочернего УЦ «{their_sub.owner}» истёк"
        note(log, "   ✘ " + result.reason)
        return False
    note(log, f"   Проверяем сертификат «{cert.owner}» ключом подтверждённого дочернего УЦ «{their_sub.owner}»:")
    if verify_certificate(cert, their_sub.subject_keys(), log, label=f"K_Sub «{their_sub.owner}»") != 0:
        result.reason = "сертификат отправителя не подписан подтверждённым дочерним УЦ"
        note(log, "   ✘ " + result.reason)
        return False
    note(log, f"   ✔ Цепочка доверия подтверждена: Корневой УЦ «{root_cert.owner}» → "
              f"«{their_sub.owner}» → «{cert.owner}»")
    result.chain = (root_cert, my_sub, their_sub)
    return True


def check_chain(cert, my_cert, their_ca, now, find_cross, find_hierarchy,
                my_root_cert, attached_sub_cert, result, log):
    """Отправитель из другого УЦ: проверяем кросс-сертификат, затем цепочку через Корневой УЦ."""
    note(log, "")
    note(log, f"Шаг 1а. Доверяет ли мой УЦ «{my_cert.issuer}» УЦ «{cert.issuer}»?")
    note(log, f"   Запрашиваем у своего УЦ доверие для ключа K_Y2 = {short(their_ca.y_sign)}")
    cross = find_cross(their_ca) if find_cross is not None else None
    if cross is not None:
        note(log, f"   Получен кросс-сертификат {cross.describe()}:")
        for line in cross.to_text().splitlines()[1:-1]:
            note(log, "      " + line)
        note(log, "Шаг 1б. Кросс-сертификат подписан МОИМ УЦ? ((C_Y2) s/k_Y1, K_Y1) —V→ ?")
        if verify_certificate(cross, my_cert.ca_key(), log, label="K_Y1") != 0 or cross.kind != KIND_CROSS:
            result.reason = "кросс-сертификат не подписан моим УЦ"
            note(log, "   ✘ " + result.reason)
            return False
        if not same_key(cross.subject_keys(), their_ca):
            result.reason = "кросс-сертификат выдан на другой ключ УЦ"
            note(log, "   ✘ " + result.reason)
            return False
        note(log, "   Ключ K_Y2 из кросс-сертификата = ключ УЦ в сертификате отправителя ✔")
        note(log, "Шаг 1в. ((C_A) s/k_Y2, K_Y2) —V→ ? — ключом, за который поручился мой УЦ:")
        if verify_certificate(cert, cross.subject_keys(), log, label="K_Y2") != 0:
            result.reason = "сертификат отправителя не подписан доверенным УЦ"
            note(log, "   ✘ " + result.reason)
            return False
        note(log, f"   Цепочка доверия (кросс-сертификация): мой УЦ «{my_cert.issuer}» → "
                  f"УЦ «{cert.issuer}» → «{cert.owner}» ✔")
        result.cross = cross
        return True

    note(log, "   Прямого кросс-сертификата нет — проверяем общую иерархию (Корневой УЦ)…")
    chain = find_hierarchy(their_ca) if find_hierarchy is not None else None
    if chain is not None:
        return check_hierarchy_chain(cert, my_cert, their_ca, now, chain, my_root_cert, result, log)

    if attached_sub_cert is not None and my_root_cert is not None:
        note(log, "")
        note(log, "К сообщению приложен сертификат дочернего УЦ — проверяем его ключом НАСТОЯЩЕГО Корневого УЦ:")
        verify_certificate(attached_sub_cert, my_root_cert.ca_key(), log,
                           label=f"K_Root «{my_root_cert.owner}»")
        result.reason = (f"поддельный дочерний УЦ «{cert.issuer}» — приложенный сертификат "
                         f"дочернего УЦ НЕ подписан настоящим Корневым УЦ «{my_root_cert.owner}»")
        note(log, "   ✘ " + result.reason)
        return False
    if cert.issuer == my_cert.issuer:
        result.reason = (f"сертификат выдан от имени моего УЦ «{cert.issuer}», но подписан ЧУЖИМ "
                         f"ключом — поддельный УЦ")
        note(log, "   Ни кросс-сертификата, ни подписи Корня → " + result.reason)
        return False
    if my_root_cert is not None:
        result.reason = (f"дочерний УЦ «{cert.issuer}» не сертифицирован Корневым УЦ "
                         f"«{my_root_cert.owner}» и нет кросс-сертификата (поддельный или чужой дочерний УЦ)")
        note(log, "   ✘ " + result.reason)
        return False
    result.reason = (f"отправитель зарегистрирован в другом УЦ «{cert.issuer}», "
                     f"которому мой УЦ не доверяет (нет кросс-сертификата)")
    note(log, "   Кросс-сертификата нет → " + result.reason)
    return False


# ===========================================================================
# Сообщение = сертификат отправителя [+ сертификат дочернего УЦ] + подписанный пакет
# ===========================================================================

def pack_message(cert_text, packet, sub_cert_text=None):
    """(m) s/k_A → B  и  (C_A) s/k_Y → B — одним сообщением."""
    parts = [cert_text]
    if sub_cert_text:
        parts.append(SUB_CA_BEGIN + "\n" + sub_cert_text)
    parts.append(MESSAGE_BEGIN + "\n" + packet)
    return "\n".join(parts)


def unpack_message_full(text):
    """Разобрать сообщение: (cert, cert_text, packet, sub_cert, sub_cert_text)."""
    head, found, packet = text.partition("\n" + MESSAGE_BEGIN + "\n")
    if not found:
        raise ValueError("пакет повреждён: нет сертификата отправителя")
    cert_text, has_sub, sub_text = head.partition("\n" + SUB_CA_BEGIN + "\n")
    sub_cert = Certificate.from_text(sub_text) if has_sub and sub_text.strip() else None
    return Certificate.from_text(cert_text), cert_text, packet, sub_cert, (sub_text if has_sub else None)


def unpack_message(text):
    cert, cert_text, packet, _, _ = unpack_message_full(text)
    return cert, cert_text, packet
