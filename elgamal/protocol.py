"""Криптографический протокол обмена подписанными зашифрованными сообщениями.

Участники: у каждого свои параметры домена (p, q, g) и ДВЕ ключевые пары —
для шифрования и для подписи (разделение ключей по назначению).

Шаги протокола:
  1. Каждый участник генерирует параметры и ключи.
  2. Распространение ключей: открытые ключи пересылаются по каналу,
     получатель проверяет корректность параметров и сохраняет их в справочник,
     сверяя отпечаток ключа.
  3. Отправитель подписывает сообщение своим секретным ключом подписи
     и шифрует его открытым ключом шифрования получателя. Подписываются
     не только текст, но и заголовок: отправитель, получатель, номер
     сообщения и время отправки — это защищает от переадресации и повтора.
  4. Пакет (шифртекст + подпись) передаётся по открытому каналу.
  5. Получатель расшифровывает своим секретным ключом шифрования, проверяет
     подпись открытым ключом подписи отправителя и отклоняет повторы
     (номер сообщения должен строго возрастать).
"""

from .primes import GenerationStats, is_probable_prime
from .rng import SecureRandom
from .scheme import (DomainParameters, EncryptionStep, KeyPair, PublicKey,
                     Signature, SigningTrace, VerificationResult, blocks_to_bytes,
                     decrypt_block, encrypt, generate_domain, generate_keypair,
                     sign, verify)
from .sha256 import sha256


class ProtocolError(Exception):
    """Ошибка формата или логики протокола."""


# --------------------------------------------------------------------------- #
#                        Текстовая «броня» сообщений                           #
# --------------------------------------------------------------------------- #

KEYS_LABEL = "ELGAMAL PUBLIC KEYS"
MESSAGE_LABEL = "ELGAMAL SIGNED MESSAGE"


def _armor(label: str, fields: list[tuple[str, str]]) -> str:
    body = "\n".join(f"{k}: {v}" for k, v in fields)
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def _unarmor(label: str, text: str) -> dict[str, str]:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if len(lines) < 2 or lines[0] != f"-----BEGIN {label}-----" \
            or lines[-1] != f"-----END {label}-----":
        raise ProtocolError(f"нет заголовка/окончания блока «{label}»")
    fields: dict[str, str] = {}
    for ln in lines[1:-1]:
        key, sep, value = ln.partition(":")
        if not sep:
            raise ProtocolError(f"строка без разделителя «:»: {ln[:40]}")
        fields[key.strip()] = value.strip()
    return fields


def _hex(value: int) -> str:
    return format(value, "X")


def _parse_hex(fields: dict[str, str], key: str) -> int:
    if key not in fields:
        raise ProtocolError(f"отсутствует поле {key}")
    try:
        return int(fields[key], 16)
    except ValueError:
        raise ProtocolError(f"поле {key} не является шестнадцатеричным числом") from None


# --------------------------------------------------------------------------- #
#                                 Ключи                                        #
# --------------------------------------------------------------------------- #

class PublicBundle:
    """Открытые ключи участника, которые он рассылает другим."""

    __slots__ = ("owner", "encryption", "signature")

    def __init__(self, owner: str, encryption: PublicKey, signature: PublicKey) -> None:
        self.owner, self.encryption, self.signature = owner, encryption, signature

    @property
    def params(self) -> DomainParameters:
        return self.encryption.params

    def serialize(self) -> str:
        prm = self.params
        return _armor(KEYS_LABEL, [
            ("Owner", self.owner),
            ("P", _hex(prm.p)),
            ("G", _hex(prm.g)),
            ("Y-Encrypt", _hex(self.encryption.y)),
            ("Y-Sign", _hex(self.signature.y)),
        ])

    def fingerprint(self) -> str:
        prm = self.params
        material = "|".join(_hex(v) for v in (prm.p, prm.g, self.encryption.y,
                                              self.signature.y)).encode()
        digest = sha256(material).hex().upper()[:32]
        return " ".join(digest[i:i + 4] for i in range(0, 32, 4))

    @classmethod
    def parse(cls, text: str) -> "PublicBundle":
        fields = _unarmor(KEYS_LABEL, text)
        owner = fields.get("Owner", "").strip()
        if not owner:
            raise ProtocolError("не указан владелец ключа")
        p, g = _parse_hex(fields, "P"), _parse_hex(fields, "G")
        params = DomainParameters(p, (p - 1) // 2, g)
        return cls(owner,
                   PublicKey(params, _parse_hex(fields, "Y-Encrypt")),
                   PublicKey(params, _parse_hex(fields, "Y-Sign")))

    def validate(self, rng: SecureRandom) -> list[str]:
        """Проверка присланных параметров. Возвращает список проблем (пусто — ок)."""
        p, q, g = self.params.p, self.params.q, self.params.g
        problems = []
        if p.bit_length() < 17:
            problems.append("модуль p слишком мал")
        if not is_probable_prime(p, rng):
            problems.append("p не является простым")
        if not is_probable_prime(q, rng):
            problems.append("q = (p-1)/2 не является простым (p не безопасное простое)")
        if not 1 < g < p - 1:
            problems.append("g вне диапазона (1, p-1)")
        for label, y in (("Y-Encrypt", self.encryption.y), ("Y-Sign", self.signature.y)):
            if not 1 < y < p - 1:
                problems.append(f"{label} вне диапазона (1, p-1)")
        return problems


class Participant:
    """Абонент протокола."""

    __slots__ = ("name", "params", "enc", "sig", "keyring", "stats", "sent_seq",
                 "received_seq")

    def __init__(self, name: str) -> None:
        self.name = name
        self.params: DomainParameters | None = None
        self.enc: KeyPair | None = None
        self.sig: KeyPair | None = None
        self.keyring: dict[str, PublicBundle] = {}
        self.stats: GenerationStats | None = None
        self.sent_seq: dict[str, int] = {}       # последний отправленный номер по адресатам
        self.received_seq: dict[str, int] = {}   # последний принятый номер по отправителям

    @property
    def has_keys(self) -> bool:
        return self.enc is not None and self.sig is not None

    def generate_keys(self, bits: int, rng: SecureRandom, keep_keyring: bool = False) -> None:
        """Новые параметры домена и ключи. Старые сообщения этому абоненту
        становятся нерасшифровываемыми, нумерация собственных сообщений начинается заново."""
        self.stats = GenerationStats(bits, safe=True)
        self.params = generate_domain(bits, rng, self.stats)
        self.enc = generate_keypair(self.params, rng)
        self.sig = generate_keypair(self.params, rng)
        if not keep_keyring:
            self.keyring.clear()
        self.sent_seq.clear()
        self.received_seq.clear()

    def public_bundle(self) -> PublicBundle:
        if self.enc is None or self.sig is None:
            raise ProtocolError(f"у участника {self.name} нет ключей")
        return PublicBundle(self.name, self.enc.public, self.sig.public)

    def accept_bundle(self, text: str, rng: SecureRandom) -> PublicBundle:
        bundle = PublicBundle.parse(text)
        if bundle.owner == self.name:
            raise ProtocolError("получен собственный ключ")
        if problems := bundle.validate(rng):
            raise ProtocolError("ключ отклонён: " + "; ".join(problems))
        old = self.keyring.get(bundle.owner)
        if old is not None and old.fingerprint() != bundle.fingerprint():
            # абонент сменил ключи — нумерация его сообщений начинается заново
            self.received_seq.pop(bundle.owner, None)
            self.sent_seq.pop(bundle.owner, None)
        self.keyring[bundle.owner] = bundle
        return bundle


# --------------------------------------------------------------------------- #
#                              Канал связи                                    #
# --------------------------------------------------------------------------- #

class Transmission:
    __slots__ = ("kind", "sender", "recipient", "original", "delivered")

    def __init__(self, kind: str, sender: str, recipient: str, text: str) -> None:
        self.kind, self.sender, self.recipient = kind, sender, recipient
        self.original = text
        self.delivered: str | None = None

    @property
    def tampered(self) -> bool:
        return self.delivered is not None and self.delivered != self.original


class Channel:
    """Открытый канал связи. Всё, что по нему идёт, доступно злоумышленнику."""

    __slots__ = ("history",)

    def __init__(self) -> None:
        self.history: list[Transmission] = []

    def send(self, kind: str, sender: str, recipient: str, text: str) -> Transmission:
        record = Transmission(kind, sender, recipient, text)
        self.history.append(record)
        return record

    @staticmethod
    def deliver(record: Transmission, text: str | None = None) -> str:
        """Доставка; text — то, что реально дошло (возможно, изменено в канале)."""
        record.delivered = record.original if text is None else text
        return record.delivered


def distribute_keys(participants: list[Participant], channel: Channel,
                    rng: SecureRandom) -> list[str]:
    """Каждый участник рассылает свои открытые ключи всем остальным."""
    log = []
    for sender in participants:
        armored = sender.public_bundle().serialize()
        for recipient in participants:
            if recipient is sender:
                continue
            record = channel.send("ключи", sender.name, recipient.name, armored)
            bundle = recipient.accept_bundle(channel.deliver(record), rng)
            log.append(f"{sender.name} → {recipient.name}: открытые ключи шифрования и "
                       f"подписи приняты, отпечаток {bundle.fingerprint()}")
    return log


# --------------------------------------------------------------------------- #
#                               Сообщения                                      #
# --------------------------------------------------------------------------- #

def message_kind(text: str) -> str | None:
    """Тип текстового блока по заголовку: 'keys', 'message' или None."""
    first = text.lstrip().split("\n", 1)[0].strip()
    if first == f"-----BEGIN {KEYS_LABEL}-----":
        return "keys"
    if first == f"-----BEGIN {MESSAGE_LABEL}-----":
        return "message"
    return None


def signed_payload(sender: str, recipient: str, seq: int, timestamp: int,
                   data: bytes) -> bytes:
    """Подписываемые данные M = заголовок ‖ текст."""
    header = f"From: {sender}\nTo: {recipient}\nSeq: {seq}\nTime: {timestamp}\n\n"
    return header.encode("utf-8") + data


class Packet:
    """Подписанное зашифрованное сообщение."""

    __slots__ = ("sender", "recipient", "seq", "timestamp", "blocks", "signature")

    def __init__(self, sender: str, recipient: str, seq: int, timestamp: int,
                 blocks: list[tuple[int, int]], signature: Signature) -> None:
        self.sender, self.recipient = sender, recipient
        self.seq, self.timestamp = seq, timestamp
        self.blocks, self.signature = blocks, signature

    def serialize(self) -> str:
        fields = [("From", self.sender), ("To", self.recipient),
                  ("Seq", str(self.seq)), ("Time", str(self.timestamp)),
                  ("Blocks", str(len(self.blocks)))]
        fields += [(f"C{i}", f"{_hex(a)} {_hex(b)}") for i, (a, b) in enumerate(self.blocks, 1)]
        fields += [("Signature-R", _hex(self.signature.r)),
                   ("Signature-S", _hex(self.signature.s))]
        return _armor(MESSAGE_LABEL, fields)

    @classmethod
    def parse(cls, text: str) -> "Packet":
        fields = _unarmor(MESSAGE_LABEL, text)
        try:
            count = int(fields.get("Blocks", ""))
            seq = int(fields.get("Seq", ""))
            timestamp = int(fields.get("Time", ""))
        except ValueError:
            raise ProtocolError("поля Blocks, Seq и Time должны быть целыми числами") from None
        blocks = []
        for i in range(1, count + 1):
            parts = fields.get(f"C{i}", "").split()
            if len(parts) != 2:
                raise ProtocolError(f"блок C{i} должен содержать две компоненты (a, b)")
            try:
                blocks.append((int(parts[0], 16), int(parts[1], 16)))
            except ValueError:
                raise ProtocolError(f"блок C{i}: не шестнадцатеричные числа") from None
        signature = Signature(_parse_hex(fields, "Signature-R"),
                              _parse_hex(fields, "Signature-S"))
        return cls(fields.get("From", ""), fields.get("To", ""), seq, timestamp, blocks,
                   signature)


class SendReport:
    __slots__ = ("data", "signed", "signing", "encryption", "packet", "recipient_key",
                 "sender_key")

    def __init__(self, data: bytes, signed: bytes, signing: SigningTrace,
                 encryption: list[EncryptionStep], packet: Packet, recipient_key: PublicKey,
                 sender_key: KeyPair) -> None:
        self.data, self.signed = data, signed
        self.signing, self.encryption = signing, encryption
        self.packet, self.recipient_key, self.sender_key = packet, recipient_key, sender_key


class ReceiveReport:
    __slots__ = ("packet", "plain_blocks", "damaged_blocks", "data", "text",
                 "verification", "replay", "error")

    def __init__(self) -> None:
        self.replay = False
        self.packet: Packet | None = None
        self.plain_blocks: list[int] = []
        self.damaged_blocks: list[int] = []
        self.data: bytes | None = None
        self.text: str | None = None
        self.verification: VerificationResult | None = None
        self.error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.verification is not None and self.verification.valid


def send_message(sender: Participant, recipient: str, text: str, rng: SecureRandom,
                 timestamp: int = 0) -> SendReport:
    """Подписать (ключ подписи отправителя) и зашифровать (ключ получателя).

    timestamp — время отправки (секунды Unix), его передаёт вызывающая сторона:
    ядро не обращается к системным часам.
    """
    if sender.sig is None:
        raise ProtocolError(f"у {sender.name} нет ключа подписи")
    if recipient not in sender.keyring:
        raise ProtocolError(f"у {sender.name} нет открытого ключа абонента {recipient} — "
                            "сначала распространите ключи")
    if not text:
        raise ProtocolError("пустое сообщение")
    data = text.encode("utf-8")
    seq = sender.sent_seq.get(recipient, 0) + 1
    signed = signed_payload(sender.name, recipient, seq, timestamp, data)
    recipient_key = sender.keyring[recipient].encryption
    signing = sign(signed, sender.sig.private, rng)
    steps = encrypt(data, recipient_key, rng)
    packet = Packet(sender.name, recipient, seq, timestamp,
                    [(st.a, st.b) for st in steps], signing.signature)
    sender.sent_seq[recipient] = seq
    return SendReport(data, signed, signing, steps, packet, recipient_key, sender.sig)


def receive_message(recipient: Participant, packet_text: str) -> ReceiveReport:
    """Расшифровать своим секретным ключом и проверить ЭЦП отправителя."""
    report = ReceiveReport()
    try:
        packet = report.packet = Packet.parse(packet_text)
        if recipient.enc is None:
            raise ProtocolError(f"у {recipient.name} нет ключа шифрования")
        if packet.recipient != recipient.name:
            raise ProtocolError(f"пакет адресован «{packet.recipient}», а не {recipient.name}")
        if packet.sender not in recipient.keyring:
            raise ProtocolError(f"неизвестный отправитель «{packet.sender}»: "
                                "его открытого ключа нет в справочнике")
        key = recipient.enc.private
        report.plain_blocks = [decrypt_block(a, b, key) for a, b in packet.blocks]
        report.data, report.damaged_blocks = blocks_to_bytes(report.plain_blocks, key.params.p)
        report.text = report.data.decode("utf-8", errors="replace")
        signed = signed_payload(packet.sender, packet.recipient, packet.seq,
                                packet.timestamp, report.data)
        report.verification = verify(signed, packet.signature,
                                     recipient.keyring[packet.sender].signature)
        if report.verification.valid:
            last = recipient.received_seq.get(packet.sender, 0)
            if packet.seq <= last:
                report.replay = True
                raise ProtocolError(f"повтор: сообщение № {packet.seq} уже принималось "
                                    f"(последний принятый № {last})")
            recipient.received_seq[packet.sender] = packet.seq
    except (ProtocolError, ValueError) as exc:
        report.error = str(exc)
    return report
