"""Повторы, нумерация сообщений и TCP-транспорт между двумя экземплярами."""

import queue

import pytest

from elgamal.app.launcher import parse_args
from elgamal.app.transport import PeerLink
from elgamal.protocol import (Channel, Packet, Participant, distribute_keys, message_kind,
                              receive_message, send_message)
from elgamal.rng import SecureRandom


@pytest.fixture
def pair():
    rng = SecureRandom(b"network")
    alice, bob = Participant("Алиса"), Participant("Боб")
    alice.generate_keys(64, rng)
    bob.generate_keys(64, rng)
    distribute_keys([alice, bob], Channel(), rng)
    return alice, bob, rng


def test_replay_rejected(pair) -> None:
    alice, bob, rng = pair
    first = send_message(alice, "Боб", "pay 100", rng, 1_700_000_000).packet.serialize()
    assert receive_message(bob, first).ok
    replay = receive_message(bob, first)
    assert replay.replay and not replay.ok and replay.verification.valid
    second = send_message(alice, "Боб", "pay 200", rng, 1_700_000_001).packet
    assert second.seq == 2 and receive_message(bob, second.serialize()).ok


def test_header_is_signed(pair) -> None:
    alice, bob, rng = pair
    pkt = send_message(alice, "Боб", "x", rng, 1_700_000_000).packet
    for field, value in (("seq", 99), ("timestamp", 1)):
        forged = Packet.parse(pkt.serialize())
        setattr(forged, field, value)
        rep = receive_message(bob, forged.serialize())
        assert rep.verification is not None and not rep.verification.valid


def test_out_of_order_old_packet_rejected(pair) -> None:
    alice, bob, rng = pair
    old = send_message(alice, "Боб", "старое", rng).packet.serialize()
    new = send_message(alice, "Боб", "новое", rng).packet.serialize()
    assert receive_message(bob, new).ok
    assert receive_message(bob, old).replay


def test_rekey_resets_numbering(pair) -> None:
    alice, bob, rng = pair
    assert receive_message(bob, send_message(alice, "Боб", "a", rng).packet.serialize()).ok
    alice.generate_keys(64, rng, keep_keyring=True)
    assert "Боб" in alice.keyring
    bob.accept_bundle(alice.public_bundle().serialize(), rng)
    pkt = send_message(alice, "Боб", "b", rng).packet
    assert pkt.seq == 1 and receive_message(bob, pkt.serialize()).ok


def test_message_kind(pair) -> None:
    alice, _, rng = pair
    assert message_kind(alice.public_bundle().serialize()) == "keys"
    assert message_kind(send_message(alice, "Боб", "x", rng).packet.serialize()) == "message"
    assert message_kind("hello") is None


def _next(link: PeerLink, kind: str) -> str:
    while True:
        got_kind, payload = link.events.get(timeout=5)
        if got_kind == kind:
            return payload
        assert got_kind != "error", payload


def test_two_instances_over_tcp(pair) -> None:
    alice, bob, rng = pair
    server, client = PeerLink(), PeerLink()
    try:
        port = server.listen(0, "127.0.0.1")
        client.connect("127.0.0.1", port, attempts=10, delay=0.1)
        _next(server, "connected")
        _next(client, "connected")

        client.send(alice.public_bundle().serialize())
        assert message_kind(_next(server, "message")) == "keys"

        big = "Документ " * 2000
        packet = send_message(alice, "Боб", big, rng).packet.serialize()
        client.send(packet)
        received = _next(server, "message")
        assert received == packet
        rep = receive_message(bob, received)
        assert rep.ok and rep.text == big

        server.send("ответ")
        assert _next(client, "message") == "ответ"

        client.close()
        assert _next(server, "disconnected")
        with pytest.raises(queue.Empty):
            client.events.get(timeout=0.3)   # закрытое пользователем соединение молчит
    finally:
        server.close()
        client.close()


def test_connect_failure_reported() -> None:
    link = PeerLink()
    link.connect("127.0.0.1", 1, attempts=2, delay=0.05)
    kind, payload = link.events.get(timeout=10)
    assert kind == "error" and "127.0.0.1:1" in payload


def test_cli_parsing() -> None:
    args = parse_args(["--peer", "--name", "Боб", "--connect", "10.0.0.5:50505"])
    assert args.peer and args.connect == ("10.0.0.5", 50505)
    assert parse_args(["--two-windows"]).two_windows
    with pytest.raises(SystemExit):
        parse_args(["--peer", "--connect", "без-порта"])
