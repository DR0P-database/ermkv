"""Транспорт между экземплярами программы: одно TCP-соединение, текстовые кадры.

Это не криптография: модуль только доставляет строки (блоки открытых ключей
и подписанные зашифрованные пакеты). Целостность и подлинность обеспечивает
протокол ЭЦП, поэтому канал считается открытым и недоверенным.

Кадр: длина (4 байта, big-endian) + текст в UTF-8.
События (подключение, входящий текст, разрыв, ошибка) складываются в очередь,
которую интерфейс забирает в своём потоке.
"""

import queue
import socket
import threading

MAX_FRAME = 1 << 20  # 1 МиБ — защита от чрезмерно больших кадров
DEFAULT_PORT = 50505

type Event = tuple[str, str]  # ("connected" | "message" | "disconnected" | "error", данные)


class PeerLink:
    """Двунаправленное соединение с одним собеседником."""

    def __init__(self) -> None:
        self.events: queue.Queue[Event] = queue.Queue()
        self.peer: str | None = None
        self._sock: socket.socket | None = None
        self._server: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._generation = 0  # отличает текущее соединение от закрытых ранее

    @property
    def connected(self) -> bool:
        return self._sock is not None

    @property
    def listening(self) -> bool:
        return self._server is not None

    # ---------------------------------------------------------------- установка
    def listen(self, port: int, host: str = "0.0.0.0") -> int:
        """Ждать входящего подключения. Возвращает фактический порт."""
        self.close()
        server = socket.create_server((host, port))
        self._server = server
        generation = self._generation
        threading.Thread(target=self._accept, args=(server, generation), daemon=True).start()
        return server.getsockname()[1]

    def connect(self, host: str, port: int, attempts: int = 1, delay: float = 0.5) -> None:
        """Подключиться в фоне; attempts > 1 — повторять, пока собеседник не начнёт ждать."""
        self.close()
        generation = self._generation
        threading.Thread(target=self._connect, args=(host, port, attempts, delay, generation),
                         daemon=True).start()

    def _accept(self, server: socket.socket, generation: int) -> None:
        try:
            conn, addr = server.accept()
        except OSError:
            return  # ожидание отменено
        server.close()
        if generation != self._generation:
            conn.close()
            return
        self._server = None
        self._attach(conn, f"{addr[0]}:{addr[1]}", generation)

    def _connect(self, host: str, port: int, attempts: int, delay: float,
                 generation: int) -> None:
        last_error: OSError | None = None
        for attempt in range(attempts):
            if generation != self._generation:
                return
            try:
                sock = socket.create_connection((host, port), timeout=3)
            except OSError as exc:
                last_error = exc
                if attempt + 1 < attempts:
                    threading.Event().wait(delay)
                continue
            if generation != self._generation:
                sock.close()
                return
            self._attach(sock, f"{host}:{port}", generation)
            return
        self.events.put(("error", f"не удалось подключиться к {host}:{port}: {last_error}"))

    def _attach(self, sock: socket.socket, peer: str, generation: int) -> None:
        sock.settimeout(None)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock, self.peer = sock, peer
        self.events.put(("connected", peer))
        threading.Thread(target=self._reader, args=(sock, generation), daemon=True).start()

    # ---------------------------------------------------------------- обмен
    def send(self, text: str) -> int:
        """Отправить текст. Возвращает размер кадра в байтах."""
        sock = self._sock
        if sock is None:
            raise ConnectionError("нет соединения с собеседником")
        data = text.encode("utf-8")
        if len(data) > MAX_FRAME:
            raise ValueError("сообщение слишком велико для одного кадра")
        frame = len(data).to_bytes(4, "big") + data
        with self._send_lock:
            sock.sendall(frame)
        return len(frame)

    def _reader(self, sock: socket.socket, generation: int) -> None:
        reason = "собеседник закрыл соединение"
        try:
            while True:
                header = _recv_exact(sock, 4)
                if header is None:
                    break
                size = int.from_bytes(header, "big")
                if size > MAX_FRAME:
                    reason = f"получен слишком большой кадр ({size} байт)"
                    break
                body = _recv_exact(sock, size)
                if body is None:
                    break
                self.events.put(("message", body.decode("utf-8", errors="replace")))
        except OSError as exc:
            reason = f"ошибка соединения: {exc}"
        if generation == self._generation:
            self._sock = None
            self.peer = None
            self.events.put(("disconnected", reason))
        sock.close()

    def close(self) -> None:
        """Разорвать соединение и прекратить ожидание."""
        self._generation += 1
        for s in (self._sock, self._server):
            if s is not None:
                try:
                    if s is self._sock:
                        s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()
        self._sock = self._server = None
        self.peer = None


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def local_addresses() -> list[str]:
    """IPv4-адреса этого компьютера (для подсказки собеседнику)."""
    found: set[str] = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))  # UDP «connect» не отправляет пакетов
            found.add(probe.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(str(info[4][0]))
    except OSError:
        pass
    found.discard("127.0.0.1")
    found.discard("0.0.0.0")
    return sorted(found) + ["127.0.0.1"]


def free_port() -> int:
    """Свободный TCP-порт на этом компьютере."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
