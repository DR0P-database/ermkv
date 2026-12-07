"""
Передача данных между двумя окнами программы по TCP.

Одно окно «ждёт подключения» (сервер), второе «подключается» (клиент).
  * два окна на одном компьютере  — адрес 127.0.0.1;
  * два разных компьютера         — IP-адрес того, кто ждёт подключения.
Криптографии здесь нет — только доставка строк.

Формат: одно сообщение = одна строка "ТИП текст\n".
Переводы строк внутри текста записываются как \\n (а сама \\ — как \\\\),
чтобы сообщение не разорвалось на несколько строк.
"""

import socket
import threading


class Connection:
    def __init__(self, on_message, on_status):
        self.on_message = on_message      # вызывается как on_message(тип, текст)
        self.on_status = on_status        # вызывается как on_status(строка)
        self.sock = None

    def listen(self, port):
        """Ждать подключения собеседника. Возвращает фактический порт."""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen(1)
        port = server.getsockname()[1]

        def wait():
            sock, address = server.accept()
            server.close()
            self._start(sock, f"подключился {address[0]}")

        threading.Thread(target=wait, daemon=True).start()
        return port

    def connect(self, host, port):
        """Подключиться к собеседнику, который ждёт."""
        sock = socket.create_connection((host, port), timeout=5)
        sock.settimeout(None)
        self._start(sock, f"подключено к {host}:{port}")

    def send(self, kind, text):
        if self.sock is None:
            raise ConnectionError("нет соединения с собеседником")
        line = kind + " " + escape(text) + "\n"
        self.sock.sendall(line.encode("utf-8"))

    def close(self):
        sock = self.sock          # поток чтения может обнулить self.sock в любой момент
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)   # собеседник сразу узнает о разрыве
            except OSError:
                pass
            sock.close()

    def _start(self, sock, status):
        self.sock = sock
        self.on_status(status)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        """Фоновый поток: читаем строки, пока соединение открыто."""
        try:
            for line in self.sock.makefile("r", encoding="utf-8"):
                kind, _, text = line.rstrip("\n").partition(" ")
                self.on_message(kind, unescape(text))
        except OSError:
            pass
        self.sock = None
        self.on_status("соединение закрыто")


def escape(text):
    """Текст → одна строка: \\ → \\\\, перевод строки → \\n, возврат каретки → \\r."""
    return text.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")


def unescape(line):
    """Обратное к escape(): идём по символам и раскрываем пары «\\ + буква»."""
    result, i = [], 0
    while i < len(line):
        if line[i] == "\\" and i + 1 < len(line):
            result.append({"n": "\n", "r": "\r"}.get(line[i + 1], line[i + 1]))
            i += 2
        else:
            result.append(line[i])
            i += 1
    return "".join(result)


def my_ip():
    """IP-адрес этого компьютера в локальной сети (его называем собеседнику)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))       # пакеты не отправляются, просто выбор сетевой карты
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()
