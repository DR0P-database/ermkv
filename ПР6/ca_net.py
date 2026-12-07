"""
Сеть удостоверяющего центра: сервер «запрос → ответ».

Канал между клиентами (net.Connection) взят из ПР5 без изменений. УЦ работает иначе:
к нему подключается сколько угодно клиентов и других УЦ, каждый запрос — короткое
соединение «запрос → ответ». Формат строки тот же, что в ПР5: "ТИП текст\\n",
переводы строк внутри текста экранируются функциями net.escape / net.unescape.
"""

import socket
import socketserver
import threading

from net import escape, unescape          # из ПР5


class RequestServer:
    """Сервер «запрос → ответ» для удостоверяющего центра.

    handler(тип, текст, адрес_клиента) → (тип_ответа, текст_ответа)
    вызывается в фоновом потоке сервера (по потоку на соединение).
    """

    def __init__(self, handler):
        self.handler = handler
        self.server = None

    def listen(self, port):
        handler = self.handler

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                line = self.rfile.readline().decode("utf-8")
                if not line:
                    return
                kind, _, text = line.rstrip("\n").partition(" ")
                try:
                    answer_kind, answer = handler(kind, unescape(text), self.client_address[0])
                except Exception as e:          # ошибку отдаём клиенту, сервер продолжает работать
                    answer_kind, answer = "ERR", str(e)
                self.wfile.write((answer_kind + " " + escape(answer) + "\n").encode("utf-8"))

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("0.0.0.0", port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self.server.server_address[1]

    def close(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


def request(host, port, kind, text, timeout=60):
    """Отправить запрос серверу (УЦ) и дождаться ответа. Возвращает (тип, текст)."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall((kind + " " + escape(text) + "\n").encode("utf-8"))
        line = sock.makefile("r", encoding="utf-8").readline()
    if not line:
        raise ConnectionError("сервер закрыл соединение без ответа")
    answer_kind, _, answer = line.rstrip("\n").partition(" ")
    return answer_kind, unescape(answer)
