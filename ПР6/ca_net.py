"""
Сеть удостоверяющего центра: сервер «запрос → ответ».

Канал между клиентами (net.Connection) взят из ПР5 без изменений. УЦ работает иначе:
к нему подключается сколько угодно клиентов и других УЦ, каждый запрос — короткое
соединение «запрос → ответ». Формат строки тот же, что в ПР5: "ТИП текст\\n",
переводы строк внутри текста экранируются функциями net.escape / net.unescape.
"""

import re
import socket
import socketserver
import subprocess
import sys
import threading

from net import escape, my_ip as _pr5_my_ip, unescape          # из ПР5


_VIRTUAL_IFACE = (
    "lo", "docker", "br-", "veth", "virbr", "tun", "tap", "wg", "utun",
    "xray", "happ", "sing", "mihomo", "clash", "v2ray", "tailscale",
    "zt", "vmnet", "vbox", "wsl", "vethernet", "radmin", "hamachi",
)


def _is_virtual_iface(name: str) -> bool:
    low = name.lower()
    return any(tag in low for tag in _VIRTUAL_IFACE)


def _ip_priority(ip: str, iface: str = "") -> int:
    """Чем меньше число — тем предпочтительнее IP для подключения по локальной сети."""
    low = iface.lower()
    if ip.startswith("127.") or ip.startswith("169.254."):
        return 100
    if _is_virtual_iface(low):
        return 80
    if low.startswith(("wl", "en", "eth")) or "wi-fi" in low or "wireless" in low or "ethernet" in low:
        return 0 if ip.startswith(("192.168.", "10.")) else 10
    if ip.startswith("192.168."):
        return 20
    if ip.startswith("10."):
        return 25
    return 40


def lan_ips() -> list:
    """Список реальных IPv4-адресов локальной сети (отсеивая VPN, Docker, WSL, loopback)."""
    found = []
    if sys.platform.startswith("linux"):
        try:
            out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show", "up"], text=True, timeout=2, stderr=subprocess.DEVNULL
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    iface = parts[1]
                    ip = parts[3].split("/")[0]
                    if not ip.startswith(("127.", "169.254.")):
                        found.append((_ip_priority(ip, iface), ip, iface))
        except (OSError, subprocess.SubprocessError):
            pass
    elif sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["ipconfig"], text=True, timeout=3, errors="ignore", stderr=subprocess.DEVNULL
            )
            iface = ""
            for line in out.splitlines():
                if line and not line[0].isspace() and ":" in line:
                    iface = line.split(":", 1)[0].strip()
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                if m and ("IPv4" in line or "IP-адрес" in line or "IP Address" in line):
                    ip = m.group(1)
                    if not ip.startswith(("127.", "169.254.")):
                        found.append((_ip_priority(ip, iface), ip, iface))
        except (OSError, subprocess.SubprocessError):
            pass
    if not found:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if not ip.startswith(("127.", "169.254.")):
                    found.append((_ip_priority(ip), ip, ""))
        except OSError:
            pass
    found.sort(key=lambda item: item[0])
    # Если есть хоть один не-виртуальный IP (приоритет < 80), отбрасываем VPN/Docker
    real = [item for item in found if item[0] < 80]
    chosen = real or found
    result = []
    for _, ip, _ in chosen:
        if ip not in result:
            result.append(ip)
    return result


def best_lan_ip() -> str:
    """Реальный IP этого компьютера в локальной сети (Wi-Fi/Ethernet, минуя VPN и Docker)."""
    ips = lan_ips()
    if ips:
        return ips[0]
    return _pr5_my_ip()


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
