#!/usr/bin/env python3
"""Serviços falsos do laboratório: escutam apenas em 127.0.0.1.

- 2222/tcp: banner de SSH falso
- 8000/tcp: servidor HTTP simples
"""
import http.server
import os
import socket
import threading

BIND = "127.0.0.1"
SSH_PORT = int(os.environ.get("LAB_SSH_PORT", "2222"))
HTTP_PORT = int(os.environ.get("LAB_HTTP_PORT", "8000"))
BANNER = b"SSH-2.0-OpenSSH_9.6lab\r\n"


def servir_ssh() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((BIND, SSH_PORT))
        srv.listen(10)
        while True:
            conn, _ = srv.accept()
            with conn:
                try:
                    conn.sendall(BANNER)
                except OSError:
                    pass


def servir_http() -> None:
    handler = http.server.SimpleHTTPRequestHandler
    with http.server.ThreadingHTTPServer((BIND, HTTP_PORT), handler) as srv:
        srv.serve_forever()


def main() -> None:
    threading.Thread(target=servir_ssh, daemon=True).start()
    print(f"ssh falso  em {BIND}:{SSH_PORT}")
    print(f"http falso em {BIND}:{HTTP_PORT}")
    servir_http()


if __name__ == "__main__":
    main()
