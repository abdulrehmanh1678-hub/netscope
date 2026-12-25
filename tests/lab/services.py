"""The listeners on the lab's "ports" host. Each behaves like a service that a scanner meets."""

import socket
import threading

GREETS = {22: b"SSH-2.0-OpenSSH_9.6\r\n", 21: b"220 lab \x1b[31mFTP\x1b[0m ready\r\n"}
ANSWERS = {
    80: b"HTTP/1.0 200 OK\r\nServer: lab\r\n\r\n",
    40000: b"HTTP/1.0 404 Not Found\r\nServer: hidden\r\n\r\n",
}
SILENT = [6379]


def serve(client: socket.socket, port: int) -> None:
    with client:
        client.settimeout(20)
        try:
            client.sendall(GREETS.get(port, b""))
            while client.recv(1024):
                if port in ANSWERS:
                    client.sendall(ANSWERS[port])
                    return
        except OSError:
            pass


def listen(port: int) -> None:
    with socket.create_server(("", port), backlog=128) as server:
        while True:
            client, _ = server.accept()
            threading.Thread(target=serve, args=(client, port), daemon=True).start()


threads = [threading.Thread(target=listen, args=(port,)) for port in [*GREETS, *ANSWERS, *SILENT]]
for thread in threads:
    thread.start()
