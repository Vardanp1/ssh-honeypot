import socket
import threading
import paramiko
import time
import os

HOST = "0.0.0.0"
PORT = 2222
LOG_FILE = "honeypot.log"

HOST_KEY = paramiko.RSAKey.generate(2048)
log_lock = threading.Lock()

def log(msg):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {msg}"
    print(line)
    with log_lock:
        with open(LOG_FILE, "a", buffering=1) as f:
            f.write(line + "\n")

class HoneypotServer(paramiko.ServerInterface):
    def __init__(self):
        self.event = threading.Event()

    def check_auth_password(self, username, password):
        log(f"LOGIN user={username} password={password}")
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

def fake_shell(chan, username):
    chan.send("\nWelcome to Ubuntu 20.04 LTS\n")
    prompt = f"{username}@server:~$ "
    chan.send(prompt)

    buffer = ""

    while True:
        try:
            data = chan.recv(1024).decode("utf-8", errors="ignore")
            if not data:
                continue

            chan.send(data)

            buffer += data

            if "\r" not in buffer and "\n" not in buffer:
                continue

            cmd = buffer.replace("\r", "").replace("\n", "").strip()
            buffer = ""

            if not cmd:
                chan.send(prompt)
                continue

            log(f"CMD user={username} cmd={cmd}")

            if cmd in ("exit", "logout"):
                chan.send("logout\n")
                break
            elif cmd == "whoami":
                chan.send(username + "\n")
            elif cmd == "uname -a":
                chan.send("Linux server 5.15.0-84-generic x86_64\n")
            elif cmd == "ls":
                chan.send("bin  boot  etc  home  lib  tmp  usr  var\n")
            else:
                chan.send(f"bash: {cmd}: command not found\n")

            chan.send(prompt)
        except Exception:
            break

    chan.close()

def handle_client(client):
    transport = paramiko.Transport(client)
    transport.add_server_key(HOST_KEY)

    server = HoneypotServer()
    try:
        transport.start_server(server=server)
    except Exception:
        transport.close()
        return

    chan = transport.accept(20)
    if chan is None:
        transport.close()
        return

    server.event.wait(10)
    if not server.event.is_set():
        transport.close()
        return

    username = transport.get_username()
    fake_shell(chan, username)
    transport.close()

def start_honeypot():
    if not os.path.exists(LOG_FILE):
        open(LOG_FILE, "w").close()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(100)

    log(f"SSH honeypot listening on {HOST}:{PORT}")

    while True:
        client, addr = sock.accept()
        log(f"Connection from {addr[0]}:{addr[1]}")
        threading.Thread(target=handle_client, args=(client,), daemon=True).start()

if __name__ == "__main__":
    start_honeypot()
