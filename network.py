import json
import os
import socket
import ssl
import struct
import threading
import time
import uuid

from certs import CA_CERT
from contact import load_contacts

UDP_DISCOVERY_PORT = 50000
MAX_HEADER_BYTES = 1024 * 1024


def send_json(sock, payload):
    raw = json.dumps(payload).encode("utf-8")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def recv_exact(sock, num_bytes):
    chunks = []
    received = 0
    while received < num_bytes:
        chunk = sock.recv(num_bytes - received)
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly.")
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def recv_json(sock):
    msg_len = struct.unpack("!I", recv_exact(sock, 4))[0]
    if msg_len > MAX_HEADER_BYTES:
        raise ValueError("Incoming message header too large.")
    return json.loads(recv_exact(sock, msg_len).decode("utf-8"))


def get_cert_email(ssl_sock):
    cert = ssl_sock.getpeercert()
    if not cert:
        return None
    for field, value in cert.get("subjectAltName", ()):
        if field == "email":
            return value
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


class NetworkNode:
    def __init__(self, user_id, key):
        self.user_id = user_id
        self.key = key
        self.node_id = uuid.uuid4().hex
        self.running = False

        self.tcp_server = None
        self.udp_server = None
        self.tcp_port = None

    def _build_ssl_context(self, server_side=False):
        purpose = ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT
        ctx = ssl.SSLContext(purpose)
        ctx.load_verify_locations(cafile=CA_CERT)
        ctx.verify_mode = ssl.CERT_REQUIRED
        if not server_side:
            ctx.check_hostname = False
        ctx.load_cert_chain(
            certfile=f"user_{self.user_id}_cert.pem",
            keyfile=f"user_{self.user_id}_key.pem",
            password=bytes(self.key),
        )
        return ctx

    def _wrap_socket(self, sock, server_side=False):
        ctx = self._build_ssl_context(server_side=server_side)
        return ctx.wrap_socket(sock, server_side=server_side)

    def _get_contacts(self):
        return load_contacts(self.user_id, self.key) or []

    def _is_saved_contact(self, email):
        if not email:
            return False
        return any(
            isinstance(c, dict) and c.get("Email", "").casefold() == email.casefold()
            for c in self._get_contacts()
        )

    def _contact_name(self, email):
        for c in self._get_contacts():
            if isinstance(c, dict) and c.get("Email", "").casefold() == email.casefold():
                return c.get("Full_Name", email)
        return email

    def start(self):
        self.running = True
        desired_port = int(os.environ.get("SD_TCP_PORT", "0"))
        self.tcp_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_server.bind(("0.0.0.0", desired_port))
        self.tcp_server.listen(10)
        self.tcp_server.settimeout(1.0)
        self.tcp_port = self.tcp_server.getsockname()[1]

        self.udp_server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                self.udp_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        self.udp_server.bind(("", UDP_DISCOVERY_PORT))
        self.udp_server.settimeout(1.0)

        threading.Thread(target=self._tcp_accept_loop, daemon=True).start()
        threading.Thread(target=self._udp_listen_loop, daemon=True).start()

    def stop(self):
        self.running = False
        for sock in (self.tcp_server, self.udp_server):
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass

    # UDP discovery

    def _udp_listen_loop(self):
        while self.running:
            try:
                data, addr = self.udp_server.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                msg = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue

            if msg.get("type") == "DISCOVER" and msg.get("node_id") != self.node_id:
                reply = json.dumps({
                    "type": "HERE",
                    "tcp_port": self.tcp_port,
                    "node_id": self.node_id,
                }).encode("utf-8")
                try:
                    self.udp_server.sendto(reply, addr)
                except OSError:
                    pass

    def discover_peers(self, wait_seconds=1.5):
        discovered = set()
        manual = os.environ.get("SD_PEERS", "").strip()
        if manual:
            for entry in manual.split(","):
                if ":" in entry:
                    host, port = entry.strip().rsplit(":", 1)
                    discovered.add((host, int(port)))

        probe = json.dumps({"type": "DISCOVER", "node_id": self.node_id}).encode("utf-8")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.3)

        try:
            for target in (("<broadcast>", UDP_DISCOVERY_PORT), ("127.0.0.1", UDP_DISCOVERY_PORT)):
                try:
                    sock.sendto(probe, target)
                except OSError:
                    pass

            deadline = time.monotonic() + wait_seconds
            while time.monotonic() < deadline:
                try:
                    data, addr = sock.recvfrom(1024)
                    msg = json.loads(data.decode("utf-8"))
                    if msg.get("type") == "HERE" and msg.get("node_id") != self.node_id:
                        discovered.add((addr[0], int(msg["tcp_port"])))
                except socket.timeout:
                    continue
                except (OSError, ValueError, KeyError):
                    continue
        finally:
            sock.close()

        return discovered

    # mTLS TCP server side 

    def _tcp_accept_loop(self):
        while self.running:
            try:
                raw_conn, addr = self.tcp_server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(raw_conn, addr), daemon=True).start()

    def _handle_client(self, raw_conn, addr):
        conn = None
        try:
            raw_conn.settimeout(10.0)
            conn = self._wrap_socket(raw_conn, server_side=True)
            peer_email = get_cert_email(conn)
            req = recv_json(conn)

            if req.get("type") == "CHECK_CONTACT":
                if self._is_saved_contact(peer_email):
                    send_json(conn, {"status": "OK"})
                else:
                    send_json(conn, {"status": "NO"})
        except (OSError, ssl.SSLError, ValueError, KeyError, ConnectionError):
            pass
        finally:
            try:
                (conn or raw_conn).close()
            except OSError:
                pass

    # mTLS TCP client side

    def list_online_contacts(self):
        peers = self.discover_peers()
        online = {}

        for ip, port in peers:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_sock.settimeout(3.0)
            sock = None
            try:
                raw_sock.connect((ip, port))
                sock = self._wrap_socket(raw_sock, server_side=False)
                peer_email = get_cert_email(sock)
                send_json(sock, {"type": "CHECK_CONTACT"})
                reply = recv_json(sock)

                if reply.get("status") == "OK" and self._is_saved_contact(peer_email):
                    online[peer_email.casefold()] = (
                        self._contact_name(peer_email),
                        peer_email,
                    )
            except (OSError, ssl.SSLError, ValueError, KeyError, ConnectionError):
                continue
            finally:
                try:
                    (sock or raw_sock).close()
                except OSError:
                    pass

        if not online:
            print("No contacts are currently online.")
        else:
            print("The following contacts are online:")
            for name, email in online.values():
                print(f"* {name} <{email}>")

        return online
