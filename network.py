import json
import os
import socket
import ssl
import struct
import threading
import time
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory

from certs import CA_CERT
from contact import check_and_save_received_sequence, load_contacts, reserve_send_sequence
from file_transfer import (
    MAX_FILE_BYTES,
    make_transfer_nonce,
    prepare_file,
    receive_file_bytes,
    send_file_bytes,
)

UDP_DISCOVERY_PORT = 50000
MAX_HEADER_BYTES = 1024 * 1024
FILE_OFFER_TIMEOUT = 60.0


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
        self._offer_lock = threading.Lock()
        self._pending_offer = None

    # Show one pending offer and wait for the CLI to answer it.
    def _wait_for_file_approval(self, peer_email, filename, size):
        offer = {"event": threading.Event(), "accepted": False}

        with self._offer_lock:
            if self._pending_offer is not None:
                return False

            self._pending_offer = offer
            print(
                f"\nContact {peer_email!r} is sending {filename!r} "
                f"({size:,} bytes). Accept (y/n)? ",
                end="",
                flush=True,
            )

        answered = offer["event"].wait(timeout=FILE_OFFER_TIMEOUT)

        with self._offer_lock:
            self._pending_offer = None
            return answered and offer["accepted"]

    # Record the CLI's decision and wake the receiving connection handler.
    def answer_file_offer(self, accepted):
        with self._offer_lock:
            offer = self._pending_offer
            if offer is None or offer["event"].is_set():
                return False

            offer["accepted"] = accepted
            offer["event"].set()
            return True

    def _build_ssl_context(self, server_side=False):
        purpose = ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT
        ctx = ssl.SSLContext(purpose)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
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

    # Route the first request on a mutually authenticated TLS connection.
    # The earlier checkpoint always declined file offers to verify the reply path.
    # Offers from saved contacts now go to approval with the header read here.
    def _handle_client(self, raw_conn, addr):
        conn = None
        try:
            raw_conn.settimeout(10.0)
            conn = self._wrap_socket(raw_conn, server_side=True)
            peer_email = get_cert_email(conn)
            req = recv_json(conn)
            if not isinstance(req, dict):
                return

            if req.get("type") == "CHECK_CONTACT":
                if self._is_saved_contact(peer_email):
                    send_json(conn, {"status": "OK"})
                else:
                    send_json(conn, {"status": "NO"})
            elif req.get("type") == "FILE_TRANSFER":
                if not self._is_saved_contact(peer_email):
                    send_json(conn, {"type": "FILE_REJECTED"})
                    return
                self.receive_file(conn, req, peer_email)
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
    
    # Offer the file over the connected socket and wait one minute for approval.
    # After approval, restore the transfer timeout and send exactly the advertised
    # byte count. FILE_SAVED confirms the receiver matched the hash and saved it.
    def send_file(self, sock, source, offer):
        send_json(sock, offer)

        previous_timeout = sock.gettimeout()
        sock.settimeout(FILE_OFFER_TIMEOUT)
        try:
            reply = recv_json(sock)
        finally:
            sock.settimeout(previous_timeout)
        if reply == {"type": "FILE_REJECTED", "reason": "SEQUENCE_REJECTED"}:
            raise ConnectionError("The recipient could not verify the transfer sequence.")
        if reply == {"type": "FILE_REJECTED"}:
            raise ConnectionError("The recipient received the offer but did not accept it.")
        if reply != {"type": "FILE_READY"}:
            raise ConnectionError("Unexpected response to the file offer.")
        print("Contact has accepted the transfer request.")

        send_file_bytes(sock, source, offer["size"])

        reply = recv_json(sock)
        if reply == {"type": "FILE_FAILED", "reason": "HASH_MISMATCH"}:
            raise OSError("The receiver found a SHA-256 mismatch and discarded the file.")
        if reply != {"type": "FILE_SAVED"}:
            raise ConnectionError("The receiver did not confirm the save.")

    # Use the parsed offer because the sender is already waiting for FILE_READY.
    # After approval, hash the bytes written to a temporary file. Link it into
    # place only on a match, preserving any existing file with the same name.
    def receive_file(self, sock, req, peer_email):
        file_name = req.get("name")
        file_size = req.get("size")
        expected_sha256 = req.get("sha256")
        if (
            not isinstance(file_name, str)
            or not file_name.isprintable()
            or file_name in {".", ".."}
            or "/" in file_name
            or "\\" in file_name
            or type(file_size) is not int
            or not 0 <= file_size <= MAX_FILE_BYTES
            or not isinstance(expected_sha256, str)
            or len(expected_sha256) != 64
            or any(char not in "0123456789abcdef" for char in expected_sha256)
        ):
            send_json(sock, {"type": "FILE_REJECTED"})
            return

        # Save the checked sequence for the TLS-authenticated sender before prompting.
        try:
            check_and_save_received_sequence(
                self.user_id, self.key, peer_email, req.get("sequence"),
            )
        except (OSError, ValueError):
            send_json(sock, {"type": "FILE_REJECTED", "reason": "SEQUENCE_REJECTED"})
            return

        save_dir = Path("received")
        destination = save_dir / file_name
        if os.path.lexists(destination) or not self._wait_for_file_approval(
            peer_email, file_name, file_size
        ):
            send_json(sock, {"type": "FILE_REJECTED"})
            return

        save_dir.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=save_dir) as scratch:
            partial = Path(scratch) / "transfer.part"
            with partial.open("wb") as dest:
                send_json(sock, {"type": "FILE_READY"})
                hash_matches = receive_file_bytes(sock, dest, file_size, expected_sha256)

            if not hash_matches:
                send_json(sock, {"type": "FILE_FAILED", "reason": "HASH_MISMATCH"})
                return

            os.link(partial, destination)

        send_json(sock, {"type": "FILE_SAVED"})


    # Hash the file before opening a connection so the peer does not wait for the offer.
    # Discover candidate addresses, then verify the intended contact by certificate.
    # Once a transfer starts, let errors reach the CLI because retrying could
    # send the same file twice.
    def send_file_to_contact(self, recipient_email, file_path):
        if not self._is_saved_contact(recipient_email):
            raise ValueError(f"{recipient_email} is not a saved contact.")

        with open(file_path, "rb") as source:
            file_size, sha256 = prepare_file(source)
            offer = {
                "type": "FILE_TRANSFER",
                "name": os.path.basename(file_path),
                "size": file_size,
                "sha256": sha256,
                "nonce": make_transfer_nonce(self.user_id),
                "sequence": reserve_send_sequence(self.user_id, self.key),
            }

            for address in self.discover_peers():
                try:
                    raw_sock = socket.create_connection(address, timeout=3.0)
                except OSError:
                    continue

                with raw_sock:
                    try:
                        sock = self._wrap_socket(raw_sock, server_side=False)
                    except OSError:
                        continue

                    with sock:
                        peer_email = get_cert_email(sock)
                        if not peer_email or peer_email.casefold() != recipient_email.casefold():
                            continue

                        sock.settimeout(10.0)
                        self.send_file(sock, source, offer)
                        return

        raise ConnectionError(f"Could not connect to {recipient_email}.")
