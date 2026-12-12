import json
import os
import socket
import threading
import time

from users import load_users
from contact import get_contacts
from crypt import (
    certificate_email,
    certificate_public_key_pem,
    rsa_decrypt,
    rsa_encrypt,
    rsa_sign,
    rsa_verify,
    verify_certificate,
)
from Crypto.Random import get_random_bytes

UDP_PORT = 50000


def load_pem(path):
    if not path:
        return None
    try:
        with open(path, "rb") as file:
            return file.read()
    except OSError:
        return None


class Discovery:
    def __init__(self, cred_path, user_id):
        self.cred_path = cred_path
        self.user_id = user_id
        self.running = True
        self.online_contacts = {}

        users = load_users(cred_path)
        user = users.get(user_id)
        if user is None:
            raise ValueError("Logged-in user could not be found")

        self.email = user["Email"]
        self.name = user["Full_Name"]

        ca_path = os.getenv("SECURE_DROP_CA_CERT")
        certificate_path = os.getenv("SECURE_DROP_CERT")
        private_key_path = os.getenv("SECURE_DROP_PRIVATE_KEY")

        self.ca_certificate = load_pem(ca_path)
        self.certificate = load_pem(certificate_path)
        self.private_key = load_pem(private_key_path)

        self.challenge = None
        self.responder_challenges = {}
        self.session_keys = {}

        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.socket.bind(("", UDP_PORT))
        self.socket.settimeout(0.5)

        self.thread = threading.Thread(target=self.listen, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.running = False
        try:
            self.socket.close()
        except OSError:
            pass

    def listen(self):
        while self.running:
            try:
                data, address = self.socket.recvfrom(4096)
                message = json.loads(data.decode("utf-8"))
            except socket.timeout:
                continue
            except (json.JSONDecodeError, UnicodeDecodeError, ConnectionResetError):
                continue
            except OSError:
                break

            message_type = message.get("type")

            if message_type == "DISCOVER":
                sender_email = message.get("email")
                sender_name = message.get("name")

                if not sender_email or sender_email.casefold() == self.email.casefold():
                    continue

                users = load_users(self.cred_path)
                user = users.get(self.user_id)
                if user is None:
                    continue

                contacts = get_contacts(user)
                if contacts is None:
                    continue

                sender_is_contact = any(
                    isinstance(contact, dict)
                    and contact.get("Email", "").casefold()
                    == sender_email.casefold()
                    for contact in contacts
                )

                if sender_is_contact:
                    requester_challenge = message.get("challenge")
                    requester_certificate = message.get("certificate")

                    if requester_certificate:
                        verified_requester = verify_certificate(
                            requester_certificate,
                            self.ca_certificate,
                        )
                        if verified_requester is None:
                            continue
                        try:
                            verified_email = certificate_email(requester_certificate)
                        except Exception:
                            continue
                        if verified_email is None or verified_email.casefold() != sender_email.casefold():
                            continue
                        if not requester_challenge or not self.private_key:
                            continue

                        responder_challenge = get_random_bytes(16).hex()
                        signature = rsa_sign(
                            requester_challenge.encode("utf-8"),
                            self.private_key,
                        )

                        self.responder_challenges[responder_challenge] = sender_email

                        reply = {
                            "type": "REPLY",
                            "email": self.email,
                            "name": self.name,
                            "requester_email": sender_email,
                            "requester_name": sender_name,
                            "challenge": requester_challenge,
                            "responder_challenge": responder_challenge,
                            "signature": signature,
                            "certificate": self.certificate.decode("ascii") if self.certificate else None,
                        }
                    else:
                        reply = {
                            "type": "REPLY",
                            "email": self.email,
                            "name": self.name,
                            "requester_email": sender_email,
                            "requester_name": sender_name,
                        }

                    try:
                        self.socket.sendto(json.dumps(reply).encode("utf-8"), address)
                    except OSError:
                        continue

            elif message_type == "REPLY":
                if message.get("requester_email", "").casefold() != self.email.casefold():
                    continue

                reply_email = message.get("email")
                reply_name = message.get("name")

                if not reply_email or reply_email.casefold() == self.email.casefold():
                    continue

                users = load_users(self.cred_path)
                user = users.get(self.user_id)
                if user is None:
                    continue

                contacts = get_contacts(user)
                if contacts is None:
                    continue

                reply_is_contact = any(
                    isinstance(contact, dict)
                    and contact.get("Email", "").casefold() == reply_email.casefold()
                    for contact in contacts
                )
                if not reply_is_contact:
                    continue

                responder_certificate = message.get("certificate")

                if responder_certificate:
                    verified_responder = verify_certificate(
                        responder_certificate,
                        self.ca_certificate,
                    )
                    if verified_responder is None:
                        continue
                    try:
                        verified_email = certificate_email(responder_certificate)
                        responder_public_key = certificate_public_key_pem(responder_certificate)
                    except Exception:
                        continue
                    if verified_email is None or verified_email.casefold() != reply_email.casefold():
                        continue

                    requester_challenge = message.get("challenge")
                    responder_challenge = message.get("responder_challenge")
                    signature = message.get("signature")

                    if (
                        not requester_challenge
                        or requester_challenge != self.challenge
                        or not responder_challenge
                        or not signature
                        or not self.private_key
                    ):
                        continue

                    signature_valid = rsa_verify(
                        requester_challenge.encode("utf-8"),
                        signature,
                        responder_public_key,
                    )
                    if not signature_valid:
                        continue

                    requester_signature = rsa_sign(
                        responder_challenge.encode("utf-8"),
                        self.private_key,
                    )
                    session_key = get_random_bytes(32)
                    encrypted_session_key = rsa_encrypt(session_key, responder_public_key)

                    confirm = {
                        "type": "CONFIRM",
                        "email": self.email,
                        "certificate": self.certificate.decode("ascii") if self.certificate else None,
                        "requester_email": reply_email,
                        "challenge": responder_challenge,
                        "signature": requester_signature,
                        "session_key": encrypted_session_key,
                    }

                    try:
                        self.socket.sendto(json.dumps(confirm).encode("utf-8"), address)
                    except (OSError, TypeError):
                        continue

                    self.online_contacts[reply_email.casefold()] = {
                        "Email": reply_email,
                        "Full_Name": reply_name or "Unknown",
                        "Authenticated": True,
                    }
                else:
                    self.online_contacts[reply_email.casefold()] = {
                        "Email": reply_email,
                        "Full_Name": reply_name or "Unknown",
                        "Authenticated": False,
                    }

            elif message_type == "CONFIRM":
                requester_email = message.get("requester_email")
                requester_certificate = message.get("certificate")
                challenge = message.get("challenge")
                signature = message.get("signature")
                encrypted_session_key = message.get("session_key")

                if not requester_email or not requester_certificate or not challenge:
                    continue

                verified_requester = verify_certificate(
                    requester_certificate,
                    self.ca_certificate,
                )
                if verified_requester is None:
                    continue

                try:
                    verified_email = certificate_email(requester_certificate)
                    requester_public_key = certificate_public_key_pem(requester_certificate)
                except Exception:
                    continue

                if verified_email is None or verified_email.casefold() != message.get("email", "").casefold():
                    continue

                if challenge not in self.responder_challenges:
                    continue

                if self.responder_challenges[challenge].casefold() != verified_email.casefold():
                    continue

                if not rsa_verify(
                    challenge.encode("utf-8"),
                    signature or "",
                    requester_public_key,
                ):
                    continue

                if not self.private_key or not encrypted_session_key:
                    continue

                session_key = rsa_decrypt(encrypted_session_key, self.private_key)
                if session_key is None:
                    continue

                users = load_users(self.cred_path)
                user = users.get(self.user_id)
                if user is None:
                    continue

                contacts = get_contacts(user)
                if contacts is None:
                    continue

                requester_is_contact = any(
                    isinstance(contact, dict)
                    and contact.get("Email", "").casefold()
                    == verified_email.casefold()
                    for contact in contacts
                )

                if requester_is_contact:
                    self.session_keys[verified_email.casefold()] = session_key
                    del self.responder_challenges[challenge]

                    self.online_contacts[verified_email.casefold()] = {
                        "Email": verified_email,
                        "Full_Name": message.get("name") or "Unknown",
                        "Authenticated": True,
                    }
