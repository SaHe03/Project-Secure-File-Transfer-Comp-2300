import base64
import hmac
import json
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes


def create_salted_hash(password):
    salt = get_random_bytes(16)
    passhash = PBKDF2(password, salt, 64, count=1000000, hmac_hash_module=SHA256)
    ciphertext_str = {"salt":salt.hex(), "hash":passhash.hex()}
    return ciphertext_str


def verify_password(stored_hash, password):
    salt = bytes.fromhex(stored_hash["salt"])
    passhash = PBKDF2(password, salt, 64, count=1000000, hmac_hash_module=SHA256)
    hash = bytes.fromhex(stored_hash["hash"])
    return hmac.compare_digest(passhash, hash)


def derive_storage_key(password, salt_hex):
    """Make a key from the user's password for encrypted local data."""
    salt = bytes.fromhex(salt_hex)
    return PBKDF2(password, salt, 32, count=500000, hmac_hash_module=SHA256)


def encrypt_data(data, key):
    """Encrypt JSON data with AES-GCM (also detects changes/tampering)."""
    plain_text = json.dumps(data, sort_keys=True).encode("utf-8")
    cipher = AES.new(key, AES.MODE_GCM)
    cipher_text, tag = cipher.encrypt_and_digest(plain_text)

    return {
        "nonce": base64.b64encode(cipher.nonce).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "ciphertext": base64.b64encode(cipher_text).decode("ascii"),
    }


def decrypt_data(package, key):
    """Decrypt AES-GCM data, or return None if it was changed."""
    try:
        nonce = base64.b64decode(package["nonce"])
        tag = base64.b64decode(package["tag"])
        cipher_text = base64.b64decode(package["ciphertext"])

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        plain_text = cipher.decrypt_and_verify(cipher_text, tag)
        return json.loads(plain_text.decode("utf-8"))
    except (KeyError, ValueError, TypeError, json.JSONDecodeError):
        return None