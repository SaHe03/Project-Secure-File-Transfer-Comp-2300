import hmac
import string
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Cipher import AES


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


# 8+ chars, upper, lower, number, symbol
def is_strong_password(password):
    return (len(password) >= 8
            and any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and any(c.isdigit() for c in password)
            and any(c in string.punctuation for c in password))


# password -> 32-byte key (separate salt from the hash)
def derive_key(password, salt_hex):
    salt = bytes.fromhex(salt_hex)
    return bytearray(PBKDF2(password, salt, 32, count=1000000, hmac_hash_module=SHA256))


# zero out the key
def wipe_key(key):
    for i in range(len(key)):
        key[i] = 0


# AES-GCM encrypt (tag detects tampering)
def encrypt(key, data):
    nonce = get_random_bytes(12)
    cipher = AES.new(bytes(key), AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return {"nonce": nonce.hex(), "ciphertext": ciphertext.hex(), "tag": tag.hex()}


# raises ValueError if tampered or wrong key
def decrypt(key, record):
    cipher = AES.new(bytes(key), AES.MODE_GCM, nonce=bytes.fromhex(record["nonce"]))
    return cipher.decrypt_and_verify(bytes.fromhex(record["ciphertext"]),
                                     bytes.fromhex(record["tag"]))