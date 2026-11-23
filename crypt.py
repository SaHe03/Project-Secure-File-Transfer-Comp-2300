import hmac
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