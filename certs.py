# keys + certs for M4. run once to make the CA: python3 certs.py
import os
import secrets
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CA_CERT = "ca_cert.pem"
CA_KEY = "ca_key.pem"


def _build_cert(subject, issuer, public_key, signing_key, days, is_ca, email=None):
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(subject)
               .issuer_name(issuer)
               .public_key(public_key)
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5))
               .not_valid_after(now + timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True))
    if email:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
    return builder.sign(signing_key, hashes.SHA256())


def create_ca():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureDrop CA")])
    cert = _build_cert(name, name, key.public_key(), key, 3650, True)
    with open(CA_KEY, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(CA_CERT, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def ca_exists():
    return os.path.exists(CA_CERT) and os.path.exists(CA_KEY)


# user key pair + CA-signed cert with their email
# private key is locked with the login key
def create_user_cert(user_id, email, file_key):
    with open(CA_KEY, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(CA_CERT, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    key = ec.generate_private_key(ec.SECP256R1())
    # Sign a random device ID alongside the account email when issuing the certificate.
    device_id = secrets.token_hex(16)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, email),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, device_id),
    ])
    cert = _build_cert(subject, ca_cert.subject, key.public_key(), ca_key, 365, False, email)

    with open(f"user_{user_id}_key.pem", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.BestAvailableEncryption(bytes(file_key))))
    with open(f"user_{user_id}_cert.pem", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


if __name__ == "__main__":
    if ca_exists():
        print("CA already exists.")
    else:
        create_ca()
        print("CA created.")
