from pathlib import Path
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


OUTPUT_DIRECTORY = Path("test_certificates")


def create_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def save_private_key(path, private_key):
    path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))


def save_public_certificate(path, certificate):
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def create_ca():
    ca_key = create_key()
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "SecureDrop Test CA"),
    ])

    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    return ca_key, ca_certificate


def create_user_certificate(email, ca_key, ca_certificate):
    user_key = create_key()
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, email),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
    ])

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(user_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    return user_key, certificate


def main():
    OUTPUT_DIRECTORY.mkdir(exist_ok=True)

    ca_key, ca_certificate = create_ca()
    save_private_key(OUTPUT_DIRECTORY / "ca_private_key.pem", ca_key)
    save_public_certificate(OUTPUT_DIRECTORY / "ca_certificate.pem", ca_certificate)

    for email in ("alice@gmail.com", "bob@gmail.com"):
        user_name = email.split("@", 1)[0]
        user_key, certificate = create_user_certificate(
            email,
            ca_key,
            ca_certificate,
        )

        save_private_key(
            OUTPUT_DIRECTORY / f"{user_name}_private_key.pem",
            user_key,
        )
        save_public_certificate(
            OUTPUT_DIRECTORY / f"{user_name}_certificate.pem",
            certificate,
        )

    print("Test certificates created in test_certificates/")


if __name__ == "__main__":
    main()
