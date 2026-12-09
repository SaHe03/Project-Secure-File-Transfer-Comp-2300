import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def main():
    if len(sys.argv) != 4:
        print("Usage: verify_identity.py CA_CERT USER_CERT USER_PRIVATE_KEY")
        return

    ca_path = sys.argv[1]
    user_cert_path = sys.argv[2]
    user_private_key_path = sys.argv[3]

    ca = x509.load_pem_x509_certificate(open(ca_path, "rb").read())
    certificate = x509.load_pem_x509_certificate(open(user_cert_path, "rb").read())
    private_key = serialization.load_pem_private_key(
        open(user_private_key_path, "rb").read(),
        password=None,
    )

    ca.public_key().verify(
        certificate.signature,
        certificate.tbs_certificate_bytes,
        padding.PKCS1v15(),
        certificate.signature_hash_algorithm,
    )

    email_attributes = certificate.subject.get_attributes_for_oid(
        x509.oid.NameOID.EMAIL_ADDRESS
    )
    email = email_attributes[0].value if email_attributes else "unknown"

    certificate_public = certificate.public_key().public_numbers()
    private_public = private_key.public_key().public_numbers()

    if certificate_public != private_public:
        raise RuntimeError("Private key does not match the certificate")

    print("CA signature: valid")
    print("User identity:", email)
    print("Private key: matches certificate")


if __name__ == "__main__":
    main()
