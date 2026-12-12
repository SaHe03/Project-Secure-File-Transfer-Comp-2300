# Project-Secure-File-Transfer-Comp-2300

## Milestone 4 test certificates

Run:

```bash
python3 test_ca.py
```

This creates a local test CA and certificates for Alice and Bob in `test_certificates/`:

- `ca_certificate.pem` is trusted by both test clients.
- `alice_certificate.pem` is given to the Alice client.
- `alice_private_key.pem` remains only in the Alice client.
- `bob_certificate.pem` is given to the Bob client.
- `bob_private_key.pem` remains only in the Bob client.

The project does not run a CA server. The CA signs certificates once outside SecureDrop, as the assignment assumes that a trusted CA already exists.

