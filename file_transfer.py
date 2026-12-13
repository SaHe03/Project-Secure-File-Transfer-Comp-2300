import hashlib
import secrets

FILE_CHUNK_BYTES = 64 * 1024
MAX_FILE_BYTES = 1024**3


def make_transfer_nonce(user_id):
    return f"{user_id}:{secrets.randbits(128):032x}"


# Hash the source before connecting, then rewind the same file for streaming.
def prepare_file(source):
    digest = hashlib.sha256()
    size = 0

    while chunk := source.read(FILE_CHUNK_BYTES):
        size += len(chunk)
        if size > MAX_FILE_BYTES:
            raise ValueError("The file is larger than the transfer limit.")
        digest.update(chunk)
    
    source.seek(0)
    return size, digest.hexdigest()

# Send exactly the byte count promised in the offer.
def send_file_bytes(sock, source, size):
    remaining = size
    while remaining:
        chunk = source.read(min(FILE_CHUNK_BYTES, remaining))
        if not chunk:
            raise OSError("The file ended before the advertised size.")
        sock.sendall(chunk)
        remaining -= len(chunk)

# Hash the bytes as they are written and check them against the sender's digest.
def receive_file_bytes(sock, destination, size, expected_sha256):
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = sock.recv(min(FILE_CHUNK_BYTES, remaining))
        if not chunk:
            raise OSError("The connection closed before the advertised size.")
        destination.write(chunk)
        digest.update(chunk)
        remaining -= len(chunk)

    return digest.hexdigest() == expected_sha256
