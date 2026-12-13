import json
import os
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock

from crypt import encrypt, decrypt


# Only one thread can check and update encrypted contact data at a time.
_contacts_lock = Lock()
_SEQUENCE_LIMIT = 2**128


# contacts file is encrypted with the login key
def contacts_path(user_id):
    return f"user_{user_id}_contacts.txt"


# Keep replay state beside the contact list inside the same encrypted file.
def _contact_book(contacts):
    return {"contacts": contacts, "next_send": None, "last_received": {}}


# Read encrypted contact data and support older files containing just a list.
def _read_contact_book(path, key):
    try:
        with path.open("r", encoding="utf-8") as file:
            book = json.loads(decrypt(key, json.load(file)))
    except (KeyError, TypeError) as error:
        raise ValueError("Invalid encrypted contacts file.") from error

    if isinstance(book, list):
        return _contact_book(book)
    if (
        not isinstance(book, dict)
        or not isinstance(book.get("contacts"), list)
        or not isinstance(book.get("last_received"), dict)
        or "next_send" not in book
    ):
        raise ValueError("Invalid contacts file structure.")
    return book


# Read, change, and re-encrypt the whole file as one locked update.
def _update_contact_book(user_id, key, update, *, create=False):
    path = Path(contacts_path(user_id))
    with _contacts_lock:
        try:
            book = _read_contact_book(path, key)
        except FileNotFoundError:
            if not create:
                raise
            book = _contact_book([])

        result = update(book)
        encrypted = encrypt(key, json.dumps(book).encode("utf-8"))

        # Write a complete encrypted file before replacing the saved state.
        with TemporaryDirectory(dir=path.parent) as scratch:
            staged = Path(scratch) / path.name
            staged.touch(mode=0o600)
            with staged.open("w", encoding="utf-8") as file:
                json.dump(encrypted, file)
                file.flush()
                os.fsync(file.fileno())
            os.replace(staged, path)

        return result


# Return the list expected by the existing add and contacts commands.
def load_contacts(user_id, key):
    try:
        return _read_contact_book(Path(contacts_path(user_id)), key)["contacts"]
    except (OSError, ValueError):
        print("Contacts file could not be read or was tampered with.")
        return None


# Save contact edits without replacing the counters in the same file.
def save_contacts(user_id, key, contacts):
    try:
        _update_contact_book(
            user_id, key, lambda book: book.update(contacts=contacts), create=True,
        )
        return True
    except (OSError, ValueError) as error:
        print(f"Could not save contacts: {error}")
        return False


# Seed once and persist the next counter value before sending an offer.
def reserve_send_sequence(user_id, key):
    def reserve(book):
        sequence = book["next_send"]
        if sequence is None:
            sequence = secrets.randbits(64)
        if type(sequence) is not int or not 0 <= sequence < _SEQUENCE_LIMIT:
            raise ValueError("Invalid or exhausted outgoing sequence counter.")
        book["next_send"] = sequence + 1
        return sequence

    return _update_contact_book(user_id, key, reserve)


# Reject old offers using the highest saved sequence for the verified sender.
def check_and_save_received_sequence(user_id, key, peer_email, sequence):
    if type(sequence) is not int or not 0 <= sequence < _SEQUENCE_LIMIT:
        raise ValueError("Missing or invalid transfer sequence.")

    def record(book):
        sender = peer_email.casefold()
        last_received = book["last_received"]
        previous = last_received.get(sender, -1)
        if type(previous) is not int or sequence <= previous:
            raise ValueError("Repeated or stale transfer sequence.")
        last_received[sender] = sequence

    _update_contact_book(user_id, key, record)


def add_contact(user_id, key):
    contacts = load_contacts(user_id, key)
    if contacts is None:
        return False
    contact_name = input("Enter Full Name: ").strip()

    contact_email = input("Enter Email Address: ").strip()

    if not contact_name:
        print("Contact name cannot be empty.")
        return False

    if not contact_email:
        print("Contact email cannot be empty.")
        return False

    contact = {
        "Full_Name": contact_name,
        "Email": contact_email,
    }

# if email matches an existing contact, overwrite exising contact, otherwise add new contact
    for index, existing in enumerate(contacts):
        if existing.get("Email", "").casefold() == contact_email.casefold():
            contacts[index] = contact
            break
    else:
        contacts.append(contact)

    if not save_contacts(user_id, key, contacts):
        print("Contact was not saved.")
        return False

    print("Contact Added")
    return True


def list_contacts(user_id, key):
    contacts = load_contacts(user_id, key)

    if contacts is None:
        return

    if not contacts:
        print("No contacts have been added.")
        return

    print("Contacts:")

    for contact in contacts:
        if not isinstance(contact, dict):
            continue

        contact_name = contact.get(
            "Full_Name",
            "Unknown",
        )

        contact_email = contact.get(
            "Email",
            "Unknown",
        )

        print(f"{contact_name}, {contact_email}")
