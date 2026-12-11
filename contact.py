import json
from crypt import encrypt, decrypt


# contacts file is encrypted with the login key
def contacts_path(user_id):
    return f"user_{user_id}_contacts.txt"


def load_contacts(user_id, key):
    try:
        with open(contacts_path(user_id), "r", encoding="utf-8") as f:
            record = json.load(f)
        return json.loads(decrypt(key, record))
    except (OSError, ValueError, KeyError):
        print("Contacts file could not be read or was tampered with.")
        return None


def save_contacts(user_id, key, contacts):
    record = encrypt(key, json.dumps(contacts).encode("utf-8"))
    try:
        with open(contacts_path(user_id), "w", encoding="utf-8") as f:
            json.dump(record, f)
        return True
    except OSError as error:
        print(f"Could not save contacts: {error}")
        return False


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