from users import load_users, save_users, get_logged_in_session
from crypt import decrypt_data, encrypt_data


def get_contacts(user):
    """Read and decrypt the user's contact list."""
    session = get_logged_in_session()
    if session is None:
        print("You must log in first.")
        return None

    stored_contacts = user.get("Contacts")

    if stored_contacts is None:
        return []

    contacts = decrypt_data(stored_contacts, session["storage_key"])
    if contacts is None:
        print("Contact list could not be decrypted. It may have been tampered with.")
        return None

    if not isinstance(contacts, list):
        print("The contact section has an invalid format.")
        return None

    return contacts


def save_contacts(cred_path, users, user, contacts):
    session = get_logged_in_session()
    if session is None:
        return False

    user["Contacts"] = encrypt_data(contacts, session["storage_key"])
    return save_users(cred_path, users)


def add_contact(cred_path, user_id):
    users = load_users(cred_path)
    if user_id not in users:
        print("User could not be found.")
        return False
    user = users[user_id]
    contacts = get_contacts(user)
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

    replaced = False
    for index, old_contact in enumerate(contacts):
        if (
            isinstance(old_contact, dict)
            and old_contact.get("Email", "").casefold()
            == contact_email.casefold()
        ):
            contacts[index] = contact
            replaced = True
            break

    if not replaced:
        contacts.append(contact)

    if not save_contacts(cred_path, users, user, contacts):
        print("Contact was not saved.")
        return False

    if replaced:
        print("Contact Updated.")
    else:
        print("Contact Added.")
    return True


def list_contacts(cred_path, user_id):
    users = load_users(cred_path)
    if user_id not in users:
        print("User could not be found.")
        return

    contacts = get_contacts(users[user_id])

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