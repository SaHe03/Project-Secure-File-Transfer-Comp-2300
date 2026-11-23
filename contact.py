from users import load_users, save_users
from crypt import verify_password

def get_contacts(user):
    contacts = user.get("Contacts")
    if contacts is None:
        contacts = []
        user["Contacts"] = contacts
    if not isinstance(contacts, list):
        print("The contact section has an invalid format.")
        return None
    return contacts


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

    email_exists = any(
        isinstance(contact, dict)
        and contact.get("Email", "").casefold() == contact_email.casefold()
        for contact in contacts
    )

    
# if email matches an existing contact, overwrite exising contact, otherwise add new contact
# need to update    
    if email_exists:
        print("Contact already exists.")
        return False

    contact = {
        "Full_Name": contact_name,
        "Email": contact_email,
    }

    contacts.append(contact)

    if not save_users(cred_path, users):
        print("Contact was not saved.")
        return False
    
    print("Contact Added")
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