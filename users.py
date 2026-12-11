import ast
import hmac
import os
import tempfile
from getpass import getpass
from crypt import create_salted_hash, verify_password, is_strong_password, derive_key
from certs import ca_exists, create_user_cert
from contact import save_contacts
from Crypto.Random import get_random_bytes

def load_users(cred_path):
    users = {}
    if not os.path.exists(cred_path):
        return users
    try:
        with open( cred_path, "r", encoding="utf-8",) as creds:
            for line in creds:
                line = line.strip()
                if not line:
                    continue
                try:
                    user_data = ast.literal_eval(line)
                except (SyntaxError, ValueError):
                    print("Invalid user record skipped.")
                    continue
                if not isinstance(user_data, dict):
                    continue
                user_id = user_data.get("User_ID")
                if not isinstance(user_id, int):
                    continue
                # The complete dictionary is preserved.
                # Contacts.py is responsible for contact handling.
                users[user_id] = user_data
    except OSError as error:
        print(f"Could not read users: {error}")
    return users


def save_users(cred_path, users):
    if not users:
        print("No user data to save.")
        return False
    directory = os.path.dirname(
        os.path.abspath(cred_path)
    )
    temp_path = None
    try:
        file_number, temp_path = tempfile.mkstemp(
            dir=directory,
            text=True,
        )
        with os.fdopen(
            file_number,
            "w",
            encoding="utf-8",
        ) as temp_file:
            for user_id in sorted(users):
                user_data = users[user_id]
                temp_file.write(
                    repr(user_data) + "\n"
                )
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, cred_path)
        return True
    except OSError as error:
        print(f"Could not save users: {error}")
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
        return False

def register(cred_path):
    users = load_users(cred_path)
    if not users:
        print("No users are registered with this client.")
    if not ca_exists():
        print("No certificate authority found. Run: python3 certs.py")
        return None
    while True:
        enter = input("Do you want to register a new user (y/n)? ").strip().lower()
        if enter == "n":
            print("Exiting SecureDrop.")
            return None
        if enter == "y":
            break
        print("Please enter y or n.")

    name = input("Enter Full Name: ").strip()
    email = input("Enter Email Address: ").strip()

    existing_emails = {
        user.get("Email", "").casefold()
        for user in users.values()
    }

    while email.casefold() in existing_emails:
        print("Email already exists. Please try again.")
        email = input("Enter Email Address: ").strip()
    password = getpass("Enter Password: ")
    passcheck = getpass("Re-enter Password: ")
    while not is_strong_password(password) or not hmac.compare_digest(password, passcheck,):
        if not is_strong_password(password):
            print("Password needs 8+ characters, an uppercase letter, a lowercase letter, a number and a symbol.")
        else:
            print("Passwords didn't match. Please try again.")
        password = getpass("Enter Password: ")
        passcheck = getpass("Re-enter Password: ")
    # Encrypt the password here
    password_hash = create_salted_hash(password)

    new_id = max(
        users.keys(),
        default=0,
    ) + 1

    # second salt for the encryption key
    key_salt = get_random_bytes(16).hex()

    users[new_id] = {
        "User_ID": new_id,
        "Email": email,
        "Full_Name": name,
        "Password": password_hash,
        "Key_Salt": key_salt,
    }

    # key for encrypting user files
    key = derive_key(password, key_salt)

    # key pair + cert for M4
    create_user_cert(new_id, email, key)

    # empty encrypted contact list
    save_contacts(new_id, key, [])

    if not save_users(cred_path, users):
        print("Registration was not saved.")
        return None

    print("Passwords Match.")
    print("User Registered.")

    return new_id


def login(cred_path):
    users = load_users(cred_path)
    if not users:
        print("No registered users were found.")
        return None, None
    entered_email = input("Enter Email Address: ").strip()
    matching_user = next(
        (
            user
            for user in users.values()
            if user.get("Email", "").casefold()
            == entered_email.casefold()
        ),
        None,
    )

    entered_password = getpass("Enter Password: ")
    # decrypt the password here
    # same message for bad email or password
    if matching_user is None or not verify_password(matching_user.get("Password", {}), entered_password):
    # if not hmac.compare_digest(entered_password, matching_user.get("Password", ""),):
        print("Email and Password Combination Invalid.")
        return None, None

    print("Welcome to SecureDrop.")
    print('Type "help" for commands.')

    # key stays in memory, wiped on exit
    key = derive_key(entered_password, matching_user["Key_Salt"])
    return matching_user["User_ID"], key