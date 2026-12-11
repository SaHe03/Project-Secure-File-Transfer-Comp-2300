import ast
import hmac
import os
import re
import tempfile
from getpass import getpass
from crypt import (
    create_salted_hash,
    decrypt_data,
    derive_storage_key,
    encrypt_data,
    verify_password,
)
from Crypto.Random import get_random_bytes

_logged_in_session = None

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

    # compile & check password format (at least 8 characters, one uppercase, one lowercase, one number, one special character) 
    regexpass_format = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+{}\[\]:;<>,.?~\\/-]).{8,}$"
    regexpass = re.compile(regexpass_format)

    password = getpass("Enter Password: ")
    passcheck = getpass("Re-enter Password: ")
    while not regexpass.match(password) or not hmac.compare_digest(password, passcheck):
        if not regexpass.match(password):
            print("Password must be at least 8 characters long, contain at least 1 uppercase, 1 lowercase letter, a number, and a special character.")
        if not hmac.compare_digest(password, passcheck):
            print("Passwords didn't match. Please try again.")
        password = getpass("Enter Password: ")
        passcheck = getpass("Re-enter Password: ")
        
    # Encrypt the password here
    password_hash = create_salted_hash(password)

    storage_salt = get_random_bytes(16).hex()
    storage_key = derive_storage_key(password, storage_salt)

    for user_id, user in users.items():
        if user.get("Email", "") == email:
            user.update({
                "Email": email,
                "Full_Name": name,
                "Password": password_hash,
                "Storage_Salt": storage_salt,
            })
            break
    else:
        user_id = max(users.keys(), default=0) + 1
        users[user_id] = {
            "User_ID": user_id,
            "Email": email,
            "Full_Name": name,
            "Password": password_hash,
            "Storage_Salt": storage_salt,
            "Contacts": encrypt_data([], storage_key),
        }

    if not save_users(cred_path, users):
        print("Registration was not saved.")
        return None

    print("Passwords Match.")
    print("User Registered.")

    return user_id

def login(cred_path):
    users = load_users(cred_path)
    if not users:
        print("No registered users were found.")
        return None
    entered_email = input("Enter Email Address: ").strip()
    matching_user = next(
        (
            user
            for user in users.values()
            if user.get("Email", "") == entered_email
        ),
        None,
    )
    entered_password = getpass("Enter Password: ")
    # Verify the password against the stored salted hash. 
    if (matching_user is None) or (not verify_password(matching_user.get("Password", {}), entered_password)):
    # if not hmac.compare_digest(entered_password, matching_user.get("Password", ""),):
        print("Email and Password Combination Invalid.")
        return None

    print("Welcome to SecureDrop.")
    print('Type "help" for commands.')

    storage_salt = matching_user.get("Storage_Salt", "")
    if not storage_salt:
        print("Contact storage was not configured correctly.")
        return None

    storage_key = derive_storage_key(entered_password, storage_salt)

    global _logged_in_session
    _logged_in_session = {
        "user_id": matching_user["User_ID"],
        "storage_key": storage_key,
    }

    return matching_user["User_ID"]

def get_logged_in_session():
    return _logged_in_session