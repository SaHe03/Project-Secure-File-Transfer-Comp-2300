import os
from users import load_users, login, register
from contact import add_contact, list_contacts
from crypt import verify_password

CRED_PATH = "user_creds.txt"


def show_help():
    print('"add"  -> Add a new contact')
    print('"list" -> List saved contacts')
    print('"send" -> Transfer file to contact')
    print('"help" -> Show commands')
    print('"exit" -> Exit SecureDrop')


def send_file(cred_path, user_id):
    print("Sending file to contact")

    # Add file-transfer code here later.


# Given input from user, call the appropriate function
def scan_input(cred_path, user_id):
    current_input = input("").strip().lower()

    match current_input:
        case "add":
            add_contact(cred_path, user_id)

        case "list":
            list_contacts(cred_path, user_id)

        case "send":
            send_file(cred_path, user_id)
    
        case "help":
            show_help()
    
        case "exit":
            print("Exiting SecureDrop")
            exit()

        case _:
            print('Unknown command. Type "help" for commands.')

    return True

def main():
# check if local user cred file has info, if so load users and prompt for login, if not prompt for registration
    if os.path.exists(CRED_PATH) and os.path.getsize(CRED_PATH) == 0:
            os.remove(CRED_PATH)
    if not os.path.exists(CRED_PATH):
        idNumber = register(CRED_PATH)
        exit()
    else:
        idNumber = login(CRED_PATH)

    if idNumber is None:
        return
    
# if login is successful, scan for user input 
    while True:
        scan_input(CRED_PATH, idNumber)

if __name__ == "__main__":
    main()