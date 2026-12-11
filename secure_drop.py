import os
from users import login, register
from contact import add_contact, list_contacts
from crypt import wipe_key
from network import NetworkNode

CRED_PATH = "user_creds.txt"


def show_help():
    print('"add"      -> Add a new contact')
    print('"contacts" -> List all saved contacts')
    print('"list"     -> List all online contacts')
    print('"help"     -> Show commands')
    print('"exit"     -> Exit SecureDrop')


def scan_input(user_id, key, node):
    current_input = input("secure_drop> ").strip().lower()

    match current_input:
        case "add":
            add_contact(user_id, key)

        case "contacts":
            list_contacts(user_id, key)

        case "list":
            node.list_online_contacts()

        case "help":
            show_help()

        case "exit":
            node.stop()
            wipe_key(key)
            print("Exiting SecureDrop")
            exit()

        case _:
            print('Unknown command. Type "help" for commands.')

    return True


def main():
    if os.path.exists(CRED_PATH) and os.path.getsize(CRED_PATH) == 0:
        os.remove(CRED_PATH)
    if not os.path.exists(CRED_PATH):
        register(CRED_PATH)
        exit()
    else:
        idNumber, key = login(CRED_PATH)

    if idNumber is None:
        return

    node = NetworkNode(idNumber, key)
    node.start()

    try:
        while True:
            scan_input(idNumber, key, node)
    except (KeyboardInterrupt, EOFError):
        print("\nExiting SecureDrop")
    finally:
        node.stop()
        wipe_key(key)


if __name__ == "__main__":
    main()