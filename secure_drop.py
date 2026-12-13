import os
from certs import ca_exists
from users import login, register
from contact import add_contact, list_contacts
from crypt import wipe_key
from network import NetworkNode

CRED_PATH = "user_creds.txt"
idNumber = None

def show_help():
    print('"add"      -> Add a new contact')
    #print('"contacts" -> List all saved contacts')
    print('"list"     -> List all online contacts')
    print('"send"     -> Send a file to an online contact')
    print('"help"     -> Show commands')
    print('"exit"     -> Exit SecureDrop')
    


# Read commands and file-offer answers from the same terminal input loop.
def scan_input(user_id, key, node):
    line = input("secure_drop> ").strip()
    answer = line.lower()
    if answer in {"y", "n"} and node.answer_file_offer(answer == "y"):
        return True

    parts = line.split(maxsplit=2)
    if not parts:
        return True

    command, *args = parts

    match command.lower():
        case "add":
            add_contact(user_id, key)

        #case "contacts":
         #   list_contacts(user_id, key)

        case "list":
            node.list_online_contacts()

        case "send":
            if len(args) != 2:
                print("Usage: send <recipient-email> <file-path>")
                return True
            recipient_email, file_path = args
            try:
                node.send_file_to_contact(recipient_email, file_path)
            except (OSError, ValueError) as exc:
                print(f"Transfer not confirmed: {exc}")
            else:
                print("File sent and saved by the recipient.")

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

    try:
        node.start()
        while True:
            scan_input(idNumber, key, node)
    except (KeyboardInterrupt, EOFError):
        print("\nExiting SecureDrop")
    finally:
        node.stop()
        wipe_key(key)


if __name__ == "__main__":
    main()
