import sys
import os
from getpass import getpass
from pick import pick
import socket
import threading
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

key = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(key)

def send_encrypted(sock, aesgcm, text):
    sock.sendall(aes_encrypt(aesgcm, text) + b"\n")

def aes_encrypt(aesgcm, text):
    nonce = os.urandom(12)
    return (nonce + aesgcm.encrypt(nonce, text.encode(), None)).hex().encode()

def aes_decrypt(aesgcm, line):
    data = bytes.fromhex(line.decode())
    return aesgcm.decrypt(data[:12], data[12:], None).decode()

# Wait for incoming data from server
def receive(socket, signal, username_input):
    buffer = b""
    while signal:
        try:
            data = socket.recv(4096)
            if not data:
                break
            buffer += data
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                try:
                    message = aes_decrypt(aesgcm, line)
                except (InvalidTag, ValueError):
                    # Tampered or malformed message: drop it instead of disconnecting
                    message = "[Rejected a message that failed the integrity check]"

                # Pretty terminal magic.
                sys.stdout.write("\r\033[K")
                print(message)
                sys.stdout.write(f"{username_input}: ")
                sys.stdout.flush()
        except:
            print("\nYou have been disconnected from the server")
            signal = False
            break


# Get host and port
host = input("Host: ")
port = int(input("Port: "))

# Choose login or register
title = "Log in or register?"
options = ["Log In", "Register"]

option, index = pick(options, title, indicator=">")
print("\n" + option)

username_input = input("\t" + "Username: ")
password_input = getpass("\t" + "Password: ")

# Attempt connection to server
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
except:
    print("Could not make a connection to the server")
    input("Press enter to quit")
    sys.exit(0)
    
# One-time key exchange over UDP - sent in cleartext.
try:
    local_ip, local_port = sock.getsockname()
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind((local_ip, local_port))
    udp_sock.sendto(key, (host, port))
    udp_sock.close()

    # The server confirms with "KEY_OK" encrypted with the new key.
    # Decrypting it proves both sides now share the same key.
    sock.settimeout(5)
    key_buffer = b""
    while b"\n" not in key_buffer:
        chunk = sock.recv(1024)
        if not chunk:
            raise ConnectionError("server closed the connection")
        key_buffer += chunk
    sock.settimeout(None)

    key_line, _ = key_buffer.split(b"\n", 1)
    if aes_decrypt(aesgcm, key_line) != "KEY_OK":
        raise ValueError("unexpected reply from server")
    print("Key exchange successful.")
except Exception as e:
    print(f"Key exchange failed: {e!r}")
    sock.close()
    sys.exit(0)

# Send authentication data to server (option, username, password)
try:
    send_encrypted(sock, aesgcm, option)
    send_encrypted(sock, aesgcm, username_input)
    send_encrypted(sock, aesgcm, password_input)

    # Wait for server authentication response
    response_buffer = b""
    while b"\n" not in response_buffer:
        chunk = sock.recv(1024)
        if not chunk:
            break
        response_buffer += chunk

    response_line, _ = response_buffer.split(b"\n", 1)
    response_msg = aes_decrypt(aesgcm, response_line)
    print("Server response:", response_msg)

    if "successful" not in response_msg.lower():
        print("Authentication failed. Exiting.")
        sock.close()
        input("Press enter to quit")
        sys.exit(0)

except Exception as e:
    print(f"Error during authentication: {e}")
    sock.close()
    sys.exit(0)

# Print initial prompt
sys.stdout.write(f"{username_input}: ")
sys.stdout.flush()

# Create new thread to wait for data
receiveThread = threading.Thread(
    target=receive, args=(sock, True, username_input), daemon=True
)
receiveThread.start()

# Send data to server using sys.stdin.readline for pretty terminal
while True:
    message = sys.stdin.readline()
    if not message:
        break
    message = message.strip() # Remove leaning and trailing whitespaces + \n
    if message:
        send_encrypted(sock, aesgcm, message)

    # Re-print the prompt on the new line after you hit enter
    sys.stdout.write(f"{username_input}: ")
    sys.stdout.flush()