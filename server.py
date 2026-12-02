import socket
import threading
import sqlite3
import os
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def send_encrypted(sock, aesgcm, text):
    sock.sendall(aes_encrypt(aesgcm, text) + b"\n")

def aes_encrypt(aesgcm, text):
    nonce = os.urandom(12)
    return (nonce + aesgcm.encrypt(nonce, text.encode(), None)).hex().encode()

def aes_decrypt(aesgcm, line):
    data = bytes.fromhex(line.decode())
    return aesgcm.decrypt(data[:12], data[12:], None).decode()

# Variables for holding information about connections
connections = []
total_connections = 0

# AES keys received over UDP, keyed by the client's (ip, port).
# The client binds its UDP socket to the same port as its TCP socket,
# so this address matches the one accept() returns.
session_keys = {}
session_keys_cond = threading.Condition()

def udp_key_listener(udp_sock):
    while True:
        try:
            data, addr = udp_sock.recvfrom(1024)
        except OSError:
            continue
        if len(data) != 32:  # AES-256 key
            continue
        with session_keys_cond:
            session_keys[addr] = data
            session_keys_cond.notify_all()

def wait_for_key(address, timeout=5):
    with session_keys_cond:
        if not session_keys_cond.wait_for(lambda: address in session_keys, timeout):
            return None
        return session_keys.pop(address)

# Create database
conn = sqlite3.connect('users.db', check_same_thread=False)
cursor = conn.cursor()
cursor.execute('CREATE TABLE IF NOT EXISTS users (username TEXT UNIQUE, salt BLOB, password BLOB)')
conn.commit()

# Client class, new instance created for each connected client
class Client(threading.Thread):
    def __init__(self, socket, address, id, name, signal, aesgcm):
        threading.Thread.__init__(self)
        self.socket = socket
        self.address = address
        self.id = id
        self.name = name
        self.signal = signal
        self.aesgcm = aesgcm  # this client's own AES-GCM session key
    
    def __str__(self):
        return str(self.id) + " " + str(self.address)
    
    def run(self):
        buffer = b""
        while self.signal:
            try:
                data = self.socket.recv(4096)
                if not data:
                    raise ConnectionError
            except:
                print("Client " + str(self.name) + " (" + str(self.address) + ") has disconnected")
                self.signal = False
                if self in connections:
                    connections.remove(self)
                break
            buffer += data
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                try:
                    # Decrypt with the sender's key
                    message = aes_decrypt(self.aesgcm, line)
                except InvalidTag:
                    # GCM tag check failed: the ciphertext was modified or the wrong key was used
                    print(f"Rejected tampered message from {self.name} ({self.address})")
                    continue
                except ValueError:
                    # Not valid hex / too short / not valid UTF-8
                    print(f"Rejected malformed message from {self.name} ({self.address})")
                    continue
                print("ID " + str(self.id) + " (" + str(self.name) + "): " + message)
                for client in connections:
                    if client.id != self.id:
                        try:
                            # Re-encrypt with each recipient's own key
                            send_encrypted(client.socket, client.aesgcm, f"{self.name}: {message}")
                        except:
                            pass

def registerUser(username, password):
    username = username.lower().strip()

    salt = os.urandom(16)
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=3,
        lanes=4,
        memory_cost=64 * 1024,
        ad=None,
        secret=None,
    )
    key = kdf.derive(password.encode())

    try:
        cursor.execute(
            "INSERT INTO users (username, salt, password) VALUES (?, ?, ?)",
            (username, salt, key),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return False, "Username already exists."
    return True, "Registration successful."

def loginUser(username, password):
    username = username.lower().strip()
    cursor.execute("SELECT salt, password FROM users WHERE username=?", (username,))
    user = cursor.fetchone()
    if user is None:
        return False, "Invalid username or password."

    salt, stored_key = user
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=3,
        lanes=4,
        memory_cost=64 * 1024,
        ad=None,
        secret=None,
    )
    try:
        kdf.verify(password.encode(), stored_key)
        return True, "Login successful."
    except:
        return False, "Invalid username or password."

def handle_client_connection(sock, address):
    global total_connections
    try:
        # One-time key exchange: wait for this client's key over UDP,
        # then confirm with "KEY_OK" encrypted under that key.
        key = wait_for_key(address)
        if key is None:
            print(f"No key received over UDP from {address}, closing connection")
            sock.close()
            return
        aesgcm = AESGCM(key)
        sock.sendall(aes_encrypt(aesgcm, "KEY_OK") + b"\n")
        print(f"Key exchange with {address} successful")

        data_buffer = b""
        lines = []
        while len(lines) < 3:
            chunk = sock.recv(1024)
            if not chunk:
                sock.close()
                return
            data_buffer += chunk
            while b"\n" in data_buffer and len(lines) < 3:
                line, data_buffer = data_buffer.split(b"\n", 1)
                lines.append(aes_decrypt(aesgcm, line).strip())

        option, username, password = lines[0], lines[1], lines[2]

        if option == "Register":
            success, msg = registerUser(username, password)
        elif option == "Log In":
            success, msg = loginUser(username, password)
        else:
            success, msg = False, "Invalid option."

        send_encrypted(sock, aesgcm, msg)

        if not success:
            sock.close()
            return

        client_id = total_connections
        total_connections += 1
        new_client = Client(sock, address, client_id, username, True, aesgcm)
        connections.append(new_client)
        new_client.start()
        print(f"New connection: {username} at ID {client_id} ({address})")

    except Exception as e:
        print(f"Error handling connection from {address}: {e}")
        sock.close()

def newConnections(socket):
    while True:
        sock, address = socket.accept()
        threading.Thread(target=handle_client_connection, args=(sock, address), daemon=True).start()

def main():
    host = input("Host: ")
    port = int(input("Port: "))

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((host, port))
    sock.listen(5)

    # UDP socket on the same port number, used only for the key exchange
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind((host, port))
    threading.Thread(target=udp_key_listener, args=(udp_sock,), daemon=True).start()

    newConnectionsThread = threading.Thread(target=newConnections, args=(sock,), daemon=True)
    newConnectionsThread.start()
    print(f"Server started on {host}:{port}")

    try:
        while True:
            pass
    except KeyboardInterrupt:
        print("Server shutting down.")

if __name__ == "__main__":
    main()