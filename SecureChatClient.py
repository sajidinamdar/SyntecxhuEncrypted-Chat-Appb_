import socket
import threading
import sys
import struct
import urllib.request
import ctypes
import json
from crypto_helper import generate_keypair, derive_shared_key, encrypt_message, decrypt_message

PORT = 8000
IMMANUEL_URL = "https://keyvalue.immanuel.co/api/KeyVal/GetValue/tfnipywn/address"

def set_console_properties():
    """
    Sets console window title and AppUserModelID so Windows treats the client
    as a unique application in the taskbar rather than grouping it with cmd.exe.
    """
    try:
        # AppID can be any unique string
        myappid = 'SecureChat.Client.Python.v1'
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
        
        # Set Window Title
        ctypes.windll.kernel32.SetConsoleTitleW("SecureChat Client")
    except Exception:
        pass


def get_server_address_from_cloud():
    """
    Retrieves the latest active server address published to the cloud KV store.
    """
    print("Fetching server address from cloud...")
    try:
        req = urllib.request.Request(IMMANUEL_URL)
        with urllib.request.urlopen(req, timeout=5) as response:
            raw_val = response.read().decode('utf-8').strip()
            if raw_val:
                # The API returns the string inside quotes, so we parse it as JSON
                hex_address = json.loads(raw_val)
                # Decode hex string to normal string e.g., tcp.connect.pinggy.io:12345
                address = bytes.fromhex(hex_address).decode('utf-8')
                return address
    except Exception:
        # Silently fail if cloud is unreachable or key not set
        pass
    return None


def send_packet(sock, payload):
    """Sends a packet prefixed with its length (4-byte big-endian)."""
    length_prefix = struct.pack('!I', len(payload))
    sock.sendall(length_prefix + payload)

def recv_packet(sock):
    """Receives a packet prefixed with its length (4-byte big-endian)."""
    length_data = recv_all(sock, 4)
    if not length_data:
        return None
    length = struct.unpack('!I', length_data)[0]
    return recv_all(sock, length)

def recv_all(sock, n):
    """Helper to receive exactly n bytes from a socket."""
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)

def receive_messages(client_socket, aes_key):
    """
    Background thread target: continuously receives and decrypts messages from the server.
    """
    try:
        while True:
            encrypted_payload = recv_packet(client_socket)
            if not encrypted_payload:
                print("\n[System] Disconnected from server.")
                break
                
            decrypted_bytes = decrypt_message(aes_key, encrypted_payload)
            decrypted_msg = decrypted_bytes.decode('utf-8')
            
            # Print the received message. 
            # Note: Carriage return helps clear visual artifacts if typing.
            print(f"\r{decrypted_msg}")
            print("> ", end="", flush=True)
            
    except Exception as e:
        # If socket was closed intentionally, we exit silently
        pass
    finally:
        client_socket.close()

def run_client():
    host = None
    port = PORT
    
    # Parse username first
    if len(sys.argv) > 1:
        username = sys.argv[1]
        
        # Check if address was also passed as 2nd arg
        if len(sys.argv) > 2:
            address_arg = sys.argv[2]
            if ":" in address_arg:
                host, port_str = address_arg.split(":")
                port = int(port_str)
            else:
                host = address_arg
    else:
        username = input("Enter your username: ").strip()
        while not username:
            username = input("Username cannot be empty. Enter username: ").strip()

    # Resolve server address
    if not host:
        print("Choose Connection:")
        print(" - Press Enter to Auto-Connect (over the internet)")
        print(" - Type '127.0.0.1' for Local Testing")
        address_input = input("Enter server address: ").strip()
        
        if address_input:
            if ":" in address_input:
                host, port_str = address_input.split(":")
                port = int(port_str)
            else:
                host = address_input
        else:
            cloud_address = get_server_address_from_cloud()
            if cloud_address:
                print(f"[Auto-Config] Server address resolved from cloud: {cloud_address}")
                if ":" in cloud_address:
                    host, port_str = cloud_address.split(":")
                    port = int(port_str)
                else:
                    host = cloud_address
            else:
                print("Could not retrieve active server address from cloud. Defaulting to localhost.")
                host = '127.0.0.1'

    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    try:
        print(f"Connecting to server at {host}:{port}...")
        client_socket.connect((host, port))

        
        # --- ECDH KEY EXCHANGE HANDSHAKE ---
        print("Initiating cryptographic handshake (ECDH)...")
        # 1. Generate client keypair
        client_private_key, client_pub_pem = generate_keypair()
        
        # 2. Send Client Public Key PEM to Server
        send_packet(client_socket, client_pub_pem)
        
        # 3. Receive Server Public Key PEM
        server_pub_pem = recv_packet(client_socket)
        if not server_pub_pem:
            print("Failed to receive server public key. Handshake aborted.")
            input("\nPress Enter to exit...")
            return
            
        # 4. Derive shared AES key
        aes_key = derive_shared_key(client_private_key, server_pub_pem)
        print("Handshake complete. Secure channel established using AES-256-GCM.")
        
        # --- SEND USERNAME ---
        # Send username encrypted to identify ourselves
        encrypted_username = encrypt_message(aes_key, username.encode('utf-8'))
        send_packet(client_socket, encrypted_username)
        print(f"Registered username: '{username}'")
        print("Type your messages below. Type '/exit' or '/quit' to leave.\n")
        
        # --- START RECEIVE THREAD ---
        receive_thread = threading.Thread(target=receive_messages, args=(client_socket, aes_key), daemon=True)
        receive_thread.start()
        
        # --- MAIN INPUT/SEND LOOP ---
        print("> ", end="", flush=True)
        while True:
            try:
                user_input = sys.stdin.readline().strip()
            except KeyboardInterrupt:
                print("\nExiting...")
                break
                
            if not user_input:
                print("> ", end="", flush=True)
                continue
                
            if user_input.lower() in ['/exit', '/quit']:
                print("Leaving chat...")
                break
                
            # Encrypt and send the chat message
            encrypted_payload = encrypt_message(aes_key, user_input.encode('utf-8'))
            send_packet(client_socket, encrypted_payload)
            print("> ", end="", flush=True)
            
    except ConnectionRefusedError:
        print("Error: Could not connect to the chat server. Make sure it is running.")
        input("\nPress Enter to exit...")
    except Exception as e:
        print(f"An error occurred: {e}")
        input("\nPress Enter to exit...")
    finally:
        client_socket.close()

def main():
    try:
        set_console_properties()
        run_client()
    except KeyboardInterrupt:
        print("\nExiting...")
    except Exception as e:
        print(f"\n[Fatal Error] {e}")
        input("\nPress Enter to exit...")

if __name__ == "__main__":
    main()
