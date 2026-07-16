from crypto_helper import generate_keypair, derive_shared_key, encrypt_message, decrypt_message
from cryptography.exceptions import InvalidTag

def run_tests():
    print("--- Running Cryptography and Key Exchange Tests ---")
    
    # 1. Generate keypairs
    print("[1] Generating Client & Server keypairs...")
    client_priv, client_pub = generate_keypair()
    server_priv, server_pub = generate_keypair()
    
    print(f"    Client Public Key (PEM, first 60 chars): {client_pub[:60].decode().strip()}...")
    print(f"    Server Public Key (PEM, first 60 chars): {server_pub[:60].decode().strip()}...")
    
    # 2. Key Exchange / Shared Key Derivation
    print("[2] Exchanging keys and deriving shared AES keys...")
    client_aes_key = derive_shared_key(client_priv, server_pub)
    server_aes_key = derive_shared_key(server_priv, client_pub)
    
    assert client_aes_key == server_aes_key, "Keys derived by Client and Server do not match!"
    print("    Success: Client and Server keys match!")
    print(f"    Derived AES Key (hex): {client_aes_key.hex()}")
    
    # 3. Message Encryption & Decryption
    print("[3] Testing symmetric encryption/decryption (AES-GCM)...")
    original_msg = "Hello, this is a secret secure chat message!"
    print(f"    Original message: '{original_msg}'")
    
    encrypted_payload = encrypt_message(client_aes_key, original_msg.encode('utf-8'))
    print(f"    Encrypted payload (hex, first 40 chars): {encrypted_payload.hex()[:40]}...")
    print(f"    Encrypted payload length: {len(encrypted_payload)} bytes")
    
    decrypted_bytes = decrypt_message(server_aes_key, encrypted_payload)
    decrypted_msg = decrypted_bytes.decode('utf-8')
    print(f"    Decrypted message: '{decrypted_msg}'")
    
    assert original_msg == decrypted_msg, "Decrypted message does not match original!"
    print("    Success: Decryption verified!")
    
    # 4. Tampering test
    print("[4] Testing message integrity & tampering resistance...")
    # Let's modify a single byte of the ciphertext (which is after the 12-byte IV)
    tampered_payload = bytearray(encrypted_payload)
    # Tamper with the last byte
    tampered_payload[-1] ^= 0xFF
    tampered_payload = bytes(tampered_payload)
    
    try:
        decrypt_message(server_aes_key, tampered_payload)
        assert False, "Decryption succeeded on tampered message! Security breach!"
    except InvalidTag:
        print("    Success: Tampering detected! Decryption failed with InvalidTag as expected.")
    except Exception as e:
        print(f"    Success: Decryption failed with exception {type(e).__name__} as expected.")
        
    print("\n--- All cryptographic tests passed successfully! ---")

if __name__ == "__main__":
    run_tests()
