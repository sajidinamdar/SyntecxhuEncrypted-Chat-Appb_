import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def generate_keypair():
    """
    Generates an ECDH private key and returns (private_key, public_key_pem).
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    
    # Serialize public key to PEM format for transmission
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_key, public_pem

def derive_shared_key(private_key, peer_public_pem):
    """
    Computes the shared secret using ECDH and derives a 256-bit AES key via HKDF.
    """
    # Deserialize the peer's public key from PEM bytes
    peer_public_key = serialization.load_pem_public_key(peer_public_pem)
    
    # Compute the raw shared secret
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
    
    # Derive the 256-bit (32 bytes) AES key using HKDF
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b'securechat-salt',
        info=b'securechat-session',
    ).derive(shared_secret)
    
    return aes_key

def encrypt_message(aes_key, plaintext_bytes):
    """
    Encrypts a message using AES-256-GCM.
    Returns: iv (12 bytes) + ciphertext_with_tag (variable size)
    """
    aesgcm = AESGCM(aes_key)
    iv = os.urandom(12)
    # encrypt returns ciphertext concatenated with the 16-byte tag
    ciphertext_with_tag = aesgcm.encrypt(iv, plaintext_bytes, None)
    return iv + ciphertext_with_tag

def decrypt_message(aes_key, encrypted_payload):
    """
    Decrypts a message using AES-256-GCM.
    Expects payload format: iv (12 bytes) + ciphertext_with_tag
    Returns: plaintext_bytes
    """
    if len(encrypted_payload) < 28: # 12 bytes IV + 16 bytes tag minimum
        raise ValueError("Invalid encrypted payload length")
        
    iv = encrypted_payload[:12]
    ciphertext_with_tag = encrypted_payload[12:]
    
    aesgcm = AESGCM(aes_key)
    # decrypt verifies the integrity tag and decrypts
    return aesgcm.decrypt(iv, ciphertext_with_tag, None)
