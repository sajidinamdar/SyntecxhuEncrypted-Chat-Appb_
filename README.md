# SecureChat - Encrypted TCP Chat Application

SecureChat is a terminal-based, multi-client, end-to-end secure chat application written in Python. It features **Zero-Configuration WAN Connection** using free SSH tunneling, removing the need for registration or credit card requirements.

## Key Features

1. **Card-Free Zero-Configuration WAN Connection**:
   - The server automatically spawns a secure background TCP tunnel using **Pinggy.io** over SSH. Since Windows 10/11 has `ssh` built-in, no installation, registration, or credit card forms are needed!
   - The server dynamically parses the tunnel port from SSH and publishes it to a cloud key-value store.
   - When a client starts up, it automatically queries the cloud key-value store to resolve the server's latest connection address and connects immediately.
2. **Dynamic Key Exchange (ECDH)**:
   - Uses Elliptic Curve Diffie-Hellman (ECDH) on the `SECP256R1` curve to negotiate a secure shared secret for each session.
   - Derives a 256-bit symmetric key using HKDF (HMAC-based Key Derivation Function) with SHA-256.
3. **Strong Symmetric Encryption (AES-GCM)**:
   - All messages are encrypted with **AES-256-GCM**.
   - Uses a cryptographically secure random 12-byte IV for every single message.
   - Enforces data integrity with a 16-byte authentication tag to detect tampering.
4. **Multi-Client Concurrency**:
   - The TCP server manages multiple client threads, relaying encrypted messages dynamically.
5. **Secure Logging**:
   - Server logs both the raw encrypted payloads (IV, ciphertext, tag) and decrypted text for monitoring and debugging.

---

## File Structure

- `server.py`: The TCP socket server which handles connections, auto-runs the SSH tunnel, publishes connection details, and relays messages.
- `client.py`: The command-line chat client interface with auto-configuration lookup.
- `crypto_helper.py`: Core cryptography functions (key exchange, encryption, decryption).
- `test_crypto.py`: Cryptographic unit tests.
- `verify_integration.py`: End-to-end connection & communication test.
- `requirements.txt`: Python dependencies.

---

## Installation & Setup

Ensure you have Python 3.x installed. Then, install the required packages:

```bash
pip install -r requirements.txt
```

---

## How to Run

### Setup (Over the Internet)

1. **Host Starts Server**:
   Run:
   ```bash
   python server.py
   ```
   - The server will automatically establish a free TCP tunnel via SSH (using `pinggy.io`) and publish the details to the cloud. You will see a log like:
     `Published server address to Cloud: tcp.connect.pinggy.io:XXXXX`

2. **Friend runs Client**:
   Copy `client.py` and `crypto_helper.py` (or the compiled `client.exe` in `dist/`) to your friend. They simply run:
   ```bash
   python client.py
   ```
   - Enter their username.
   - The client will **automatically resolve** the active server address from the cloud and connect!

3. **Host connects Locally (Optional)**:
   You can connect from the same host machine by running:
   ```bash
   python client.py
   ```
   - Enter your username.
   - The client will resolve the tunnel address from the cloud and connect securely.

---

## Developer Verification

To verify that everything is working properly on your system:
- Run cryptographic tests: `python test_crypto.py`
- Run integration tests: `python verify_integration.py`
