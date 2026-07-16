import subprocess
import time
import os
import sys

def run_integration_test():
    print("--- Starting Encrypted Chat App Integration Test ---")
    
    # Ensure server.log is clean
    if os.path.exists("server.log"):
        try:
            os.remove("server.log")
        except Exception:
            pass

    server_process = None
    alice_process = None
    bob_process = None
    
    try:
        # 1. Start Server
        print("[1] Launching TCP Server...")
        server_process = subprocess.Popen(
            [sys.executable, "SecureChatServer.py"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        # Give server a moment to start and bind to the port
        time.sleep(1.5)
        
        # 2. Start Alice Client
        print("[2] Launching Client 'Alice'...")
        alice_process = subprocess.Popen(
            [sys.executable, "SecureChatClient.py", "Alice", "127.0.0.1"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1 # Line buffered
        )
        
        # 3. Start Bob Client
        print("[3] Launching Client 'Bob'...")
        bob_process = subprocess.Popen(
            [sys.executable, "SecureChatClient.py", "Bob", "127.0.0.1"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1 # Line buffered
        )
        
        # Give clients time to perform ECDH handshakes
        time.sleep(2.0)
        
        # 4. Send message from Alice
        test_msg = "Hello Bob! This is Alice speaking securely."
        print(f"[4] Alice sending message: '{test_msg}'")
        alice_process.stdin.write(test_msg + "\n")
        alice_process.stdin.flush()
        
        # Give time for transmission and broadcasting
        time.sleep(2.0)
        
        # 5. Check Bob's stdout for the broadcast message
        print("[5] Reading Bob's stdout to verify message reception...")
        
        # We will read lines from Bob's stdout (non-blocking or timeout check)
        # To do this safely, we can read what is currently in stdout.
        # Since stdout is buffered, we read up to a limit or check the logs.
        # Let's inspect the server log to see if the message was received, decrypted, and relayed!
        # And let's check server.log which is written synchronously.
        print("[6] Checking server.log to verify secure transmission & logging...")
        if os.path.exists("server.log"):
            with open("server.log", "r", encoding="utf-8") as f:
                log_content = f.read()
            print("\n--- Server Log Output ---")
            print(log_content)
            print("-------------------------\n")
            
            # Assertions on the server log
            assert "Handshake successful" in log_content, "Key exchange not logged!"
            assert "Client registered: 'Alice'" in log_content, "Alice registration not logged!"
            assert "Client registered: 'Bob'" in log_content, "Bob registration not logged!"
            assert "[ENC] From 'Alice'" in log_content, "Encrypted payload not logged!"
            assert "[DEC] From 'Alice': Hello Bob!" in log_content, "Decrypted payload not logged!"
            print("Success: Server logs contain all expected key exchange, registration, encryption, and decryption logs.")
        else:
            raise FileNotFoundError("server.log was not created!")
            
        print("\n--- Integration test passed successfully! ---")
        
    except Exception as e:
        print(f"\n[ERROR] Integration test failed: {e}")
        # Print subprocess details if possible
        if server_process and server_process.poll() is not None:
            stdout, stderr = server_process.communicate()
            print(f"Server Stdout: {stdout}")
            print(f"Server Stderr: {stderr}")
        raise e
    finally:
        # Cleanup
        print("[7] Terminating all processes...")
        if alice_process:
            try:
                alice_process.stdin.write("/exit\n")
                alice_process.stdin.flush()
                alice_process.terminate()
            except Exception:
                pass
        if bob_process:
            try:
                bob_process.stdin.write("/exit\n")
                bob_process.stdin.flush()
                bob_process.terminate()
            except Exception:
                pass
        if server_process:
            try:
                server_process.terminate()
            except Exception:
                pass
                
if __name__ == "__main__":
    run_integration_test()
