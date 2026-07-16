import asyncio
import logging
import urllib.request
import json
import time
import subprocess
import re
import threading
import hashlib
import os
import sqlite3
from starlette.applications import Starlette
from starlette.routing import WebSocketRoute, Mount
from starlette.staticfiles import StaticFiles
import uvicorn
from crypto_helper import generate_keypair, derive_shared_key, encrypt_message, decrypt_message
from pyngrok import ngrok

IMMANUEL_URL = "https://keyvalue.immanuel.co/api/KeyVal/UpdateValue/tfnipywn/address/"
DATABASE_FILE = "secure_chat.db"

# --- SQLite Database Helper Functions ---
def init_db():
    """Initializes the SQLite database tables if they do not exist."""
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            text TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def execute_query(query, params=(), is_insert=False, fetch_one=False, fetch_all=False):
    conn = sqlite3.connect(DATABASE_FILE)
    cursor = conn.cursor()
    try:
        cursor.execute(query, params)
        if is_insert:
            conn.commit()
            res = True
        elif fetch_one:
            res = cursor.fetchone()
        elif fetch_all:
            res = cursor.fetchall()
    except sqlite3.OperationalError as e:
        if "no such table" in str(e):
            init_db()
            # Retry connection and query after initialization
            cursor.execute(query, params)
            if is_insert:
                conn.commit()
                res = True
            elif fetch_one:
                res = cursor.fetchone()
            elif fetch_all:
                res = cursor.fetchall()
        else:
            raise e
    finally:
        conn.close()
    return res

def db_add_user(email, password_hash, salt):
    try:
        execute_query("INSERT INTO users (email, password_hash, salt) VALUES (?, ?, ?)", 
                      (email, password_hash, salt), is_insert=True)
        return True
    except sqlite3.IntegrityError:
        return False

def db_get_user(email):
    row = execute_query("SELECT password_hash, salt FROM users WHERE email = ?", (email,), fetch_one=True)
    if row:
        return {"password_hash": row[0], "salt": row[1]}
    return None

def db_save_message(sender, recipient, text):
    timestamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
    execute_query("INSERT INTO messages (sender, recipient, text, timestamp) VALUES (?, ?, ?, ?)", 
                  (sender, recipient, text, timestamp), is_insert=True)

def db_get_chat_history(user_email):
    rows = execute_query("""
        SELECT sender, recipient, text, timestamp 
        FROM messages 
        WHERE recipient = 'group' 
           OR sender = ? 
           OR recipient = ?
        ORDER BY id ASC
    """, (user_email, user_email), fetch_all=True)
    
    history = []
    if rows:
        for row in rows:
            history.append({
                "sender": row[0],
                "recipient": row[1],
                "text": row[2],
                "timestamp": row[3]
            })
    return history

# --- Thread-Safe Async Database Wrappers ---
async def add_user(email, password_hash, salt):
    return await asyncio.to_thread(db_add_user, email, password_hash, salt)

async def get_user(email):
    return await asyncio.to_thread(db_get_user, email)

async def save_message(sender, recipient, text):
    await asyncio.to_thread(db_save_message, sender, recipient, text)

async def get_chat_history(user_email):
    return await asyncio.to_thread(db_get_chat_history, user_email)

# --- PBKDF2 Password Hashing ---
def hash_password(password, salt=None):
    if salt is None:
        salt_bytes = os.urandom(16)
    else:
        salt_bytes = bytes.fromhex(salt)
    
    pw_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt_bytes, 100000)
    return pw_hash.hex(), salt_bytes.hex()

# --- Tunneling ---
def run_ngrok_tunnel():
    """
    Spawns a background ngrok HTTP tunnel on port 8000.
    Hex-encodes the public URL and publishes it to the cloud KV store.
    """
    logging.info("Initializing free HTTPS tunnel via ngrok...")
    try:
        # Open a HTTP tunnel on port 8000
        public_url = ngrok.connect(8000).public_url
        logging.info(f"ngrok HTTPS Tunnel established: {public_url}")
        
        # Publish to the cloud KV store (hex-encoded to prevent URL parameter formatting issues)
        try:
            hex_address = public_url.encode('utf-8').hex()
            pub_req = urllib.request.Request(
                IMMANUEL_URL + hex_address,
                method='POST'
            )
            with urllib.request.urlopen(pub_req, timeout=5) as pub_resp:
                logging.info(f"Published server address to Cloud: {public_url}")
        except Exception as e:
            logging.error(f"Failed to publish address to Cloud: {e}")
    except Exception as e:
        logging.error(f"Error starting ngrok tunnel: {e}")

# Configure logging to both console and server.log file
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler("server.log", encoding='utf-8'),
        logging.StreamHandler()
    ]
)

PORT = 8000
HOST = '0.0.0.0'

# List of active connections: [{"websocket": websocket, "username": username, "aes_key": aes_key}]
active_connections = []
connections_lock = asyncio.Lock()

async def broadcast_users_list():
    """Sends the updated list of online usernames to all connected clients."""
    async with connections_lock:
        usernames = [conn["username"] for conn in active_connections]
        
    payload = {
        "type": "users",
        "users": usernames
    }
    payload_bytes = json.dumps(payload).encode('utf-8')
    
    async with connections_lock:
        for conn in active_connections:
            try:
                encrypted = encrypt_message(conn["aes_key"], payload_bytes)
                await conn["websocket"].send_bytes(encrypted)
            except Exception as e:
                logging.error(f"Failed to send users list to {conn['username']}: {e}")

async def broadcast_system_message(text):
    """Broadcasts a system notification to all connected clients."""
    payload = {
        "type": "system",
        "sender": "System",
        "text": text
    }
    payload_bytes = json.dumps(payload).encode('utf-8')
    
    async with connections_lock:
        for conn in active_connections:
            try:
                encrypted = encrypt_message(conn["aes_key"], payload_bytes)
                await conn["websocket"].send_bytes(encrypted)
            except Exception as e:
                logging.error(f"Failed to send system message to {conn['username']}: {e}")

async def relay_group_message(sender_username, text):
    """Relays a group chat message to all clients except the sender."""
    payload = {
        "type": "group",
        "sender": sender_username,
        "text": text
    }
    payload_bytes = json.dumps(payload).encode('utf-8')
    
    async with connections_lock:
        for conn in active_connections:
            if conn["username"] != sender_username:
                try:
                    encrypted = encrypt_message(conn["aes_key"], payload_bytes)
                    await conn["websocket"].send_bytes(encrypted)
                except Exception as e:
                    logging.error(f"Failed to send group message to {conn['username']}: {e}")

async def relay_private_message(sender_username, recipient_username, text):
    """Relays a private 1-to-1 message directly to the recipient client."""
    payload = {
        "type": "private",
        "sender": sender_username,
        "text": text
    }
    payload_bytes = json.dumps(payload).encode('utf-8')
    
    recipient_found = False
    async with connections_lock:
        for conn in active_connections:
            if conn["username"] == recipient_username:
                try:
                    encrypted = encrypt_message(conn["aes_key"], payload_bytes)
                    await conn["websocket"].send_bytes(encrypted)
                    recipient_found = True
                except Exception as e:
                    logging.error(f"Failed to send private message to {recipient_username}: {e}")
                break
                
    if not recipient_found:
        # Send system error back to sender
        async with connections_lock:
            for conn in active_connections:
                if conn["username"] == sender_username:
                    try:
                        err_payload = {
                            "type": "system",
                            "sender": "System",
                            "text": f"User '{recipient_username}' is offline. Message not delivered."
                        }
                        err_bytes = json.dumps(err_payload).encode('utf-8')
                        encrypted = encrypt_message(conn["aes_key"], err_bytes)
                        await conn["websocket"].send_bytes(encrypted)
                    except Exception as e:
                        logging.error(f"Failed to send system error to {sender_username}: {e}")
                    break

async def chat_websocket(websocket):
    await websocket.accept()
    client_address = f"{websocket.client.host}:{websocket.client.port}"
    logging.info(f"New WebSocket connection from {client_address}")
    
    email = None
    aes_key = None
    
    try:
        # --- ECDH KEY EXCHANGE HANDSHAKE ---
        
        # 1. Receive Client's Public Key PEM
        client_pub_pem_bytes = await websocket.receive_bytes()
        if not client_pub_pem_bytes:
            logging.warning(f"Connection closed by {client_address} during handshake.")
            return
            
        # 2. Generate Server keypair and derive shared key
        server_private_key, server_public_pem = generate_keypair()
        aes_key = derive_shared_key(server_private_key, client_pub_pem_bytes)
        
        # 3. Send Server's Public Key PEM to Client
        await websocket.send_bytes(server_public_pem)
        logging.info(f"Handshake successful with {client_address}. Derived shared session key.")
        
        # --- AUTHENTICATION LOOP ---
        while True:
            encrypted_auth = await websocket.receive_bytes()
            if not encrypted_auth:
                logging.warning(f"Connection closed by {client_address} during authentication.")
                return
                
            auth_bytes = decrypt_message(aes_key, encrypted_auth)
            auth_data = json.loads(auth_bytes.decode('utf-8'))
            
            action = auth_data.get("action")
            req_email = auth_data.get("email", "").strip().lower()
            password = auth_data.get("password", "")
            
            if not req_email or not password:
                status = "fail"
                msg = "Email and Password cannot be empty."
            elif action == "signup":
                # Check duplicate
                user = await get_user(req_email)
                if user:
                    status = "fail"
                    msg = "Email address is already registered."
                else:
                    # Register new user
                    h, salt = hash_password(password)
                    registered = await add_user(req_email, h, salt)
                    if registered:
                        status = "success"
                        msg = "Account created successfully."
                        email = req_email
                    else:
                        status = "fail"
                        msg = "Failed to register user."
            elif action == "login":
                user = await get_user(req_email)
                if not user:
                    status = "fail"
                    msg = "Invalid email or password."
                else:
                    # Validate password
                    h, _ = hash_password(password, user["salt"])
                    if h == user["password_hash"]:
                        status = "success"
                        msg = "Logged in successfully."
                        email = req_email
                    else:
                        status = "fail"
                        msg = "Invalid email or password."
            else:
                status = "fail"
                msg = "Invalid authentication action."
                
            # Send auth status back
            status_payload = {
                "type": "auth_status",
                "status": status,
                "message": msg,
                "email": req_email
            }
            status_bytes = json.dumps(status_payload).encode('utf-8')
            encrypted_status = encrypt_message(aes_key, status_bytes)
            await websocket.send_bytes(encrypted_status)
            
            if status == "success":
                break
        
        # --- POST-AUTHENTICATION SETUP ---
        # Register active connection
        async with connections_lock:
            # Check for duplicate session for same user (disconnect older session if exists)
            for conn in active_connections:
                if conn["username"] == email:
                    try:
                        await conn["websocket"].close(code=1001, reason="Logged in from another location.")
                    except Exception:
                        pass
            
            active_connections.append({
                "websocket": websocket,
                "aes_key": aes_key,
                "username": email
            })
            
        logging.info(f"User authenticated: '{email}' from {client_address}")
        
        # 1. Retrieve and send chat history (encrypted with the current session key)
        history = await get_chat_history(email)
        history_payload = {
            "type": "history",
            "messages": history
        }
        history_bytes = json.dumps(history_payload).encode('utf-8')
        encrypted_history = encrypt_message(aes_key, history_bytes)
        await websocket.send_bytes(encrypted_history)
        
        # 2. Broadcast join notifications and online user list
        await broadcast_system_message(f"{email} has joined the chat room.")
        await broadcast_users_list()
        
        # --- CHAT LOOP ---
        while True:
            encrypted_payload = await websocket.receive_bytes()
            if not encrypted_payload:
                break
                
            # Decrypt message
            decrypted_bytes = decrypt_message(aes_key, encrypted_payload)
            decrypted_msg = decrypted_bytes.decode('utf-8')
            
            try:
                msg_data = json.loads(decrypted_msg)
                msg_type = msg_data.get("type", "group")
                text = msg_data.get("text", "")
            except Exception as e:
                logging.error(f"Invalid JSON message from {email}: {e}")
                continue
                
            # Log raw encrypted packet details (for safety/monitoring/debugging)
            raw_hex = encrypted_payload.hex()
            logging.info(
                f"[ENC] From '{email}' | Len: {len(encrypted_payload)} B | "
                f"IV: {raw_hex[:24]} | Cipher+Tag: {raw_hex[24:]}"
            )
            
            # Route message and save to DB
            if msg_type == "group":
                logging.info(f"[DEC] [Group] From '{email}': {text}")
                await save_message(email, "group", text)
                await relay_group_message(email, text)
            elif msg_type == "private":
                recipient = msg_data.get("recipient", "unknown").strip().lower()
                logging.info(f"[DEC] [Private] '{email}' -> '{recipient}': {text}")
                await save_message(email, recipient, text)
                await relay_private_message(email, recipient, text)
            
    except Exception as e:
        logging.error(f"Error handling client {email or client_address}: {e}")
    finally:
        # Unregister client
        async with connections_lock:
            for conn in active_connections:
                if conn["websocket"] == websocket:
                    active_connections.remove(conn)
                    break
        
        if email:
            logging.info(f"User '{email}' disconnected.")
            await broadcast_system_message(f"{email} has left the chat room.")
            await broadcast_users_list()
        else:
            logging.info(f"Connection from {client_address} closed.")

# Define Starlette routes
# Mount static files to serve the built React app from web/dist
routes = [
    WebSocketRoute("/ws", chat_websocket),
    Mount("/", app=StaticFiles(directory="web/dist", html=True), name="web")
]

app = Starlette(routes=routes)

def start_server():
    # Initialize SQLite Database tables
    init_db()
    
    # Start background thread to run the ngrok tunnel and publish it to the cloud
    pub_thread = threading.Thread(target=run_ngrok_tunnel, daemon=True)
    pub_thread.start()
    
    logging.info(f"Encrypted Chat Server starting on {HOST}:{PORT}")
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")

if __name__ == "__main__":
    start_server()
