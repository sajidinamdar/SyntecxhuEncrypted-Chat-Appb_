import React, { useState, useEffect, useRef } from 'react';
import './App.css';

// --- Cryptography & Conversion Helpers ---
function pemToBuffer(pem, type) {
  const header = `-----BEGIN ${type}-----`;
  const footer = `-----END ${type}-----`;
  let clean = pem.replace(header, "").replace(footer, "");
  clean = clean.replace(/\s+/g, "");
  const binary = atob(clean);
  const buffer = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    buffer[i] = binary.charCodeAt(i);
  }
  return buffer.buffer;
}

function bufferToPem(buffer, type) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64 = btoa(binary);
  const formattedBase64 = base64.match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${type}-----\n${formattedBase64}\n-----END ${type}-----`;
}

async function computeFingerprint(pemStr) {
  try {
    const encoder = new TextEncoder();
    const data = encoder.encode(pemStr.trim());
    const hashBuffer = await window.crypto.subtle.digest("SHA-256", data);
    const hashHex = Array.from(new Uint8Array(hashBuffer))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
    const first16 = hashHex.substring(0, 16).toUpperCase();
    return first16.match(/.{1,4}/g).join(':');
  } catch (e) {
    return "UNKNOWN";
  }
}

async function generateKeypair() {
  return await window.crypto.subtle.generateKey(
    {
      name: "ECDH",
      namedCurve: "P-256"
    },
    true,
    ["deriveKey", "deriveBits"]
  );
}

async function exportPublicKeyToPem(key) {
  const exported = await window.crypto.subtle.exportKey("spki", key);
  return bufferToPem(exported, "PUBLIC KEY");
}

async function importPublicKeyFromPem(pemStr) {
  const buffer = pemToBuffer(pemStr, "PUBLIC KEY");
  return await window.crypto.subtle.importKey(
    "spki",
    buffer,
    {
      name: "ECDH",
      namedCurve: "P-256"
    },
    true,
    []
  );
}

async function deriveAESKey(privateKey, serverPublicKey) {
  const sharedSecretBits = await window.crypto.subtle.deriveBits(
    {
      name: "ECDH",
      public: serverPublicKey
    },
    privateKey,
    256
  );
  
  const hkdfBaseKey = await window.crypto.subtle.importKey(
    "raw",
    sharedSecretBits,
    { name: "HKDF" },
    false,
    ["deriveKey"]
  );
  
  const salt = new TextEncoder().encode("securechat-salt");
  const info = new TextEncoder().encode("securechat-session");
  
  return await window.crypto.subtle.deriveKey(
    {
      name: "HKDF",
      salt: salt,
      info: info,
      hash: "SHA-256"
    },
    hkdfBaseKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptData(aesKey, plaintext) {
  const encoder = new TextEncoder();
  const plaintextBytes = encoder.encode(plaintext);
  
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const ciphertextWithTag = await window.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv,
      tagLength: 128
    },
    aesKey,
    plaintextBytes
  );
  
  const payload = new Uint8Array(12 + ciphertextWithTag.byteLength);
  payload.set(iv, 0);
  payload.set(new Uint8Array(ciphertextWithTag), 12);
  return payload;
}

async function decryptData(aesKey, payloadBytes) {
  if (payloadBytes.byteLength < 28) {
    throw new Error("Invalid payload length");
  }
  const iv = payloadBytes.slice(0, 12);
  const ciphertextWithTag = payloadBytes.slice(12);
  
  const decryptedBytes = await window.crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: iv,
      tagLength: 128
    },
    aesKey,
    ciphertextWithTag
  );
  
  const decoder = new TextDecoder();
  return decoder.decode(decryptedBytes);
}

// --- Main Component ---
function App() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [isSignUp, setIsSignUp] = useState(false);
  const [serverAddress, setServerAddress] = useState('');
  const [connectionStatus, setConnectionStatus] = useState('disconnected'); // disconnected, connecting, handshake, secure, failed
  const [statusMessage, setStatusMessage] = useState('');
  
  const [onlineUsers, setOnlineUsers] = useState([]);
  const [activeChat, setActiveChat] = useState('group'); // 'group' or 'email'
  const [messages, setMessages] = useState([]);
  const [messageText, setMessageText] = useState('');
  
  const [serverFingerprint, setServerFingerprint] = useState('');
  const [clientFingerprint, setClientFingerprint] = useState('');
  
  const wsRef = useRef(null);
  const aesKeyRef = useRef(null);
  const messagesEndRef = useRef(null);

  // Auto-fill server address based on page loading domain
  useEffect(() => {
    if (window.location.protocol.startsWith('http')) {
      setServerAddress(window.location.host);
    } else {
      setServerAddress('localhost:8000');
    }
  }, []);

  // Auto-scroll chat history
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, activeChat]);

  // Fetch tunnel address from Cloud KV store
  const handleAutoConnectFetch = async () => {
    setConnectionStatus('connecting');
    setStatusMessage('Fetching server address from cloud...');
    try {
      const response = await fetch("https://keyvalue.immanuel.co/api/KeyVal/GetValue/tfnipywn/address");
      const jsonVal = await response.json();
      if (jsonVal) {
        const hex = jsonVal.trim();
        let address = "";
        for (let i = 0; i < hex.length; i += 2) {
          address += String.fromCharCode(parseInt(hex.substr(i, 2), 16));
        }
        let cleanAddress = address.replace(/^https?:\/\//, '').replace(/\/$/, '');
        setServerAddress(cleanAddress);
        setStatusMessage(`Found server address: ${cleanAddress}. Connecting...`);
        connectToServer(cleanAddress);
      } else {
        throw new Error("No address returned from cloud");
      }
    } catch (e) {
      console.error(e);
      setConnectionStatus('failed');
      setStatusMessage('Failed to fetch address from cloud. Try local or manual input.');
    }
  };

  const handleConnectSubmit = (e) => {
    e.preventDefault();
    if (!email.trim()) {
      setStatusMessage('Please enter an email address');
      return;
    }
    if (!password.trim()) {
      setStatusMessage('Please enter password');
      return;
    }
    if (!serverAddress.trim()) {
      setStatusMessage('Please enter server address');
      return;
    }
    connectToServer(serverAddress.trim());
  };

  const connectToServer = async (targetAddress) => {
    setConnectionStatus('connecting');
    setStatusMessage('Generating client P-256 cryptographic keys...');
    
    let clientPrivateKey, clientPubPem;
    try {
      const keypair = await generateKeypair();
      clientPrivateKey = keypair.privateKey;
      clientPubPem = await exportPublicKeyToPem(keypair.publicKey);
      const cFingerprint = await computeFingerprint(clientPubPem);
      setClientFingerprint(cFingerprint);
    } catch (err) {
      console.error(err);
      setConnectionStatus('failed');
      setStatusMessage('Failed to generate keypair.');
      return;
    }

    setStatusMessage('Connecting to WebSocket server...');
    
    let wsProtocol = 'ws://';
    if (targetAddress.includes('.pinggy.link') || targetAddress.includes('.pinggy.io') || window.location.protocol === 'https:') {
      wsProtocol = 'wss://';
    }
    
    const cleanAddr = targetAddress.replace(/^wss?:\/\//, '');
    let wsUrl = `${wsProtocol}${cleanAddr}`;
    if (!wsUrl.endsWith('/ws')) {
      wsUrl = `${wsUrl.replace(/\/$/, '')}/ws`;
    }

    try {
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      ws.onopen = async () => {
        setConnectionStatus('handshake');
        setStatusMessage('WebSocket connected. Performing cryptographic handshake (ECDH)...');
        
        // 1. Send Client Public Key PEM
        const encoder = new TextEncoder();
        const clientPubBytes = encoder.encode(clientPubPem);
        ws.send(clientPubBytes);
      };

      ws.onmessage = async (event) => {
        try {
          const data = event.data;
          
          // Handshake phase: receiving Server Public Key PEM
          if (aesKeyRef.current === null) {
            const serverPubPem = new TextDecoder().decode(data);
            const sFingerprint = await computeFingerprint(serverPubPem);
            setServerFingerprint(sFingerprint);
            
            setStatusMessage('Received server public key. Deriving AES key...');
            const serverPublicKey = await importPublicKeyFromPem(serverPubPem);
            
            // Derive shared key
            const aesKey = await deriveAESKey(clientPrivateKey, serverPublicKey);
            aesKeyRef.current = aesKey;
            
            setStatusMessage(isSignUp ? 'Signing up...' : 'Logging in...');
            
            // 2. Send Encrypted Authentication Credentials
            const authPayload = {
              action: isSignUp ? "signup" : "login",
              email: email.trim().toLowerCase(),
              password: password
            };
            const encryptedAuth = await encryptData(aesKey, JSON.stringify(authPayload));
            ws.send(encryptedAuth);
            return;
          }

          // Secure Chat/Auth Response Phase
          const decryptedText = await decryptData(aesKeyRef.current, new Uint8Array(data));
          const msg = JSON.parse(decryptedText);
          
          if (msg.type === 'auth_status') {
            if (msg.status === 'success') {
              setStatusMessage(msg.message);
              setConnectionStatus('secure');
              setPassword(''); // clear password for safety
            } else {
              setConnectionStatus('failed');
              setStatusMessage(msg.message);
              ws.close();
            }
            return;
          }

          if (msg.type === 'users') {
            const cleanEmail = email.trim().toLowerCase();
            const activeUsers = msg.users.filter(u => u !== cleanEmail);
            setOnlineUsers(activeUsers);
            
            if (activeChat !== 'group' && !activeUsers.includes(activeChat)) {
              setMessages(prev => [...prev, {
                id: Math.random().toString(),
                type: 'system',
                sender: 'System',
                text: `User '${activeChat}' disconnected. Switched to Group Chat.`,
                timestamp: new Date().toLocaleTimeString(),
                isSystem: true
              }]);
              setActiveChat('group');
            }
            return;
          }

          if (msg.type === 'history') {
            const cleanEmail = email.trim().toLowerCase();
            const loadedMessages = msg.messages.map(m => ({
              id: Math.random().toString(),
              type: m.recipient === 'group' ? 'group' : 'private',
              sender: m.sender === cleanEmail ? 'You' : m.sender,
              recipient: m.recipient === 'group' ? 'group' : (m.recipient === cleanEmail ? cleanEmail : m.recipient),
              text: m.text,
              timestamp: m.timestamp,
              isMe: m.sender === cleanEmail,
              isSystem: m.sender === 'System'
            }));
            setMessages(loadedMessages);
            return;
          }

          // Add single incoming message
          setMessages(prev => [...prev, {
            id: Math.random().toString(),
            type: msg.type,
            sender: msg.sender,
            recipient: msg.type === 'private' ? email.trim().toLowerCase() : 'group',
            text: msg.text,
            timestamp: new Date().toLocaleTimeString(),
            isSystem: msg.type === 'system',
            isError: msg.type === 'error'
          }]);

        } catch (e) {
          console.error("Payload processing error:", e);
        }
      };

      ws.onclose = (event) => {
        setConnectionStatus('disconnected');
        aesKeyRef.current = null;
        setMessages([]);
        setOnlineUsers([]);
        setActiveChat('group');
        if (event.reason) {
          setStatusMessage(`Connection closed: ${event.reason}`);
        }
      };

      ws.onerror = (err) => {
        console.error(err);
        setConnectionStatus('failed');
        setStatusMessage('WebSocket connection error.');
      };

    } catch (e) {
      console.error(e);
      setConnectionStatus('failed');
      setStatusMessage(`Failed to initiate connection: ${e.message}`);
    }
  };

  const handleSendMessage = async (e) => {
    e.preventDefault();
    if (!messageText.trim() || !wsRef.current || !aesKeyRef.current) return;

    try {
      const textToSend = messageText.trim();
      const isGroup = activeChat === 'group';
      const cleanEmail = email.trim().toLowerCase();

      // 1. Construct JSON payload
      const payload = {
        type: isGroup ? 'group' : 'private',
        text: textToSend
      };
      if (!isGroup) {
        payload.recipient = activeChat;
      }

      // 2. Encrypt and send
      const encrypted = await encryptData(aesKeyRef.current, JSON.stringify(payload));
      wsRef.current.send(encrypted);
      
      // 3. Save local copy
      setMessages(prev => [...prev, {
        id: Math.random().toString(),
        type: isGroup ? 'group' : 'private',
        sender: 'You',
        recipient: isGroup ? 'group' : activeChat,
        text: textToSend,
        timestamp: new Date().toLocaleTimeString(),
        isMe: true
      }]);

      setMessageText('');
    } catch (e) {
      console.error(e);
      setStatusMessage('Failed to encrypt/send message.');
    }
  };

  const handleDisconnect = () => {
    if (wsRef.current) {
      wsRef.current.close();
    }
    setConnectionStatus('disconnected');
    aesKeyRef.current = null;
  };

  // Filter messages based on active chat pane
  const filteredMessages = messages.filter(msg => {
    const cleanEmail = email.trim().toLowerCase();
    if (activeChat === 'group') {
      return msg.type === 'group' || msg.type === 'system' || msg.isSystem;
    } else {
      // 1-to-1: Private messages between You (sender='You' or sender=cleanEmail) and activeChat
      return msg.type === 'private' && (
        (msg.sender === 'You' && msg.recipient === activeChat) ||
        (msg.sender === activeChat && msg.recipient === cleanEmail)
      ) || (msg.type === 'system' && msg.text.includes(activeChat));
    }
  });

  return (
    <div className="app-container">
      <div className="bg-glow bg-glow-1"></div>
      <div className="bg-glow bg-glow-2"></div>
      
      {connectionStatus !== 'secure' ? (
        <div className="login-card glass-panel">
          <div className="logo-section">
            <svg className="lock-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
              <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
            </svg>
            <h2>SecureChat</h2>
            <p>P-256 ECDH & AES-256-GCM Encrypted Chat</p>
          </div>

          <form onSubmit={handleConnectSubmit} className="login-form">
            <div className="input-group">
              <label htmlFor="email">Email Address</label>
              <input
                id="email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Enter your email"
                disabled={connectionStatus === 'connecting' || connectionStatus === 'handshake'}
                required
              />
            </div>

            <div className="input-group">
              <label htmlFor="password">Password</label>
              <input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                disabled={connectionStatus === 'connecting' || connectionStatus === 'handshake'}
                required
              />
            </div>

            <div className="input-group">
              <label htmlFor="serverAddress">Server Address</label>
              <input
                id="serverAddress"
                type="text"
                value={serverAddress}
                onChange={(e) => setServerAddress(e.target.value)}
                placeholder="e.g. localhost:8000"
                disabled={connectionStatus === 'connecting' || connectionStatus === 'handshake'}
                required
              />
            </div>

            <div className="button-group">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={connectionStatus === 'connecting' || connectionStatus === 'handshake'}
              >
                {connectionStatus === 'connecting' || connectionStatus === 'handshake' ? (
                  <span className="spinner"></span>
                ) : (isSignUp ? 'Sign Up' : 'Log In')}
              </button>
              
              <button
                type="button"
                className="btn btn-secondary"
                onClick={handleAutoConnectFetch}
                disabled={connectionStatus === 'connecting' || connectionStatus === 'handshake'}
              >
                Cloud Auto-Connect
              </button>
            </div>
            
            <div className="auth-toggle">
              <span onClick={() => setIsSignUp(!isSignUp)}>
                {isSignUp ? 'Already have an account? Log In' : "Don't have an account? Sign Up"}
              </span>
            </div>
          </form>

          {statusMessage && (
            <div className={`status-box status-${connectionStatus}`}>
              <p>{statusMessage}</p>
            </div>
          )}
        </div>
      ) : (
        <div className="chat-container glass-panel">
          <div className="chat-sidebar">
            <div className="sidebar-header">
              <div className="logo-small">
                <svg className="lock-icon-small" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                  <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                </svg>
                <span>SecureChat</span>
              </div>
              <button className="btn-disconnect" onClick={handleDisconnect}>
                Disconnect
              </button>
            </div>

            <div className="sidebar-section">
              <h3>Channels</h3>
              <div
                className={`sidebar-chat-item ${activeChat === 'group' ? 'active' : ''}`}
                onClick={() => setActiveChat('group')}
              >
                <svg className="channel-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="10"></circle>
                  <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path>
                  <path d="M2 12h20"></path>
                </svg>
                <span>Group Chat Room</span>
              </div>
            </div>

            <div className="sidebar-section online-users-section">
              <h3>Online Users ({onlineUsers.length})</h3>
              <div className="users-list">
                {onlineUsers.length === 0 ? (
                  <p className="no-users-text">No other users online</p>
                ) : (
                  onlineUsers.map(user => (
                    <div
                      key={user}
                      className={`sidebar-chat-item user-item ${activeChat === user ? 'active' : ''}`}
                      onClick={() => setActiveChat(user)}
                    >
                      <div className="avatar-wrapper">
                        <div className="avatar">{user.substring(0, 2).toUpperCase()}</div>
                        <span className="online-dot"></span>
                      </div>
                      <span className="user-name" title={user}>{user}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="sidebar-section crypto-keys-section">
              <h3>Cryptographic Keys</h3>
              <div className="key-item">
                <span className="key-label">My Fingerprint:</span>
                <code className="key-value">{clientFingerprint || 'Deriving...'}</code>
              </div>
              <div className="key-item">
                <span className="key-label">Server Fingerprint:</span>
                <code className="key-value">{serverFingerprint || 'Deriving...'}</code>
              </div>
              <div className="crypto-badge">
                <span className="badge-icon">✓</span>
                <span className="badge-text">P-256 ECDH Handshake</span>
              </div>
            </div>
          </div>

          <div className="chat-main">
            <div className="chat-header">
              <div className="header-info">
                <h2>
                  {activeChat === 'group' ? 'Group Chat Room' : `Private Chat: ${activeChat}`}
                </h2>
                <span className="room-sub">
                  {activeChat === 'group'
                    ? 'Messages are broadcasted encrypted to everyone.'
                    : `Encrypted 1-to-1 channel with ${activeChat}.`}
                </span>
              </div>
            </div>

            <div className="chat-messages">
              {filteredMessages.length === 0 ? (
                <div className="empty-chat-tip">
                  <svg className="lock-shield-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                    <rect x="9" y="11" width="6" height="5" rx="1"></rect>
                    <path d="M10 11V9a2 2 0 1 1 4 0v2"></path>
                  </svg>
                  <p>Secure connection verified. Start sending encrypted messages.</p>
                </div>
              ) : (
                filteredMessages.map((msg) => (
                  <div
                    key={msg.id}
                    className={`msg-bubble-wrapper ${
                      msg.isMe ? 'msg-me' : msg.isSystem ? 'msg-system' : msg.isError ? 'msg-error' : 'msg-other'
                    }`}
                  >
                    {!msg.isSystem && !msg.isError && !msg.isMe && (
                      <span className="msg-sender" title={msg.sender}>
                        {msg.sender.length > 25 ? `${msg.sender.substring(0, 25)}...` : msg.sender}
                      </span>
                    )}
                    <div className="msg-bubble">
                      <p>{msg.text}</p>
                      <span className="msg-time">
                        {msg.type === 'private' && (
                          <span className="private-badge-indicator" title="Private 1-to-1 message">🔒 </span>
                        )}
                        {msg.timestamp}
                      </span>
                    </div>
                  </div>
                ))
              )}
              <div ref={messagesEndRef} />
            </div>

            <form onSubmit={handleSendMessage} className="chat-input-area">
              <input
                type="text"
                value={messageText}
                onChange={(e) => setMessageText(e.target.value)}
                placeholder={
                  activeChat === 'group'
                    ? "Send encrypted message to group..."
                    : `Send encrypted private message to ${activeChat}...`
                }
                maxLength="500"
              />
              <button type="submit" className="btn-send">
                <svg className="send-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <line x1="22" y1="2" x2="11" y2="13"></line>
                  <polygon points="22 2 15 22 11 13 2 9 22 2"></polygon>
                </svg>
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
