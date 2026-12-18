<div align="center">

```
 ┌────────┐                                          ┌────────┐
 │ CLIENT │ ══ a3 f9 07 5c e1 b8 2d 90 4e 6b ═══════▶│ SERVER │
 └────────┘               ▲                          └────────┘
                          │
                   ┌─────────────┐
                   │  ATTACKER   │   "all I see is noise."
                   └─────────────┘
```

# 🛡️ SecureAPI 🛡️

### *Encrypt it. Attack it. Prove it.*

![Language](https://img.shields.io/badge/LANGUAGE-PYTHON-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Cipher](https://img.shields.io/badge/CIPHER-AES--256--GCM-2ECC71?style=for-the-badge)
![Key Exchange](https://img.shields.io/badge/KEY%20EXCHANGE-RSA--OAEP-E8590C?style=for-the-badge)
![Server](https://img.shields.io/badge/SERVER-FASTAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Status](https://img.shields.io/badge/STATUS-COMPLETED%20%7C%20ACADEMIC%20PROJECT-2ECC71?style=for-the-badge)

**Design and Implementation of a Hybrid Cryptographic System for Secure API Communication**

*Cryptography Final Project · CADT · Year 3 Cybersecurity*

</div>

## ⚡ Overview

SecureAPI is a Python-based project demonstrating secure API communication using hybrid cryptography. It protects request and response payloads, detects ciphertext tampering, blocks replay attacks, and shows why server identity verification matters through controlled attack and MITM scenarios.

Instead of relying on a single cipher, it pairs RSA-OAEP (to protect session key material) with AES-256-GCM (to encrypt and authenticate actual API traffic), plus HKDF-SHA256 to derive separate directional keys.


| Problem | Defense | Technique |
|---------|---------|-----------|
| Attacker reads the data | Encrypt every request and response | AES-256-GCM |
| Attacker changes the data | Authentication tag rejects modified messages | AES-GCM tag |
| Attacker replays a request | Timestamp validation + unique request ID | Replay protection |
| How to share the session secret | Protect it using the server's public key | RSA-OAEP + SHA-256 |
| Avoid using one AEAD key in both directions | Derive independent request/response keys | HKDF-SHA256 |
| Is this really the server I expect? | Compare its public-key fingerprint against a separately trusted value | SHA-256 fingerprint pinning |

## 🔄 How It Works

```text
1. Client  ──── "give me your public key" ────────▶  Server
2. Client  ◀─── RSA public key ───────────────────   Server
3. Client generates random 32-byte session key material
4. Client  ──── session key protected with RSA-OAEP ─▶ Server
5. Server unlocks the session key using its RSA private key
6. Both sides derive separate request and response keys using HKDF-SHA256
7. Client  ──── AES-GCM encrypted request ─────────▶  Server
8. Client  ◀─── AES-GCM encrypted response ────────  Server
```

Each encrypted message uses AES-GCM with a nonce and authenticated metadata. The timestamp, request ID, and session ID are bound as additional authenticated data (AAD).

The server checks the request timestamp against a 30-second-past / 5-second-future window and tracks previously used request IDs to reject expired or duplicated requests.

## 🎯 Attack Demonstrations

Four attacks are run against the actual SecureAPI client and server:

```text
$ python -m attacks.attacker

[ replay attack ]        ......  REJECTED
[ tampering attack ]     ......  REJECTED
[ expired timestamp ]    ......  REJECTED
[ wrong key ]            ......  REJECTED
```

A separate man-in-the-middle demonstration shows what can happen when a client does not verify the server's public key.

It includes two scenarios:

- **Message modification (`modify-transfer`):** The proxy intercepts and modifies a transfer in a controlled local demonstration.
- **Public-key substitution (`swap-key`):** The proxy substitutes its own public key to demonstrate why fingerprint verification matters.

## 🚀 Installation

1. Clone the repository

```powershell
git clone https://github.com/rysopanha234-cpu/Cryptography_Final_Project_Ry_Sopanha_G2.git
cd Cryptography_Final_Project_Ry_Sopanha_G2
```

2. Create a virtual environment

```powershell
# Windows PowerShell
python -m venv .venv
.venv\Scripts\Activate.ps1

# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
```

3. Install dependencies

```powershell
pip install -r requirements.txt
```

## 🧪 Usage

**1. Start the API server** (keep this running):

```powershell
python -m uvicorn secureapi.server:app --host 127.0.0.1 --port 8000
```

**2. Start the web dashboard**, in a second terminal:

```powershell
python -m uvicorn web.app:app --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080`.

The web console includes three pages:

- **Dashboard:** Live system state and security activity.
- **Request Builder:** Send requests and inspect the encrypted message envelope.
- **Security:** Server-key fingerprint verification and security event log.

**3. Run the four attack demonstrations**, in another terminal:

```powershell
python -m attacks.attacker
```

**4. Run the MITM message-modification demonstration.**

Keep the API server running.

Terminal A — start the proxy:

```powershell
python -m mitm.proxy --mode modify-transfer
```

Terminal B — run the demonstration:

```powershell
python -m mitm.demo --amount 250
```

**5. Run the MITM public-key substitution demonstration.**

Terminal A — start the key-substitution proxy:

```powershell
python -m mitm.proxy --mode swap-key --port 9000
```

Terminal B — test the client with the trusted server fingerprint:

```powershell
python -c "from secureapi.client import SecureClient; c=SecureClient(base_url='http://127.0.0.1:9000', trusted_fingerprint='YOUR_TRUSTED_SERVER_FINGERPRINT'); c.connect()"
```

Replace `YOUR_TRUSTED_SERVER_FINGERPRINT` with the actual server fingerprint obtained through a trusted channel.

**6. Run the automated test suite:**

```powershell
pytest -q
```

## 📂 Project Structure

```text
Cryptography_Final_Project_Ry_Sopanha_G2/
├── secureapi/
│   ├── aes_gcm.py        # AES-256-GCM encryption and HKDF key derivation
│   ├── rsa_keys.py       # RSA key generation, OAEP and fingerprint verification
│   ├── protocol.py       # Shared AAD and message encoding rules
│   ├── replay.py         # Timestamp and request-ID validation
│   ├── ledger.py         # Demo account balance and transfer history
│   ├── event_log.py      # Server-side security event log
│   ├── server.py         # FastAPI server
│   └── client.py         # SecureAPI client
│
├── attacks/
│   ├── attacker.py       # Runs the four attack demonstrations
│   ├── common.py         # Shared attack result handling
│   └── scenarios/
│       ├── replay_attack.py
│       ├── tampering_attack.py
│       ├── expired_timestamp_attack.py
│       └── wrong_key_attack.py
│
├── mitm/
│   ├── proxy.py          # MITM proxy and attack modes
│   └── demo.py           # MITM message-modification demonstration
│
├── web/
│   ├── app.py            # Web dashboard application
│   ├── templates/        # HTML dashboard pages
│   └── static/           # CSS and JavaScript
│
├── tests/                # Automated tests
├── docs/                 # Architecture and threat model
├── keys/
│   └── .gitkeep          # Placeholder; private keys are not committed
├── requirements.txt
├── pytest.ini
├── .gitignore
└── README.md
```

## 📦 Dependencies

| Library | Used for |
|---------|----------|
| `cryptography` | AES-GCM, HKDF-SHA256, RSA-OAEP |
| `fastapi` | API server and web application |
| `uvicorn` | Runs the API server and web dashboard |
| `jinja2` | Renders web dashboard pages |
| `requests` | Client and attack-script HTTP calls |
| `httpx` | Test client for FastAPI |
| `pytest` | Automated testing |

## ⚠️ Limitations

SecureAPI is an academic demonstration, not a production-ready API security product.

- Uses local HTTP rather than TLS. The browser-to-dashboard connection is also local HTTP.
- The server's private key is stored as an unencrypted PEM file.
- Fingerprint pinning only works when the trusted fingerprint is obtained independently through a trusted channel.
- Sessions and replay records are held in memory and are lost when the server restarts.
- `/insecure/transfer` and `/debug/reset` are intentionally unauthenticated for classroom demonstrations and must never be exposed publicly.
- No user authentication, authorization roles, persistent storage, or distributed replay protection.

A real deployment would require HTTPS/TLS, protected key storage, authenticated users, authorization, and durable shared replay state.

## 👤 Author

**Ry Sopanha**

Cybersecurity, Year 3, CADT · Cryptography Final Project

<div align="center">

*Built by someone who says "I got this" without knowing exactly what was going on.*

</div>