import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from secureapi.aes_gcm import decrypt, encrypt
from secureapi.protocol import b64d, b64e, request_aad, response_aad
from secureapi.replay import ExpiredRequest, ReplayDetected, ReplayProtector
from secureapi.rsa_keys import (
    generate_key_pair,
    load_private_key,
    public_key_to_pem,
    save_private_key,
    unwrap_session_key,
)

KEY_PATH = Path(__file__).resolve().parent.parent / "keys" / "server_private.pem"


def load_or_create_keys():
    if KEY_PATH.exists():
        loaded = load_private_key(str(KEY_PATH))
        return loaded, loaded.public_key()
    new_private, new_public = generate_key_pair()
    KEY_PATH.parent.mkdir(exist_ok=True)
    save_private_key(new_private, str(KEY_PATH))
    return new_private, new_public


private_key, public_key = load_or_create_keys()
sessions: dict[str, bytes] = {}
replay = ReplayProtector()

app = FastAPI(title="SecureAPI")


class HandshakeRequest(BaseModel):
    wrapped_key: str


class SecureRequest(BaseModel):
    session_id: str
    request_id: str
    timestamp: int
    nonce: str
    ciphertext: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/public-key")
def get_public_key():
    return {"public_key": public_key_to_pem(public_key).decode()}


@app.post("/handshake")
def handshake(body: HandshakeRequest):
    try:
        aes_key = unwrap_session_key(private_key, b64d(body.wrapped_key))
    except ValueError:
        raise HTTPException(status_code=400, detail="Key exchange failed")
    if len(aes_key) != 32:
        raise HTTPException(status_code=400, detail="Invalid session key")
    session_id = secrets.token_hex(8)
    sessions[session_id] = aes_key
    return {"session_id": session_id}


@app.post("/secure")
def secure(body: SecureRequest):
    aes_key = sessions.get(body.session_id)
    if aes_key is None:
        raise HTTPException(status_code=401, detail="Unknown session")
    try:
        nonce = b64d(body.nonce)
        ciphertext = b64d(body.ciphertext)
        aad = request_aad(body.session_id, body.request_id, body.timestamp)
        plaintext = decrypt(aes_key, nonce, ciphertext, aad)
    except (InvalidTag, ValueError):
        raise HTTPException(status_code=400, detail="Authentication failed")
    try:
        replay.check(body.session_id, body.request_id, body.timestamp)
    except ExpiredRequest:
        raise HTTPException(status_code=400, detail="Request expired")
    except ReplayDetected:
        raise HTTPException(status_code=409, detail="Replay detected")
    reply = b"Server received: " + plaintext
    reply_nonce, reply_ciphertext = encrypt(
        aes_key, reply, response_aad(body.session_id, body.request_id)
    )
    return {"nonce": b64e(reply_nonce), "ciphertext": b64e(reply_ciphertext)}