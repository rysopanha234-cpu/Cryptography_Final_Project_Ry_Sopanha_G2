import json
import secrets
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from secureapi.aes_gcm import decrypt, derive_directional_keys, encrypt
from secureapi.event_log import EventLog
from secureapi.ledger import Ledger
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
SESSION_TTL_SECONDS = 30 * 60
sessions: dict[str, dict] = {}
replay = ReplayProtector()
ledger = Ledger()
event_log = EventLog()

app = FastAPI(title="SecureAPI")


def _prune_sessions(now=None):
    if now is None:
        now = time.monotonic()
    expired = [
        session_id
        for session_id, entry in list(sessions.items())
        if now - entry["created"] > SESSION_TTL_SECONDS
    ]
    for session_id in expired:
        del sessions[session_id]


class HandshakeRequest(BaseModel):
    wrapped_key: str


class SecureRequest(BaseModel):
    session_id: str
    request_id: str
    timestamp: int
    nonce: str
    ciphertext: str


class InsecureTransfer(BaseModel):
    to: str
    amount: int


def process_message(plaintext: bytes) -> bytes:
    try:
        command = json.loads(plaintext)
    except ValueError:
        return b"Server received: " + plaintext
    if isinstance(command, dict) and command.get("action") == "transfer":
        try:
            balance = ledger.transfer(command.get("to"), command.get("amount"))
        except ValueError as error:
            return f"Transfer refused: {error}".encode()
        return (
            f"Transfer of ${command['amount']} to {command['to']} accepted. "
            f"Balance: ${balance}"
        ).encode()
    return b"Server received: " + plaintext


@app.get("/health")
def health():
    return {
        "status": "ok",
        "replay_window": {"max_age": replay.max_age, "max_future": replay.max_future},
    }


@app.get("/ledger")
def get_ledger():
    return ledger.snapshot()


@app.get("/public-key")
def get_public_key():
    return {"public_key": public_key_to_pem(public_key).decode()}


@app.post("/insecure/transfer")
def insecure_transfer(body: InsecureTransfer):
    try:
        balance = ledger.transfer(body.to, body.amount)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    return {"status": "accepted", "balance": balance}


@app.post("/handshake")
def handshake(body: HandshakeRequest):
    try:
        aes_key = unwrap_session_key(private_key, b64d(body.wrapped_key))
    except ValueError:
        event_log.record("HANDSHAKE", "REJECTED", "Key exchange failed")
        raise HTTPException(status_code=400, detail="Key exchange failed")
    if len(aes_key) != 32:
        event_log.record("HANDSHAKE", "REJECTED", "Invalid session key")
        raise HTTPException(status_code=400, detail="Invalid session key")
    _prune_sessions()
    session_id = secrets.token_hex(8)
    request_key, response_key = derive_directional_keys(aes_key)
    sessions[session_id] = {
        "request_key": request_key,
        "response_key": response_key,
        "created": time.monotonic(),
    }
    event_log.record("HANDSHAKE", "OK", "Session established")
    return {"session_id": session_id}


@app.post("/secure")
def secure(body: SecureRequest):
    entry = sessions.get(body.session_id)
    if entry is None:
        event_log.record("UNKNOWN_SESSION", "REJECTED", "Session not found", body.request_id)
        raise HTTPException(status_code=401, detail="Unknown session")
    if time.monotonic() - entry["created"] > SESSION_TTL_SECONDS:
        del sessions[body.session_id]
        event_log.record("UNKNOWN_SESSION", "REJECTED", "Session expired", body.request_id)
        raise HTTPException(status_code=401, detail="Session expired")
    request_key = entry["request_key"]
    response_key = entry["response_key"]
    try:
        nonce = b64d(body.nonce)
        ciphertext = b64d(body.ciphertext)
        aad = request_aad(body.session_id, body.request_id, body.timestamp)
        plaintext = decrypt(request_key, nonce, ciphertext, aad)
    except (InvalidTag, ValueError):
        event_log.record(
            "TAG_INVALID", "REJECTED", "AES-GCM authentication failed", body.request_id
        )
        raise HTTPException(status_code=400, detail="Authentication failed")
    try:
        replay.check(body.session_id, body.request_id, body.timestamp)
    except ExpiredRequest:
        event_log.record(
            "REQUEST_EXPIRED", "REJECTED", "Timestamp outside the allowed window", body.request_id
        )
        raise HTTPException(status_code=400, detail="Request expired")
    except ReplayDetected:
        event_log.record(
            "REPLAY_DETECTED", "REJECTED", "Request ID already used", body.request_id
        )
        raise HTTPException(status_code=409, detail="Replay detected")
    reply = process_message(plaintext)
    event_log.record(
        "REQUEST_ACCEPTED",
        "OK",
        f"Request decrypted and processed ({len(plaintext)} bytes)",
        body.request_id,
    )
    reply_nonce, reply_ciphertext = encrypt(
        response_key, reply, response_aad(body.session_id, body.request_id)
    )
    return {"nonce": b64e(reply_nonce), "ciphertext": b64e(reply_ciphertext)}


@app.get("/events")
def get_events():
    return {"counts": event_log.counts(), "events": event_log.all()}


@app.post("/debug/reset")
def debug_reset():
    ledger.reset()
    sessions.clear()
    replay._seen.clear()
    event_log.clear()
    return {"status": "reset"}