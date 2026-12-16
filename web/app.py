"""Local browser interface for SecureAPI. Keeps cryptographic work in SecureClient."""
import base64
import threading
from pathlib import Path

import requests
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from secureapi.client import SecureClient, http_transport
from secureapi.protocol import request_aad
from secureapi.rsa_keys import (
    format_fingerprint,
    public_key_fingerprint,
    public_key_from_pem,
)

BASE_URL = "http://127.0.0.1:8000"
ROOT = Path(__file__).resolve().parent

app = FastAPI(title="SecureAPI Web Console")
app.mount("/static", StaticFiles(directory=str(ROOT / "static")), name="static")
templates = Jinja2Templates(directory=str(ROOT / "templates"))


@app.middleware("http")
async def no_store_dynamic_pages(request: Request, call_next):
    response = await call_next(request)
    if not request.url.path.startswith("/static"):
        response.headers["Cache-Control"] = "no-store"
    return response
_http = http_transport()

_client = None
_trusted_fingerprint = None
_last_message = None
_last_reply = None
_last_error = None
_last_meta = None
_api_was_offline = False
_lock = threading.RLock()


def health_info():
    try:
        response = _http.get(f"{BASE_URL}/health", timeout=2)
        response.raise_for_status()
        return response.json()
    except Exception:
        return None


def server_snapshot():
    return health_info() is not None


def key_fingerprint():
    response = _http.get(f"{BASE_URL}/public-key", timeout=3)
    response.raise_for_status()
    key = public_key_from_pem(response.json()["public_key"].encode())
    raw = public_key_fingerprint(key)
    return raw, format_fingerprint(raw)


def _observe_api_state(online: bool) -> None:
    global _api_was_offline
    if not online and _client is not None:
        _api_was_offline = True


def current_client_state(online: bool = True):
    client = _client
    can_be_live = bool(online and client is not None and not _api_was_offline)
    connected = bool(can_be_live and client.session_id and client.aes_key)
    verified = bool(connected and client.pin_verified)
    return {
        "api_online": bool(online),
        "connected": connected,
        "session_stale": bool(client is not None and not connected),
        "session_id": client.session_id if connected else None,
        "pin_verified": verified,
        "pin_configured": bool(_trusted_fingerprint),
        "server_fingerprint": client.server_fingerprint if connected else None,
    }


def _clear_session_locked(clear_error=True):
    global _client, _last_message, _last_reply, _last_error, _last_meta, _api_was_offline
    _client = None
    _last_message = None
    _last_reply = None
    _last_meta = None
    _api_was_offline = False
    if clear_error:
        _last_error = None


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    health = health_info()
    online = health is not None
    _observe_api_state(online)
    replay_window = (health or {}).get("replay_window")
    try:
        events_data = _http.get(f"{BASE_URL}/events", timeout=2).json() if online else {"counts": {}, "events": []}
    except Exception:
        events_data = {"counts": {}, "events": []}
    try:
        ledger = _http.get(f"{BASE_URL}/ledger", timeout=2).json() if online else {}
    except Exception:
        ledger = {}
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "request": request,
            "active": "dashboard",
            "online": online,
            "state": current_client_state(online),
            "counts": events_data.get("counts", {}),
            "events": list(reversed(events_data.get("events", [])[-10:])),
            "replay_window": replay_window,
            "ledger": ledger,
            "last_error": _last_error,
        },
    )


@app.get("/messages", response_class=HTMLResponse)
def messages_page(request: Request):
    online = server_snapshot()
    _observe_api_state(online)
    state = current_client_state(online)
    return templates.TemplateResponse(
        request=request,
        name="messages.html",
        context={
            "request": request,
            "active": "messages",
            "online": online,
            "state": state,
            "last_message": _last_message if state["connected"] else None,
            "last_reply": _last_reply if state["connected"] else None,
            "last_meta": _last_meta,
            "last_error": _last_error,
        },
    )


@app.get("/security", response_class=HTMLResponse)
def security_page(request: Request):
    online = server_snapshot()
    _observe_api_state(online)
    raw = formatted = None
    key_error = None
    if online:
        try:
            _, formatted = key_fingerprint()
        except Exception as exc:
            key_error = str(exc)
    try:
        events_data = _http.get(f"{BASE_URL}/events", timeout=2).json() if online else {"counts": {}, "events": []}
    except Exception:
        events_data = {"counts": {}, "events": []}
    state = current_client_state(online)
    trusted_display = None
    if _trusted_fingerprint:
        cleaned = "".join(
            ch for ch in _trusted_fingerprint if ch.lower() in "0123456789abcdef"
        )
        trusted_display = (
            format_fingerprint(cleaned.lower())
            if len(cleaned) == 64
            else _trusted_fingerprint
        )
    session_fp = state["server_fingerprint"]
    session_fingerprint = format_fingerprint(session_fp) if session_fp else None
    return templates.TemplateResponse(
        request=request,
        name="security.html",
        context={
            "request": request,
            "active": "security",
            "online": online,
            "state": state,
            "fingerprint": formatted,
            "key_error": key_error,
            "trusted_fingerprint": trusted_display,
            "session_fingerprint": session_fingerprint,
            "events": list(reversed(events_data.get("events", [])[-30:])),
        },
    )


@app.post("/connect")
async def connect(request: Request):
    global _client, _trusted_fingerprint, _last_error
    data = await request.json()
    pin = (data.get("fingerprint") or "").strip()
    with _lock:
        _clear_session_locked(clear_error=False)
        _last_error = None
        try:
            new_client = SecureClient(
                base_url=BASE_URL,
                http=_http,
                trusted_fingerprint=pin or None,
            )
            new_client.connect()
        except requests.RequestException:
            detail = (
                "Cannot reach the API server at http://127.0.0.1:8000. "
                "Start the backend and try again."
            )
            _last_error = detail
            return JSONResponse({"ok": False, "error": detail}, status_code=400)
        except Exception as exc:
            _last_error = str(exc)
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        _client = new_client
        _trusted_fingerprint = pin or None
        return {"ok": True, "state": current_client_state()}


@app.post("/disconnect")
def disconnect():
    with _lock:
        _clear_session_locked(clear_error=True)
    return {"ok": True}


@app.post("/send")
async def send_message(request: Request):
    global _last_message, _last_reply, _last_error, _last_meta
    data = await request.json()
    message = (data.get("message") or "").strip()
    if not message:
        return JSONResponse({"ok": False, "error": "Write a message before sending."}, status_code=400)
    with _lock:
        if _api_was_offline and _client is not None:
            return JSONResponse(
                {"ok": False, "error": "The API dropped mid-session. Reconnect before sending."},
                status_code=409,
            )
        if not _client or not _client.session_id:
            return JSONResponse({"ok": False, "error": "Connect to the API server first."}, status_code=409)
        try:
            payload = _client.build_request(message)
            response = _client.send_request(payload)
            response.raise_for_status()
            reply = _client.read_response(payload, response)
            response_data = response.json()
            request_ciphertext = base64.b64decode(payload["ciphertext"])
            response_ciphertext = base64.b64decode(response_data["ciphertext"])
            meta = {
                "request_id": payload["request_id"],
                "timestamp": payload["timestamp"],
                "session_id": _client.session_id,
                "pin_verified": bool(_client.pin_verified),
                "server_fingerprint": _client.server_fingerprint,
                "nonce_bytes": len(base64.b64decode(payload["nonce"])),
                "ciphertext_bytes": len(request_ciphertext),
                "tag_bytes": 16,
                "request_nonce_b64": payload["nonce"],
                "request_ciphertext_b64": payload["ciphertext"],
                "request_tag_b64": base64.b64encode(request_ciphertext[-16:]).decode(),
                "request_body_bytes": len(request_ciphertext) - 16,
                "request_tag_bytes": 16,
                "request_aad": request_aad(
                    payload["session_id"], payload["request_id"], payload["timestamp"]
                ).decode(),
                "plaintext_bytes": len(message.encode()),
                "http_status": response.status_code,
                "response_nonce_b64": response_data["nonce"],
                "response_ciphertext_b64": response_data["ciphertext"],
                "response_tag_b64": base64.b64encode(response_ciphertext[-16:]).decode(),
                "response_body_bytes": len(response_ciphertext) - 16,
                "response_tag_bytes": 16,
                "response_plaintext_bytes": len(reply.encode()),
            }
            _last_message = message
            _last_reply = reply
            _last_meta = meta
            _last_error = None
            return {"ok": True, "reply": reply, "meta": meta}
        except requests.HTTPError as exc:
            detail = str(exc)
            try:
                detail = exc.response.json().get("detail", detail)
            except Exception:
                pass
            if exc.response is not None and exc.response.status_code == 401:
                _clear_session_locked(clear_error=False)
            _last_error = detail
            return JSONResponse({"ok": False, "error": detail}, status_code=400)
        except requests.RequestException:
            detail = (
                "Cannot reach the API server at http://127.0.0.1:8000. "
                "Start the backend and try again."
            )
            _last_error = detail
            return JSONResponse({"ok": False, "error": detail}, status_code=400)
        except Exception as exc:
            _last_error = str(exc)
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)


@app.get("/status")
def status():
    online = server_snapshot()
    _observe_api_state(online)
    return {"online": online, **current_client_state(online)}


@app.get("/events-data")
def events_data():
    try:
        response = _http.get(f"{BASE_URL}/events", timeout=3)
        response.raise_for_status()
        return response.json()
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)


@app.get("/ledger-data")
def ledger_data():
    """Return the live ledger maintained by the API server."""
    try:
        response = _http.get(f"{BASE_URL}/ledger", timeout=3)
        response.raise_for_status()
        return response.json()
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
