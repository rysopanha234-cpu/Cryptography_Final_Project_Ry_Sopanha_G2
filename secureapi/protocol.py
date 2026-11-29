import base64


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def request_aad(session_id: str, request_id: str, timestamp: int) -> bytes:
    return f"{session_id}|{request_id}|{timestamp}".encode()


def response_aad(session_id: str, request_id: str) -> bytes:
    return f"{session_id}|{request_id}|response".encode()