# Architecture

## Session establishment

1. The client retrieves the server RSA public key.
2. If a trusted SHA-256 fingerprint was configured, the client verifies the key before sending the handshake.
3. The client generates a random 32-byte root session secret and wraps it with RSA-OAEP using SHA-256.
4. The server unwraps the secret with its RSA private key.
5. Both sides independently derive two 32-byte AES keys with HKDF-SHA256 and distinct context labels: `SecureAPI/v1/client-to-server` and `SecureAPI/v1/server-to-client`.

## Message protection

- Requests use the client-to-server key with AES-256-GCM.
- Responses use the server-to-client key with AES-256-GCM.
- Each encryption uses a fresh random 96-bit nonce.
- Request AAD binds the session ID, request ID, and timestamp. Response AAD binds the session ID, request ID, and the response direction marker.
- AES-GCM authenticates ciphertext and AAD. The timestamp and replay cache—not AES-GCM alone—provide replay defense.

## Trust and limitations

Fingerprint pinning compares the presented public key against a fingerprint supplied independently by the operator. A fingerprint copied from the same untrusted connection does not authenticate the server. The application uses local HTTP, in-memory sessions/replay state, and an unencrypted local PEM private key for this academic demonstration.
