# Threat model

| Threat | Defense | Test / demonstration |
|---|---|---|
| Passive observer reads request contents | AES-256-GCM encryption | MITM relay mode sees ciphertext only |
| Attacker changes ciphertext or AAD | AES-GCM authentication tag | Tampering and wrong-key tests |
| Attacker replays an accepted request | Timestamp window and per-session request-ID tracking | Replay test returns HTTP 409 |
| Attacker submits an expired request | Timestamp validation | Expired timestamp test returns HTTP 400 |
| Attacker substitutes the server public key | Optional SHA-256 fingerprint pinning, when configured with an independently trusted fingerprint | Pinning test rejects substituted key |
| Attacker modifies a transaction after key substitution | MITM demonstration shows failure of unauthenticated key exchange | `modify-transfer` proxy demo |

## Out of scope / limitations

This project does not provide HTTPS/TLS, user authentication, authorization roles, persistent replay state, distributed session storage, or production-grade private-key protection. The insecure and debug endpoints are classroom demonstration features and must not be exposed to an untrusted network.
