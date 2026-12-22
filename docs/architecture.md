# Architecture

![Architecture](architecture.png)

## Modules

| File | Responsibility |
|---|---|
| `src/cli.py` | Arguments, passphrase prompt, error messages |
| `src/keystore.py` | Key generation, scrypt + AES-GCM protection of private keys, fingerprints |
| `src/envelope.py` | Package creation, verification, decryption, replay and file-name checks |

## Receive flow

```mermaid
flowchart TD
  A[Package] --> B{Format and signature valid?}
  B -- no --> X[Reject]
  B -- yes --> C{Header sender = expected sender and I am a recipient?}
  C -- no --> X
  C -- yes --> D[RSA-OAEP unwrap content key]
  D --> E{AES-GCM tag valid?}
  E -- no --> X
  E -- yes --> F{New package ID, safe file name, file does not exist?}
  F -- no --> X
  F -- yes --> G[Write file, record package ID]
```

## Package format

| Part | Size | Content |
|---|---|---|
| Magic | 4 bytes | `SFS1` |
| Header length | 4 bytes | unsigned, big endian |
| Header | variable | JSON: sender, package_id, created, filename, nonce, recipients (fingerprint to wrapped key) |
| Ciphertext and tag | file size + 16 bytes | AES-256-GCM; magic, length and header are the associated data |
| Signature | 384 bytes | RSA-3072-PSS over everything above |
