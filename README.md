# Secure File Sharing (SFS)

A command-line tool that encrypts a file for chosen recipients, signs it as the sender, and rejects packages that were altered, forged or replayed. Final project, Cryptography and Information Security (MKL1304132), University of Mataram.

- **Student:** Muhammad Ridho Kurniawan
- **Student ID:** F1D02410079
- **Version:** v1.0

## Objectives
1. Keep a shared file readable only by the recipients the sender chose.
2. Let each recipient check who sent it and that nothing changed.
3. Protect private keys at rest and handle replayed or hostile packages safely.

## Features
- One package for several recipients
- Sender authentication and tamper detection
- Passphrase-protected private keys, public key fingerprints
- Replay detection, unsafe file name rejection, no silent overwrite

## Algorithms and parameters

| Purpose | Mechanism | Parameters |
|---|---|---|
| File encryption | AES-GCM | 256-bit key and 96-bit random nonce, both new for every package; 128-bit tag |
| Key distribution | RSA-OAEP | 3072-bit, MGF1-SHA-256 |
| Sender signature | RSA-PSS | 3072-bit separate key pair, SHA-256, 32-byte salt |
| Fingerprints | SHA-256 | over both DER public keys |
| Private key protection | scrypt + AES-256-GCM | N=2^17, r=8, p=1, 16-byte salt |

Architecture, receive flow and package format: [docs/architecture.md](docs/architecture.md).

## Prerequisites and installation
Python 3.10 or newer (tested on 3.12, Linux).

```bash
git clone https://github.com/idhouw/secure-file-sharing-rsa-aes.git
cd secure-file-sharing-rsa-aes
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Configuration

| Variable | Meaning | Default |
|---|---|---|
| `SFS_HOME` (or `--home`) | key directory | `sfs_data` |
| `SFS_PASSPHRASE` | passphrase for scripts and tests | prompt |

See `.env.example`.

## User manual
```bash
# 1. Each person creates an identity (passphrase of at least 12 characters)
python src/cli.py keygen alice
python src/cli.py keygen bob

# 2. Compare fingerprints through a second channel (in person, phone call)
python src/cli.py fingerprint alice

# 3. Alice shares a file; repeat --to for more recipients
python src/cli.py share report.pdf --from alice --to bob -o report.sfs

# 4. Bob verifies and decrypts into ./downloads
python src/cli.py receive report.sfs --as bob --from alice
```

Between two computers, exchange only the `sfs_data/public/<name>.pub` files and the `.sfs` package. Never send anything in `sfs_data/private/`.

Errors are printed as `error: ...` with exit code 1.

## Testing and results

```bash
python tests/test_sfs.py        # 19 tests, writes results/test_results.md
python tests/benchmark.py       # writes results/benchmark.csv, environment.txt, throughput.png
python tests/profile_share.py   # writes results/profile.csv
python examples/demo.py         # writes examples/demo_output.txt
```

The committed files in `results/` are from the run reported in the paper; the environment is listed in `results/environment.txt`. Running the scripts again overwrites them with figures for your machine. Test data is random and test keys are temporary.

## Threat model
The attacker can read, copy, change, drop, replay and forge packages while they are stored or in transit, and may hold a valid identity of their own. Endpoints are trusted, and public keys are exchanged authentically.

## Limitations
- No certificates or PKI: trust depends on checking fingerprints.
- No forward secrecy: a stolen recipient private key opens earlier packages.
- No revocation or expiry of a shared package.
- Header is not encrypted: file name, size, time and recipient fingerprints are visible.
- The replay list is local; deleting it or using another computer resets it.
- Whole file is held in memory (AES-GCM call limit about 2 GiB).
- AES-GCM is not key-committing: a malicious *sender* could in principle craft a package that decrypts differently for different recipients.
- `0600` permissions on private keys are not enforced on Windows.
- Not independently audited; for coursework, not production use.

## Project structure
```
src/  tests/  results/  docs/  examples/  requirements.txt  .env.example  .gitignore
```

## AI assistance disclosure
Claude (Anthropic) was used to design the application and to write its source code, tests, benchmarks, documentation and the draft of the conference paper. The student is responsible for checking the code, results and sources.
