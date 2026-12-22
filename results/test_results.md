# Test results

Run: 2026-12-22 11:21 UTC

- OS: Linux-6.18.44-fc-v4990-x86_64-with-glibc2.39
- CPU: Intel(R) Xeon(R) Processor @ 2.10GHz (1 logical cores)
- Python 3.12.3, cryptography 50.0.2, OpenSSL 4.0.3 29 Sep 2026

**19/19 passed**

| ID | Scenario | Expected | Actual | Status |
|---|---|---|---|---|
| T01 | Normal | Recipient recovers the exact file | 1 MiB file recovered byte for byte | PASS |
| T02 | Normal | Every listed recipient can decrypt | Bob and Carol both recovered the file | PASS |
| T03 | Edge case | Empty file is shared correctly | 0-byte file recovered | PASS |
| T04 | Unauthorized access | Non-recipient is rejected | Rejected: you are not an authorized recipient of this package | PASS |
| T05 | Wrong key | RSA-OAEP unwrap fails with another private key | Rejected: OAEP decryption raised ValueError | PASS |
| T06 | Wrong credentials | Private key stays locked | Rejected: wrong passphrase or damaged private key file | PASS |
| T07 | Impersonation | Package does not verify under another sender key | Rejected: signature verification failed (tampered package or wrong sender) | PASS |
| T08 | Tampering | Flipped ciphertext bit is detected | Rejected: signature verification failed (tampered package or wrong sender) | PASS |
| T09 | Tampering | Changed file name is detected | Rejected: signature verification failed (tampered package or wrong sender) | PASS |
| T10 | Tampering | Flipped signature bit is detected | Rejected: signature verification failed (tampered package or wrong sender) | PASS |
| T11 | Malformed input | Truncated and random data are rejected cleanly | All 5 malformed inputs rejected | PASS |
| T12 | Signature stripping | Outsider cannot claim another user's ciphertext | Rejected: authentication tag check failed (header or ciphertext was altered) | PASS |
| T13 | Tampering | GCM tag alone detects altered ciphertext (re-signed by sender) | Rejected: authentication tag check failed (header or ciphertext was altered) | PASS |
| T14 | Replay | Second delivery of the same package is rejected | Rejected: replay detected: this package was already received | PASS |
| T15 | Path traversal | Malicious sender cannot write outside the output folder | 4 unsafe names rejected, nothing written outside | PASS |
| T16 | Data safety | Existing file is not overwritten | Rejected: refusing to overwrite existing file: <tmp>/out/report.bin | PASS |
| T17 | Key/nonce reuse | Same file gives new nonce, ID and ciphertext | Nonce, package ID and ciphertext all differ | PASS |
| T18 | Key management | Weak passphrase, overwrite and unsafe name are refused | All 3 requests rejected | PASS |
| T19 | End to end | CLI shares a file; a repeated receive exits with code 1 | Exit codes 0,0,0,0 then 1; content identical | PASS |
