"""Build and open SFS packages.

Layout: MAGIC | header length (4 bytes) | header JSON | AES-GCM ciphertext+tag | RSA-PSS signature
"""
import base64
import json
import os
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"SFS1"
MAX_HEADER = 1 << 20  # bounds parsing work on hostile input
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size)


class SFSError(Exception):
    """A request or package was rejected."""


def _b64(raw):
    return base64.b64encode(raw).decode()


def seal(data, filename, sender, recipients):
    """Encrypt data for the recipients (PublicIdentity) and sign it as sender (Identity)."""
    if not recipients:
        raise SFSError("at least one recipient is required")
    # shortcut: the whole file is held in memory (AESGCM limit about 2 GiB); chunk it for larger files.
    key = AESGCM.generate_key(bit_length=256)  # fresh per package, so (key, nonce) never repeats
    nonce = os.urandom(12)
    header = json.dumps({
        "sender": sender.public.fingerprint,
        "package_id": os.urandom(16).hex(),
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "filename": filename,
        "nonce": _b64(nonce),
        "recipients": {r.fingerprint: _b64(r.enc.encrypt(key, OAEP)) for r in recipients},
    }, sort_keys=True).encode()
    prefix = MAGIC + struct.pack(">I", len(header)) + header
    body = prefix + AESGCM(key).encrypt(nonce, data, prefix)  # the header is authenticated as AAD
    return body + sender.sig.sign(body, PSS, hashes.SHA256())


def open_package(blob, me, sender):
    """Verify and decrypt. me is an Identity, sender the PublicIdentity the recipient expects."""
    sig_len = sender.sig.key_size // 8
    if blob[:4] != MAGIC or len(blob) < 8 + 16 + sig_len:
        raise SFSError("not a valid SFS package")
    body, signature = blob[:-sig_len], blob[-sig_len:]
    try:
        sender.sig.verify(signature, body, PSS, hashes.SHA256())
    except InvalidSignature:
        raise SFSError("signature verification failed (tampered package or wrong sender)") from None
    (length,) = struct.unpack(">I", body[4:8])
    if length > MAX_HEADER or 8 + length + 16 > len(body):
        raise SFSError("invalid header length")
    prefix, ciphertext = body[:8 + length], body[8 + length:]
    try:
        header = json.loads(prefix[8:])
        if header["sender"] != sender.fingerprint:
            raise SFSError("sender named in the header is not the expected sender")
        wrapped = header["recipients"].get(me.public.fingerprint)
        if wrapped is None:
            raise SFSError("you are not an authorized recipient of this package")
        key = me.enc.decrypt(base64.b64decode(wrapped), OAEP)
        plaintext = AESGCM(key).decrypt(base64.b64decode(header["nonce"]), ciphertext, prefix)
    except InvalidTag:
        raise SFSError("authentication tag check failed (header or ciphertext was altered)") from None
    except (ValueError, KeyError, TypeError, AttributeError):
        raise SFSError("malformed header or content key could not be unwrapped") from None
    return header, plaintext


def receive(blob, me, sender, out_dir, seen_file):
    """open_package plus replay, file-name and overwrite checks. Returns the written path."""
    header, plaintext = open_package(blob, me, sender)
    seen_file, out_dir = Path(seen_file), Path(out_dir)
    package_id, name = header.get("package_id"), header.get("filename")
    if not isinstance(package_id, str) or not re.fullmatch(r"[0-9a-f]{32}", package_id):
        raise SFSError("invalid package ID")
    if seen_file.exists() and package_id in seen_file.read_text().split():
        raise SFSError("replay detected: this package was already received")
    if not isinstance(name, str) or name in ("", ".", "..") or re.search(r"[\\/:\x00-\x1f]", name):
        raise SFSError("unsafe file name in package")
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / name
    try:
        with open(target, "xb") as handle:
            handle.write(plaintext)
    except FileExistsError:
        raise SFSError(f"refusing to overwrite existing file: {target}") from None
    seen_file.parent.mkdir(parents=True, exist_ok=True)
    with open(seen_file, "a") as handle:
        handle.write(package_id + "\n")
    return target
