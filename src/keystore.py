"""Identities: one RSA-3072 key pair for encryption and a separate one for signing."""
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from envelope import SFSError

KEY_BITS = 3072
SCRYPT_N = 2 ** 17  # with r=8 this needs 128 MiB per passphrase guess
MIN_PASSPHRASE = 12


@dataclass
class PublicIdentity:
    enc: rsa.RSAPublicKey
    sig: rsa.RSAPublicKey

    @property
    def fingerprint(self):
        digest = hashes.Hash(hashes.SHA256())
        for key in (self.enc, self.sig):
            digest.update(key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))
        return digest.finalize().hex()


@dataclass
class Identity:
    enc: rsa.RSAPrivateKey
    sig: rsa.RSAPrivateKey

    @property
    def public(self):
        return PublicIdentity(self.enc.public_key(), self.sig.public_key())


def _path(home, folder, name, suffix):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name):
        raise SFSError("identity name must be 1-32 letters, digits, '_' or '-'")
    return Path(home) / folder / (name + suffix)


def seen_path(home, name):
    return _path(home, "private", name, ".seen")


def _kek(passphrase, salt):
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(passphrase.encode())


def create(home, name, passphrase):
    """Generate and store a new identity. Returns its fingerprint."""
    private = _path(home, "private", name, ".key")
    public = _path(home, "public", name, ".pub")
    if private.exists() or public.exists():
        raise SFSError(f"identity '{name}' already exists")
    if len(passphrase) < MIN_PASSPHRASE:
        raise SFSError(f"passphrase must be at least {MIN_PASSPHRASE} characters")
    me = Identity(*(rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS) for _ in range(2)))
    secret = json.dumps({
        k: key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
        for k, key in (("enc", me.enc), ("sig", me.sig))
    }).encode()
    salt, nonce = os.urandom(16), os.urandom(12)
    sealed = salt + nonce + AESGCM(_kek(passphrase, salt)).encrypt(nonce, secret, name.encode())
    for path in (private, public):
        path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
        handle.write(sealed)
    public.write_text(json.dumps({
        k: key.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
        for k, key in (("enc", me.public.enc), ("sig", me.public.sig))
    }))
    return me.public.fingerprint


def load_public(home, name):
    path = _path(home, "public", name, ".pub")
    if not path.exists():
        raise SFSError(f"unknown identity '{name}'")
    try:
        data = json.loads(path.read_text())
        return PublicIdentity(*(ser.load_pem_public_key(data[k].encode()) for k in ("enc", "sig")))
    except (ValueError, KeyError, TypeError, AttributeError):
        raise SFSError(f"public key file for '{name}' is damaged") from None


def load_private(home, name, passphrase):
    path = _path(home, "private", name, ".key")
    if not path.exists():
        raise SFSError(f"no private key for '{name}'")
    raw = path.read_bytes()
    try:
        salt, nonce, sealed = raw[:16], raw[16:28], raw[28:]
        data = json.loads(AESGCM(_kek(passphrase, salt)).decrypt(nonce, sealed, name.encode()))
    except (InvalidTag, ValueError):
        raise SFSError("wrong passphrase or damaged private key file") from None
    return Identity(*(ser.load_pem_private_key(data[k].encode(), password=None) for k in ("enc", "sig")))
