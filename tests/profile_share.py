"""Where does the time go? Times the main steps of a share. Run: python tests/profile_share.py"""
import os

from common import ROOT

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from benchmark import measure
from envelope import PSS


def main():
    signer, key, nonce = rsa.generate_private_key(65537, 3072), os.urandom(32), os.urandom(12)
    lines = ["size_MiB,step,median_ms"]
    for size in (10, 100):
        data, prefix = os.urandom(size * 2 ** 20), os.urandom(1200)
        for step, action in (
            ("aes_gcm", lambda: AESGCM(key).encrypt(nonce, data, None)),
            ("aes_gcm_plus_buffer_joins", lambda: prefix + AESGCM(key).encrypt(nonce, data, None) + bytes(384)),
            ("rsa_pss_sign_with_sha256", lambda: signer.sign(data, PSS, hashes.SHA256())),
        ):
            lines.append(f"{size},{step},{measure(action)[0]:.2f}")
    (ROOT / "results" / "profile.csv").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
