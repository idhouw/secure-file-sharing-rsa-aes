#!/usr/bin/env python3
"""Command-line interface for Secure File Sharing (SFS)."""
import argparse
import getpass
import os
import sys
from pathlib import Path

import envelope
import keystore
from envelope import SFSError


def ask_passphrase(name, confirm=False):
    value = os.environ.get("SFS_PASSPHRASE")
    if value:
        return value
    value = getpass.getpass(f"Passphrase for {name}: ")
    if confirm and getpass.getpass("Repeat passphrase: ") != value:
        raise SFSError("passphrases do not match")
    return value


def parse(argv):
    parser = argparse.ArgumentParser(prog="sfs", description="Encrypt, sign and share files.")
    parser.add_argument("--home", default=os.environ.get("SFS_HOME") or "sfs_data", help="key directory")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen", help="create an identity").add_argument("name")
    sub.add_parser("fingerprint", help="show a public key fingerprint").add_argument("name")
    share = sub.add_parser("share", help="create an encrypted, signed package")
    share.add_argument("file")
    share.add_argument("--from", dest="sender", required=True)
    share.add_argument("--to", action="append", required=True, help="repeat for several recipients")
    share.add_argument("-o", "--output", required=True)
    recv = sub.add_parser("receive", help="verify and decrypt a package")
    recv.add_argument("package")
    recv.add_argument("--as", dest="me", required=True)
    recv.add_argument("--from", dest="sender", required=True)
    recv.add_argument("--out", default="downloads")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse(argv)
    try:
        if args.cmd == "keygen":
            fingerprint = keystore.create(args.home, args.name, ask_passphrase(args.name, confirm=True))
            print(f"created identity '{args.name}'\nfingerprint: {fingerprint}")
        elif args.cmd == "fingerprint":
            print(keystore.load_public(args.home, args.name).fingerprint)
        elif args.cmd == "share":
            source = Path(args.file)
            data = source.read_bytes()
            recipients = [keystore.load_public(args.home, name) for name in args.to]
            me = keystore.load_private(args.home, args.sender, ask_passphrase(args.sender))
            blob = envelope.seal(data, source.name, me, recipients)
            with open(args.output, "xb") as handle:
                handle.write(blob)
            print(f"wrote {args.output} ({len(blob)} bytes) for {', '.join(args.to)}")
        else:
            sender = keystore.load_public(args.home, args.sender)
            me = keystore.load_private(args.home, args.me, ask_passphrase(args.me))
            blob = Path(args.package).read_bytes()
            target = envelope.receive(blob, me, sender, args.out, keystore.seen_path(args.home, args.me))
            print(f"verified signature from {args.sender}; saved {target}")
    except (SFSError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
