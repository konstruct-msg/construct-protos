#!/usr/bin/env python3
"""The account-key vectors are the bytes the format says, rebuilt here from the prose.

`knst_account_key.json` fixes what the account key signs for a device, what the device signs back,
what the recovery phrase signs for the key, and the code two people compare. construct-core signs
and verifies, the server verifies; this rebuilds the signed messages and the code with nothing but
the standard library, so the file cannot drift from
construct-docs/decisions/the-account-key-is-made-passed-and-replaced.md and
a-checked-code-brings-the-new-key.md without
something reddening. Signatures are not checked here, their lengths are.

Exit 1 on any disagreement. Run it from anywhere.
"""

import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
HYBRID_PUBLIC_LEN = 32 + 1952
SIGNATURE_LEN = 64 + 3309


def main() -> int:
    v = json.loads((HERE / "knst_account_key.json").read_text())
    errors = []

    def check(cond, what):
        if not cond:
            errors.append(what)

    account = v["account_id"].encode()
    key = bytes.fromhex(v["account_key"])
    device = {f: bytes.fromhex(x) for f, x in v["device"].items()}
    check(len(key) == HYBRID_PUBLIC_LEN, f"account key is {HYBRID_PUBLIC_LEN} bytes")
    check(len(bytes.fromhex(v["recovery_public"])) == HYBRID_PUBLIC_LEN, "recovery key length")
    check(len(device["identity"]) == 32 and len(device["verifying"]) == 32, "device key lengths")
    check(len(device["hybrid"]) == HYBRID_PUBLIC_LEN, "device hybrid key length")
    check(hashlib.sha256(device["identity"]).digest()[:16] == device["device_id"], "device id")
    for s in ("device_signature", "membership_signature", "root_signature"):
        check(len(bytes.fromhex(v[s])) == SIGNATURE_LEN, f"{s} is {SIGNATURE_LEN} bytes")

    def opening(label: str, generation: int = v["generation"]) -> bytes:
        return (label.encode() + struct.pack(">H", len(account)) + account
                + struct.pack(">I", generation))

    fingerprint = hashlib.sha256(b"konstruct/v1/account-key" + key).digest()
    check(fingerprint.hex() == v["fingerprint"], "fingerprint")

    def code(generation: int) -> str:
        text = opening("konstruct/v1/account-code", generation) + fingerprint
        digest = hashlib.sha512(text).digest()
        for _ in range(5199):
            digest = hashlib.sha512(digest + text).digest()
        return " ".join(f"{int.from_bytes(digest[i:i + 5], 'big') % 100000:05}" for i in range(0, 30, 5))

    check(code(v["generation"]) == v["code"], "code")
    check(code(2) == v["code_of_generation_2"], "code of generation 2")
    messages = {
        "device_message": opening("konstruct/v1/account-device")
        + device["identity"] + device["verifying"] + device["hybrid"],
        "membership_message": opening("konstruct/v1/device-account")
        + fingerprint + device["device_id"],
        "root_message": opening("konstruct/v1/account-root") + key,
    }
    for name, message in messages.items():
        check(hashlib.sha256(message).hexdigest() == v[f"{name}_sha256"], name)

    # The device is the signer of the certificate vectors: one set of test keys for both.
    signer = json.loads((HERE / "knst_device_certificate.json").read_text())["signer"]
    for field, value in v["device"].items():
        check(signer[field] == value, f"device {field} is the certificate vectors' signer")

    for e in errors:
        print(f"account key: {e}", file=sys.stderr)
    print("account key vectors:", "FAILED" if errors else "ok")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
