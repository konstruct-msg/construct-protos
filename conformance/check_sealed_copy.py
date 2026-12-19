#!/usr/bin/env python3
"""The sealed-copy vectors are the ones this script builds.

`knst_sealed_copy.json` fixes two values the sender of a sealed copy and the recipient's server
compute apart from each other: `SealedInner.delivery_tag`, from the bytes of the message before it
is sealed, and the id of the stored message, from that tag. The sender writes the id down before it
sends, so a receipt finds its message even when the answer to the send was lost, and the same copy
sent again is the same message. A disagreement is silent: messages arrive and never show as
delivered.

Decision: construct-docs decisions/a-sealed-copy-has-one-id-known-before-it-is-sent.md.

`--write` regenerates the file; without it, the file must equal what this builds.
"""

import hashlib
import json
import sys
import uuid
from pathlib import Path

VECTORS = Path(__file__).resolve().parent / "knst_sealed_copy.json"
TAG_DOMAIN = b"konstruct/sealed-copy/v1"
ID_DOMAIN = b"konstruct/sealed-id/v1"


def delivery_tag(message: bytes) -> bytes:
    return hashlib.sha256(TAG_DOMAIN + message).digest()


def message_id(tag: bytes) -> str:
    raw = bytearray(hashlib.sha256(ID_DOMAIN + tag).digest()[:16])
    raw[6] = raw[6] & 0x0F | 0x80  # version 8: the application defines the bits (RFC 9562)
    raw[8] = raw[8] & 0x3F | 0x80  # the RFC 9562 variant
    return str(uuid.UUID(bytes=bytes(raw)))


def case(name: str, message: bytes) -> dict:
    tag = delivery_tag(message)
    return {"name": name, "message_hex": message.hex(), "delivery_tag_hex": tag.hex(),
            "message_id": message_id(tag)}


def build() -> dict:
    return {
        "$schema_version": 1,
        "$authority": "construct-core (both values) and construct-server construct-message::sealed_copy_id (the id)",
        "$decision": "construct-docs/decisions/a-sealed-copy-has-one-id-known-before-it-is-sent.md",
        "$construction": {
            "delivery_tag": f'SHA-256("{TAG_DOMAIN.decode()}" || message), 32 bytes',
            "message": "the encrypted message as the ratchet produced it, before it is put into session_envelope, first_flight or encrypted_payload: those are sealed anew on every attempt, the message is not",
            "message_id": f'the first 16 bytes of SHA-256("{ID_DOMAIN.decode()}" || delivery_tag) as a UUID of version 8, lowercase with hyphens',
        },
        "cases": [
            case("no bytes", b""),
            case("32 bytes", bytes(range(32))),
            case("a frame", b"KNST" + bytes(range(60))),
        ],
    }


def main() -> int:
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if "--write" in sys.argv[1:]:
        VECTORS.write_text(text)
        return 0
    if VECTORS.read_text() != text:
        print(f"{VECTORS.name} is not what check_sealed_copy.py builds; run it with --write", file=sys.stderr)
        return 1
    print(f"{VECTORS.name}: {len(build()['cases'])} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
