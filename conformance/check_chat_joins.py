#!/usr/bin/env python3
"""The chat-join vectors encode, choose and settle as they claim.

`knst_chat_joins.json` fixes what every device of an account must agree on for
CONTENT_TYPE_CHAT_JOINS (130): how a `ChatJoins` payload reads (`decode` — bytes produced here by
`protoc` from the proto as it is now), which of two records of one account stands (`stands`), whom
each account went on with once a circle is cut (`went_on`), and what is held and answered after a
list came (`take`). A disagreement is silent: the chats are joined on one device and apart on the
other, or two devices answer each other for ever. `--write` regenerates the file.

A record is written [past, next or null, revision, continued_at_ms]; accounts are short names for
the ids in `accounts`, whose order is the order of the ids.

Decision: construct-docs decisions/joined-chats-reach-own-devices.md. Needs `protoc`.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROTO = ROOT / "core" / "envelope.proto"
VECTORS = Path(__file__).resolve().parent / "knst_chat_joins.json"
MESSAGE = "shared.proto.core.v1.ChatJoins"

ACCOUNTS = {
    "a": "14f28d31-0c4e-4b7a-9f3e-2a5d6c7b8e90",
    "b": "7d0a9b1c-3e2f-4a5b-8c6d-9e0f1a2b3c4d",
    "c": "a3f1c2d4-5b6e-4f70-8a91-b2c3d4e5f607",
    "d": "f4e2d3c5-6c7f-4081-9ba2-c3d4e5f60718",
}
T = 1_766_880_000_000


def raw(name: str) -> str:
    octets = bytes.fromhex(ACCOUNTS[name].replace("-", ""))
    return "".join(f"\\x{b:02x}" for b in octets)


def encode(records: list) -> str:
    text = ""
    for past, following, revision, at in records:
        text += f'joins {{ past_account: "{raw(past)}" '
        if following:
            text += f'next_account: "{raw(following)}" '
        text += f"revision: {revision} continued_at_ms: {at} }} "
    r = subprocess.run(["protoc", "-I", str(ROOT), f"--encode={MESSAGE}", str(PROTO)],
                       input=text.encode(), capture_output=True, check=True)
    return r.stdout.hex()


def stands(x: list, y: list) -> list:
    """Of two records of one account, the one that stands."""
    rank = lambda r: (-r[2], r[1] is not None, r[1] or "", r[3])
    return min(x, y, key=rank)


def merged(*lists: list) -> list:
    held = {}
    for record in (r for records in lists for r in records):
        past = record[0]
        held[past] = stands(held[past], record) if past in held else record
    return [held[past] for past in sorted(held)]


def went_on(records: list) -> dict:
    """Whom each account went on with: a circle is cut at its smallest past account."""
    following = {r[0]: r[1] for r in records if r[1]}
    cut = set()
    for start in following:
        seen, at = [], start
        while at in following and at not in seen:
            seen.append(at)
            at = following[at]
        if at == start and start == min(seen):
            cut.add(start)
    return {past: to for past, to in sorted(following.items()) if past not in cut}


def build() -> dict:
    decode = [
        {"name": "joined_and_separate", "records": [["a", "b", 1, T], ["c", None, 2, 0]]},
        {"name": "empty", "records": []},
    ]
    for case in decode:
        case["payload"] = encode(case["records"])

    pairs = [
        ("greater_revision", ["a", "b", 2, 1], ["a", "c", 1, 9]),
        ("greater_revision_joined_over_separate", ["a", None, 1, 0], ["a", "b", 2, 1]),
        ("equal_separate_over_joined", ["a", "b", 3, 1], ["a", None, 3, 0]),
        ("equal_smaller_next", ["a", "c", 1, 1], ["a", "b", 1, 9]),
        ("equal_but_the_date", ["a", "b", 1, 9], ["a", "b", 1, 1]),
        ("the_last_number_can_still_be_undone", ["a", "b", 4294967295, 1], ["a", None, 4294967295, 0]),
    ]
    lines = [
        ("a_line", [["a", "b", 1, 1], ["b", "c", 1, 1]]),
        ("two_into_one", [["a", "c", 1, 1], ["b", "c", 1, 1]]),
        ("separate", [["a", None, 2, 0], ["b", "c", 1, 1]]),
        ("a_circle_of_two", [["a", "b", 1, 1], ["b", "a", 1, 1]]),
        ("a_circle_of_three", [["b", "d", 1, 1], ["c", "b", 1, 1], ["d", "c", 1, 1]]),
        ("a_line_into_a_circle", [["a", "b", 1, 1], ["b", "c", 1, 1], ["c", "b", 1, 1]]),
    ]
    exchanges = [
        ("nothing_new", [["a", "b", 1, 1]], [["a", "b", 1, 1]]),
        ("both_empty", [], []),
        ("they_know_more", [], [["a", "b", 1, 1]]),
        ("they_know_less", [["a", "b", 1, 1]], []),
        ("theirs_is_older", [["a", None, 2, 0]], [["a", "b", 1, 1]]),
        ("each_knows_something", [["a", "b", 1, 1]], [["c", "d", 1, 1]]),
    ]
    take = []
    for name, held, received in exchanges:
        after = merged(held, received)
        take.append({"name": name, "held": held, "received": received, "after": after,
                     "answers": after != merged(received)})
    return {
        "_doc": ("CONTENT_TYPE_CHAT_JOINS (130). A record is [past, next or null, revision, "
                 "continued_at_ms] with names from `accounts`. decode: a ChatJoins payload and how it "
                 "reads. stands: of two records of one account, the one that stands. went_on: whom "
                 "each account went on with; in a circle the smallest past account counts as "
                 "separate. take: what is held after a list came, and whether the receiver answers "
                 "with its own. Checked by check_chat_joins.py. Decision: construct-docs "
                 "decisions/joined-chats-reach-own-devices.md."),
        "accounts": ACCOUNTS,
        "decode": decode,
        "stands": [{"name": n, "one": x, "other": y, "stands": stands(x, y)} for n, x, y in pairs],
        "went_on": [{"name": n, "records": r, "went_on": went_on(r)} for n, r in lines],
        "take": take,
    }


def main() -> int:
    built = build()
    if "--write" in sys.argv:
        VECTORS.write_text(json.dumps(built, ensure_ascii=False, indent=2) + "\n")
        print(f"wrote {VECTORS.name}")
    vectors = json.loads(VECTORS.read_text())
    errors = []
    for part in built:
        if part in ("decode", "stands", "went_on", "take"):
            recorded = {c["name"]: c for c in vectors.get(part, [])}
            for case in built[part]:
                if recorded.pop(case["name"], None) != case:
                    errors.append(f"{part} {case['name']}: not as the rule and the proto give it")
            errors += [f"{part} {name}: no such case" for name in recorded]
        elif vectors.get(part) != built[part]:
            errors.append(f"{part}: changed")
    if errors:
        for e in errors:
            print(f"  ✗ {e}", file=sys.stderr)
        return 1
    print("chat joins: vectors encode, choose and settle as recorded")
    return 0


if __name__ == "__main__":
    sys.exit(main())
