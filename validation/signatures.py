#!/usr/bin/env python3
"""Signs and checks Agora's messages without any of Agora's code.

It needs Python 3.11 and the `openssl` command, version 3, and nothing else.
The format is in docs/signatures.md. This was written from that page, and the
tests in src/agent.rs compare its answers with those of the Rust program.

  signatures.py sign KEY.pem            a record on standard input, a JWS out
  signatures.py check KEY-LIST.json     a task, or a list of tasks, on standard
                                        input; one line for each message out
"""

import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

EXTENSION = "https://github.com/mollendorff-ai/agora/signatures/v1"
# What comes before the 32 bytes of an Ed25519 public key in DER (RFC 8410).
DER = bytes.fromhex("302a300506032b6570032100")
FINAL = {f"TASK_STATE_{s}" for s in ("COMPLETED", "FAILED", "CANCELED", "REJECTED")}
WORKING, CANCELED = "TASK_STATE_WORKING", "TASK_STATE_CANCELED"
ASKED = "TASK_STATE_INPUT_REQUIRED"


class Wrong(Exception):
    """A signature or a key list that does not hold, and why."""


def need(true, why):
    if not true:
        raise Wrong(why)


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decode(text):
    need(isinstance(text, str) and re.fullmatch(r"[A-Za-z0-9_-]*", text), "not base64url")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError as error:
        raise Wrong("not base64url") from error
    need(encode(data) == text, "not base64url in its one right form")
    return data


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], capture_output=True, check=False)


def once(pairs):
    """Refuses JSON that says the same thing twice."""
    need(len({k for k, _ in pairs}) == len(pairs), "a field is there twice")
    return dict(pairs)


def fields(value, required, optional=()):
    need(isinstance(value, dict), "not an object")
    need(set(required) <= set(value) <= {*required, *optional}, f"wrong fields: {sorted(value)}")
    return value


def time(text):
    need(isinstance(text, str), "not a time")
    try:
        at = datetime.fromisoformat(text)
    except ValueError as error:
        raise Wrong("not a time") from error
    need(at.tzinfo, "a time without a zone")
    return at


# --- Signing


def sign(key, typ, payload):
    public = openssl("pkey", "-in", key, "-pubout", "-outform", "DER").stdout
    need(public.startswith(DER), "not an Ed25519 key")
    header = {"alg": "Ed25519", "typ": typ, "kid": encode(public[len(DER) :])}
    signed = f"{encode(json.dumps(header).encode())}.{encode(payload)}"
    with tempfile.TemporaryDirectory() as folder:
        text = Path(folder, "text")
        text.write_bytes(signed.encode())
        made = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", text)
    need(made.returncode == 0, made.stderr.decode())
    return f"{signed}.{encode(made.stdout)}"


# --- Checking


def opened(jws, typ):
    """The key that made this signature, and what it signs."""
    parts = jws.split(".")
    need(len(parts) == 3, "not a JWS")
    header = json.loads(decode(parts[0]), object_pairs_hook=once)
    fields(header, ("alg", "typ", "kid"))
    need(header["alg"] == "Ed25519" and header["typ"] == typ, "another algorithm or type")
    key, signature = decode(header["kid"]), decode(parts[2])
    need(len(key) == 32 and len(signature) == 64, "a key or signature of the wrong size")
    with tempfile.TemporaryDirectory() as folder:
        names = [Path(folder, n) for n in ("key", "signature", "text")]
        for name, data in zip(names, (DER + key, signature, ".".join(parts[:2]).encode())):
            name.write_bytes(data)
        result = openssl(
            "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
            "-inkey", names[0], "-sigfile", names[1], "-in", names[2],
        )  # fmt: skip
    need(result.returncode == 0, "the signature does not fit")
    return header["kid"], json.loads(decode(parts[1]), object_pairs_hook=once)


def load(path):
    agents = json.loads(Path(path).read_text(), object_pairs_hook=once)
    agents = fields(agents, ("agents",))["agents"]
    seen = set()
    for agent, keys in agents.items():
        before = None
        for key in keys:
            fields(key, ("key", "from"), ("until", "fresh", "signedByOld"))
            need(len(decode(key["key"])) == 32 and key["key"] not in seen, "a bad or repeated key")
            seen.add(key["key"])
            until = key.get("until")
            need(not until or time(key["from"]) < time(until), "it ends before it starts")
            need(not before or before.get("until"), "the key before it needs an end")
            fresh, handover = key.get("fresh", False), key.get("signedByOld")
            need(fresh != bool(handover) and (fresh or before), "nothing says where it is from")
            if handover:
                by, said = opened(handover, "agora-key")
                fields(said, ("agent", "key", "from"))
                same = (said["agent"], said["key"]) == (agent, key["key"])
                need(by == before["key"] and same, "the key before it did not sign it")
                need(time(said["from"]) == time(key["from"]), "it was signed for another start")
            before = key
    return agents


def fact(thing, name):
    return (thing.get("metadata") or {}).get(f"agora.{name}", "")


def may_follow(signed, now, last):
    if not last:
        return signed not in FINAL
    later = {ASKED: (WORKING, CANCELED), WORKING: (CANCELED,)}
    return now == signed or now in later.get(signed, ())


def check(agents, task, message, first, last):
    """The word for one message."""
    jws = (message.get("metadata") or {}).get(EXTENSION)
    if jws is None and EXTENSION not in (message.get("extensions") or []):
        return "unsigned"
    need(isinstance(jws, str), "no signature where there should be one")
    kid, record = opened(jws, "agora-message")
    fields(record, ("from", "to", "conversation", "id", "at", "text", "place"))
    sender, opener, receiver = fact(message, "from"), fact(task, "from"), fact(task, "to")
    answer = sender != opener

    signed, arrived = time(record["at"]), time(fact(message, "at"))
    key = next((k for k in agents.get(sender, []) if k["key"] == kid), None)
    need(key, "the key list has no such key for the sender")
    until = key.get("until")
    need(time(key["from"]) <= signed, "the key was not in use yet")
    need(not until or signed < time(until), "the key was not in use any more")
    need(abs(signed - arrived) <= timedelta(hours=1), "signed at another time")

    need(record["from"] == sender, "another sender")
    need(record["to"] == [opener if answer else receiver], "another receiver")
    need(record["conversation"] == message.get("contextId"), "another conversation")
    need(record["id"] == message["messageId"], "another message id")
    need(all("text" in part for part in message["parts"]), "something that is not text")
    digests = [hashlib.sha256(p["text"].encode()).hexdigest() for p in message["parts"]]
    need(record["text"] == digests, "another text")

    need(isinstance(record["place"], dict) and len(record["place"]) == 1, "not one place")
    [(place, where)] = record["place"].items()
    if place == "opens":
        fields(where, ("kind",))
        need(first and not answer and where["kind"] == fact(task, "kind"), "another place")
    elif place == "adds":
        fields(where, ("task",))
        need(not answer and where["task"] == task["id"], "another task")
    else:
        need(place == "answers", "an unknown place")
        fields(where, ("task", "state"))
        need(answer and where["task"] == task["id"], "another task")
        need(may_follow(where["state"], task["status"]["state"], last), "another state")
    return "signed"


def main(command, path):
    given = sys.stdin.buffer.read()
    if command == "sign":
        print(sign(path, "agora-message", given))
        return
    agents, given, seen = load(path), json.loads(given), set()
    for task in given.get("tasks", [given.get("task", given)]):
        answer = task["status"].get("message")
        messages = task.get("history") or ([answer] if answer else [])
        for number, message in enumerate(messages):
            name = (fact(message, "from"), message["messageId"])
            why = ""
            try:
                word = check(agents, task, message, number == 0, number + 1 == len(messages))
                need(word != "signed" or name not in seen, "the server shows it twice")
            except (Wrong, ValueError) as error:
                word, why = "failed", f": {error}"
            seen.add(name)
            print(f"{word} {name[1]}{why}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("sign", "check"):
        sys.exit(__doc__)
    main(*sys.argv[1:])
