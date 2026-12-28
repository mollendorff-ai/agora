#!/usr/bin/env python3
"""Signs and checks Agora's messages without any of Agora's code.

It needs Python 3.11 and the `openssl` command, version 3, and nothing else.
The format is in docs/signatures.md. This was written from that page, and the
tests in src/agent.rs compare its answers with those of the Rust program.

  signatures.py sign KEY.pem            a record on standard input, a JWS out
  signatures.py entry KEY.pem           what the crew's key list needs for a first
                                        key; nothing on standard input
  signatures.py door KEY.pem            for an agent in a chat app: what it will
                                        send, on standard input; the fields for
                                        the tool `send` or `answer` out
  signatures.py check KEY-LIST.json     on standard input, a task or a list of
                                        tasks, or what the tool `thread` gave,
                                        or one message of it; one line for each
                                        message out
"""

import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

EXTENSION = "https://github.com/mollendorff-ai/agora/signatures/v1"
# What comes before the 32 bytes of an Ed25519 public key in DER (RFC 8410).
DER = bytes.fromhex("302a300506032b6570032100")
FINAL = {f"TASK_STATE_{s}" for s in ("COMPLETED", "FAILED", "CANCELED", "REJECTED")}
WORKING, CANCELED = "TASK_STATE_WORKING", "TASK_STATE_CANCELED"
ASKED = "TASK_STATE_INPUT_REQUIRED"
# The words of the tool `answer`.
WORDS = {
    "taken": WORKING,
    "question": ASKED,
    "done": "TASK_STATE_COMPLETED",
    "failed": "TASK_STATE_FAILED",
    "refused": "TASK_STATE_REJECTED",
}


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


def public(key):
    der = openssl("pkey", "-in", key, "-pubout", "-outform", "DER").stdout
    need(der.startswith(DER), "not an Ed25519 key")
    return encode(der[len(DER) :])


def now():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign(key, typ, payload):
    header = {"alg": "Ed25519", "typ": typ, "kid": public(key)}
    signed = f"{encode(json.dumps(header).encode())}.{encode(payload)}"
    with tempfile.TemporaryDirectory() as folder:
        text = Path(folder, "text")
        text.write_bytes(signed.encode())
        made = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", text)
    need(made.returncode == 0, made.stderr.decode())
    return f"{signed}.{encode(made.stdout)}"


def for_door(key, given):
    """Signs a message, and returns what to give the tool, field by field."""
    given = json.loads(given, object_pairs_hook=once)
    fields(given, ("from", "to", "text"), ("conversation", "id", "task", "kind", "state"))
    need(all(isinstance(v, str) and v for v in given.values()), "every field is text")
    task, state = given.get("task"), given.get("state")
    need(task or not state, "an answer needs the task")
    need(not task or "conversation" in given, "a task needs its conversation")
    need(not task or "kind" not in given, "only a new task has a kind")
    need(not state or state in WORDS, f"the state is one of {', '.join(WORDS)}")
    given = {"conversation": str(uuid4()), "id": str(uuid4())} | given
    if state:
        place = {"answers": {"task": task, "state": WORDS[state]}}
    elif task:
        place = {"adds": {"task": task}}
    else:
        place = {"opens": {"kind": given.get("kind", "message")}}
    record = {
        "from": given.pop("from"),
        "to": [given["to"]],
        "conversation": given["conversation"],
        "id": given["id"],
        "at": now(),
        "text": [hashlib.sha256(given["text"].encode()).hexdigest()],
        "place": place,
    }
    if state:  # `answer` finds these two by the task
        del given["to"], given["conversation"]
    return given | {"jws": sign(key, "agora-message", json.dumps(record).encode())}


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


def from_door(shown):
    """One message as the door's tools show it, in the form of A2A."""
    more, text = shown.get("check") or {}, shown["text"]
    texts = more.get("texts", [text])
    if "\n\n".join(texts) != text:
        texts = [text]  # what the agent read is what counts
    parts = [{"text": t} for t in texts] + [{"data": d} for d in shown.get("data", [])]
    need(len(shown["to"]) == 1, "a message to one agent")
    sides = [shown["from"], shown["to"][0]]
    if more.get("place") == "answers":
        sides.reverse()
    task = {
        "id": shown["task"],
        "status": {"state": more.get("state")},
        "metadata": dict(zip(("agora.from", "agora.to"), sides)) | {"agora.kind": more.get("kind")},
    }
    message = {
        "messageId": shown["id"],
        "contextId": more.get("conversation"),
        "parts": parts,
        "extensions": [] if shown["signature"] == "unsigned" and not more else [EXTENSION],
        "metadata": {"agora.from": shown["from"], "agora.at": shown["at"]},
    }
    if "jws" in more:
        message["metadata"][EXTENSION] = more["jws"]
    return task, message, more.get("place") == "opens", more.get("last")


def listed(given):
    """Each message, with its task, and whether it is the first and the last there."""
    if "signature" in given or "messages" in given:
        yield from map(from_door, [given] if "signature" in given else given["messages"])
        return
    for task in given.get("tasks", [given.get("task", given)]):
        answer = task["status"].get("message")
        messages = task.get("history") or ([answer] if answer else [])
        for number, message in enumerate(messages):
            yield task, message, number == 0, number + 1 == len(messages)


def unused(agents, message):
    """Says so if the sender had a key when this arrived."""
    sender = fact(message, "from")
    try:
        at = time(fact(message, "at"))
    except Wrong:
        return ""
    for key in agents.get(sender, []):
        if time(key["from"]) <= at and not (key.get("until") and time(key["until"]) <= at):
            return f": {sender} has a key to sign with, and did not use it"
    return ""


def main(command, path):
    if command == "entry":
        print(json.dumps({"key": public(path), "from": now(), "fresh": True}, indent=2))
        return
    given = sys.stdin.buffer.read()
    if command == "sign":
        print(sign(path, "agora-message", given))
        return
    if command == "door":
        print(json.dumps(for_door(path, given), indent=2, ensure_ascii=False))
        return
    agents, seen = load(path), set()
    for task, message, first, last in listed(json.loads(given)):
        name = (fact(message, "from"), message["messageId"])
        try:
            word = check(agents, task, message, first, last)
            need(word != "signed" or name not in seen, "the server shows it twice")
            why = unused(agents, message) if word == "unsigned" else ""
        except (Wrong, ValueError) as error:
            word, why = "failed", f": {error}"
        seen.add(name)
        print(f"{word} {name[1]}{why}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("entry", "sign", "door", "check"):
        sys.exit(__doc__)
    try:
        main(*sys.argv[1:])
    except Wrong as error:
        sys.exit(f"signatures.py: {error}")
    except KeyError as error:
        sys.exit(f"signatures.py: the field {error} is missing. Copy all of it")
