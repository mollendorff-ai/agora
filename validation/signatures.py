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
                                        or one message of it; one row for each
                                        message out, and an error if one failed

Read what `check` prints, and not what it was given. Only that was checked.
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
# The words that the door shows.
SAID = {state: word for word, state in WORDS.items()}
SAID |= {CANCELED: "canceled", "TASK_STATE_SUBMITTED": "waiting"}
# What the door may show of a message. Anything else is not signed.
SHOWN = {"from", "to", "at", "task", "id", "signature", "text", "check", "door"}
SHOWN |= {"conversation", "kind", "state", "messages", "more"}  # these are in `inbox` only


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
    need(at.tzinfo and text.isascii(), "a time without a zone, or with odd letters")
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
    fields(given, ("from", "to", "text"), ("conversation", "id", "task", "after", "kind", "state"))
    need(all(isinstance(v, str) and v for v in given.values()), "every field is text")
    task, state = given.get("task"), given.get("state")
    need(task or not state, "an answer needs the task")
    need(not task or "conversation" in given, "a task needs its conversation")
    need(bool(task) == ("after" in given), "`after` goes with a task: the id of its newest message")
    need(not task or "kind" not in given, "only a new task has a kind")
    need(not state or state in WORDS, f"the state is one of {', '.join(WORDS)}")
    given = {"conversation": str(uuid4()), "id": str(uuid4())} | given
    after = given.pop("after", None)
    if state:
        place = {"answers": {"task": task, "after": after, "state": WORDS[state]}}
    elif task:
        place = {"adds": {"task": task, "after": after}}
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


def check(agents, task, message, first, before, last):
    """The word for one message, what to know about its key, and what was signed."""
    data = message.get("metadata") or {}
    if EXTENSION not in data and EXTENSION not in (message.get("extensions") or []):
        return "unsigned", unused(agents, message), None
    jws = data.get(EXTENSION)
    need(isinstance(jws, str), "no signature where there should be one")
    kid, record = opened(jws, "agora-message")
    fields(record, ("from", "to", "conversation", "id", "at", "text", "place"))
    sender, opener, receiver = fact(message, "from"), fact(task, "from"), fact(task, "to")
    answer = sender != opener

    signed, arrived = time(record["at"]), time(fact(message, "at"))
    key = next((k for k in agents.get(sender, []) if k["key"] == kid), None)
    need(key, "the key list has no such key for the sender")
    since, until = time(key["from"]), key.get("until")
    need(since <= signed, "the key was not in use yet")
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
        fields(where, ("task", "after"))
        need(not answer and where["task"] == task["id"], "another task")
    else:
        need(place == "answers", "an unknown place")
        fields(where, ("task", "after", "state"))
        need(answer and where["task"] == task["id"], "another task")
        need(may_follow(where["state"], task["status"]["state"], last), "another state")
    need(before is None or where.get("after") == before, "another message before it")
    note = ""
    if key.get("fresh") and signed - since < timedelta(days=7):
        day = since.astimezone(UTC).date()
        note = f"the key of {sender} is new since {day}, and no older key vouches for it"
    return "signed", note, record


def unused(agents, message):
    """Says so if the sender had a key when this arrived."""
    sender = fact(message, "from")
    try:
        at = time(fact(message, "at"))
    except Wrong:
        return ""
    for key in agents.get(sender, []):
        if time(key["from"]) <= at and not (key.get("until") and time(key["until"]) <= at):
            return f"{sender} has a key to sign with, and did not use it"
    return ""


# --- What was given: the form of A2A, or what the door's tools show
#
# Each reader below returns the task, the message, whether it is the first of its
# task, the id of the one before it, whether it is the last, the names of what
# nobody signs, and what else to tell.


def from_a2a(task, messages, number):
    message, more = messages[number], []
    if task.get("artifacts") or not all("text" in p for p in message["parts"]):
        more = ["the message or its task also holds things that nobody signs"]
    before, last = messages[number - 1]["messageId"] if number else None, len(messages) - 1
    return task, message, number == 0, before, number == last, more, ""


def from_door(thread, number):
    shown = thread["messages"][number]
    more, text = shown.get("check") or {}, shown["text"]
    texts = more.get("texts", [text])
    if "\n\n".join(texts) != text:
        texts = [text]  # what is shown is what counts
    parts = [{"text": t} for t in texts] + [{"data": d} for d in shown.get("data", [])]
    need(isinstance(shown["to"], list) and len(shown["to"]) == 1, "it is not to one agent")
    sides = [shown["from"], shown["to"][0]]
    if more.get("place") == "answers":
        sides.reverse()
    facts = {"agora.from": sides[0], "agora.to": sides[1], "agora.kind": more.get("kind")}
    task = {"id": shown["task"], "status": {"state": more.get("state")}, "metadata": facts}
    message = {
        "messageId": shown["id"],
        "contextId": more.get("conversation"),
        "parts": parts,
        "extensions": [] if shown["signature"] == "unsigned" and not more else [EXTENSION],
        "metadata": {"agora.from": shown["from"], "agora.at": shown["at"]},
    }
    if "jws" in more:
        message["metadata"][EXTENSION] = more["jws"]
    beside = sorted(set(shown) - SHOWN)
    beside = [f"nobody signs this: {', '.join(beside)}"] if beside else []
    cut = shown["signature"] != "unsigned" and "more" in shown
    need(not cut, "only a part of it is shown: read it with `thread`")
    first, last, note = more.get("place") == "opens", more.get("last"), ""
    before = [m["id"] for m in thread["messages"][:number] if m["task"] == shown["task"]]
    if "more" in shown:
        note = "only a part of it is shown"
    if more:
        first, last, note = position(thread, number, first, last)
        for said in (shown, thread):
            for name in ("conversation", "kind"):
                need(said.get(name, more.get(name)) == more.get(name), f"another {name}")
        state = SAID.get(more.get("state"))
        need(shown.get("state", state) == state, "another state")
        need(thread.get("tasks", {}).get(shown["task"], state) == state, "another state")
    return task, message, first, before[-1] if before else None, last, beside, note


def position(thread, number, first, last):
    """Where a message stands in its task, as far as the thread shows it."""
    tasks = [m["task"] for m in thread["messages"]]
    here, whole = tasks[number], thread.get("total") == len(tasks)
    before, after = here in tasks[:number], here in tasks[number + 1 :]
    need(not (last and after), "others of its task come after it")
    if not whole:
        return first, last, "only the server says what came before and after it"
    need(first or before, "the start of its task is missing")
    return first, not after, ""


def listed(given):
    """For each message, how to read it. Reading one may fail, and the rest go on."""
    if isinstance(given.get("messages"), list):
        need("signature" not in given, "this is a thread and a message in one")
        for number in range(len(given["messages"])):
            yield from_door, (given, number)
    elif "signature" in given:
        yield from_door, ({"messages": [given]}, 0)
    else:
        for task in given.get("tasks", [given.get("task", given)]):
            answer = task["status"].get("message")
            messages = task.get("history") or ([answer] if answer else [])
            for number in range(len(messages)):
                yield from_a2a, (task, messages, number)


def row(agents, seen, read, where):
    """What a reader may rely on, for one message."""
    out, notes, more = {"signature": "failed"}, [], []
    try:
        task, message, first, before, last, more, alone = read(*where)
        sender, opener = fact(message, "from"), fact(task, "from")
        texts = [part["text"] for part in message["parts"] if "text" in part]
        out |= {
            "from": sender,
            "to": [opener if sender != opener else fact(task, "to")],
            "at": fact(message, "at"),
            "task": task["id"],
            "id": message["messageId"],
            "text": "\n\n".join(texts),
        }
        name = (sender, message["messageId"])
        twice = name in seen
        seen.add(name)
        word, note, record = check(agents, task, message, first, before, last)
        need(word != "signed" or not twice, "the server shows it twice")
        notes = [note, alone]
        if record:  # only what the sender signed, and no word of the server's
            at = time(record["at"]).astimezone(UTC).isoformat().replace("+00:00", "Z")
            out = record | {"at": at, "text": out["text"]}
            if before is None and "opens" not in record["place"] and not alone:
                notes.append("the message before it is not shown")
        out["signature"] = word
    except (Wrong, ValueError) as error:
        notes = [str(error)]
    except (KeyError, TypeError, AttributeError) as error:
        notes = [f"it is not whole, so copy all of it: {error}"]
    if any(notes):
        out["note"] = "; ".join(filter(None, notes))
    if more:
        out["more"] = more[0]
    return out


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
    given = json.loads(given, object_pairs_hook=once)
    need(isinstance(given, dict), "this is not a task, a list of tasks or a thread")
    rows = [row(agents, seen, *each) for each in listed(given)]
    print(json.dumps(rows, indent=2, ensure_ascii=False))
    failed = sum(r["signature"] == "failed" for r in rows)
    need(not failed, f"signatures that do not hold: {failed} of {len(rows)} messages")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("entry", "sign", "door", "check"):
        sys.exit(__doc__)
    try:
        main(*sys.argv[1:])
    except (Wrong, ValueError) as error:
        sys.exit(f"signatures.py: {error}")
    except (KeyError, TypeError, AttributeError) as error:
        sys.exit(f"signatures.py: this is not a task, a list of tasks or a thread: {error}")
