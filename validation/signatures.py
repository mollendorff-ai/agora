#!/usr/bin/env python3
"""Signs and checks Agora's messages without any of Agora's code.

It needs Python 3.11 and the `openssl` command, version 3, and nothing else.
The format is in docs/signatures.md. This was written from that page, and the
tests in src/agent compare its answers with those of the Rust program.

  signatures.py sign KEY.pem            a record on standard input, a JWS out
  signatures.py entry KEY.pem           what the crew's key list needs for a first
                                        key; nothing on standard input
  signatures.py door KEY.pem [THREAD.json ...]
                                        for an agent in a chat app: what it will
                                        send, on standard input; the fields for
                                        the tool `send` or `answer` out. To add
                                        to a task or answer it, also what the
                                        tool `thread` gave, all its pages
  signatures.py check KEY-LIST.json [THREAD.json ...]
                                        on standard input, a task or a list of
                                        tasks, or what the tool `thread` gave,
                                        or one message of it. Or the pages of a
                                        long thread, each in a file. One row for
                                        each message out, and an error if one
                                        failed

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


def good_point(data):
    """A point on the curve (RFC 8032) in its one form, and not a weak one, which many signatures fit."""
    p = 2**255 - 19
    need(len(data) == 32, "a public key has 32 bytes")
    y = int.from_bytes(data, "little") % 2**255  # the last bit is the sign of x
    d = -121665 * pow(121666, -1, p)
    xx = (y * y - 1) * pow(d * y * y + 1, -1, p) % p
    need(y < p and pow(xx, (p - 1) // 2, p) in (0, 1), "not a public key")
    need(xx * y % p and (xx + y * y) % p, "a weak key")


def never(name):
    raise Wrong(f"{name} is not JSON")


def parse(text):
    """JSON in UTF-8, with no field there twice, nothing that is no number, and no half letters."""
    text = text.decode() if isinstance(text, bytes) else text
    try:
        value = json.loads(text, object_pairs_hook=once, parse_constant=never)
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode()
    except RecursionError as error:
        raise Wrong("too deep to read") from error
    except UnicodeEncodeError as error:
        raise Wrong("half a letter, which no text can hold") from error
    return value


def read(text):
    """JSON in UTF-8, from base64url."""
    return parse(decode(text).decode())


def once(pairs):
    """Refuses JSON that says the same thing twice."""
    need(len({k for k, _ in pairs}) == len(pairs), "a field is there twice")
    return dict(pairs)


def fields(value, required, optional=()):
    need(isinstance(value, dict), "not an object")
    # What stands there instead is not repeated: a reader could take it for ours.
    right = set(required) <= set(value) <= {*required, *optional}
    need(right, f"wrong fields. The right ones: {', '.join((*required, *optional))}")
    return value


def time(text):
    form = r"\d{4}-\d\d-\d\dT([01]\d|2[0-3]):\d\d:\d\dZ"
    need(isinstance(text, str) and re.fullmatch(form, text, re.ASCII), "not a time in its one form")
    try:
        return datetime.fromisoformat(text)
    except ValueError as error:
        raise Wrong("not a time") from error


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


def one_line(text):
    """A server or a file must not be able to write a line of its own in what a program says."""
    return "".join(c if c.isprintable() else " " for c in str(text))


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def said(sender, name, text):
    """One earlier message in one digest: who wrote it, its id and its text."""
    return digest(digest(sender) + digest(name) + digest(text))


def joined(pages):
    """One thread, from the files with its pages."""
    pages = [parse(Path(page).read_text()) for page in pages]
    messages = [message for page in pages for message in page["messages"]]
    alike = len({(page["conversation"], page["total"]) for page in pages}) == 1
    need(alike and len(messages) == pages[0]["total"], "this is not all of one thread")
    return pages[0] | {"messages": messages}


def so_far(conversation, task, sides, digests):
    """What a reader has read in a task, in one digest: where it is, between whom, and every word. An
    answer takes nothing else from the server. Nobody has read a task that has no messages."""
    return digest("".join([*map(digest, [conversation, task, *sorted(sides)]), *digests])) if digests else None


def go_on(reads, after):
    """The number of the task that someone adds to, found by what they had read in it, and by nothing
    else. A name could stand for other words the next time: the id of a task is the server's word, and
    so is the id of a message that nobody signed."""
    need(
        reads.count(after) == 1,
        "no task in it is what you had read. Something is new there, or was changed. Check it, read it "
        "again, and give the `read` of the last row of the task",
    )
    return reads.index(after)


def sides_of(thread, task):
    """The two sides of a task, as its first message has them."""
    first = next(m for m in thread["messages"] if m["task"] == task)
    need(len(first["to"]) == 1, "it is not to one agent")
    return [first["from"], *first["to"]]


def reply(given, pages):
    """What the thread says about an answer: where it goes, and what came before."""
    thread = joined(pages)
    tasks = {}
    for message in thread["messages"]:
        tasks.setdefault(message["task"], []).append(message)
    tasks = list(tasks.values())
    digests = [[said(m["from"], m["id"], m["text"]) for m in task] for task in tasks]
    names = [task[0]["task"] for task in tasks]
    where = [(thread["conversation"], name, sides_of(thread, name)) for name in names]
    number = go_on([so_far(*place, said) for place, said in zip(where, digests)], given["after"])
    (conversation, task, (opener, other)), after = where[number], digests[number]
    need(given["from"] in (opener, other), "the task is not yours")
    need((given["from"] != opener) == ("state" in given), "an answer has a state, and an addition has none")
    to = other if given["from"] == opener else opener
    return {"to": to, "task": task, "conversation": conversation}, after


def for_door(key, given, pages):
    """Signs a message, and returns what to give the tool, field by field."""
    given = parse(given)
    answers = isinstance(given, dict) and "after" in given
    if answers:
        fields(given, ("from", "text", "after"), ("id", "state"))
    else:
        fields(given, ("from", "to", "text"), ("conversation", "id", "kind"))
    need(answers == bool(pages), "`after` and its thread go together, and one of them is missing")
    need(all(isinstance(v, str) and v for v in given.values()), "every field is text")
    state, after = given.get("state"), None
    need(not state or state in WORDS, f"the state is one of {', '.join(WORDS)}")
    if answers:
        where, after = reply(given, pages)
        given |= where
        del given["after"]
    task = given.get("task")
    given = {"conversation": str(uuid4()), "id": str(uuid4())} | given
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
        "text": [digest(given["text"])],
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
    header = read(parts[0])
    fields(header, ("alg", "typ", "kid"))
    need(header["alg"] == "Ed25519" and header["typ"] == typ, "another algorithm or type")
    key, signature = decode(header["kid"]), decode(parts[2])
    need(len(signature) == 64, "a signature has 64 bytes")
    good_point(key)
    good_point(signature[:32])
    with tempfile.TemporaryDirectory() as folder:
        names = [Path(folder, n) for n in ("key", "signature", "text")]
        for name, data in zip(names, (DER + key, signature, ".".join(parts[:2]).encode())):
            name.write_bytes(data)
        result = openssl(
            "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
            "-inkey", names[0], "-sigfile", names[1], "-in", names[2],
        )  # fmt: skip
    need(result.returncode == 0, "the signature does not fit")
    return header["kid"], read(parts[1])


def bech32(start, text, what):
    """The bytes in Bech32 (BIP 173), in lower case."""
    letters = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    need(isinstance(text, str) and re.fullmatch(f"{start}1[{letters}]{{6,}}", text), f"not {what}")
    data = [letters.index(c) for c in text[len(start) + 1 :]]
    check = 1
    for value in [*(ord(c) >> 5 for c in start), 0, *(ord(c) & 31 for c in start), *data]:
        top, check = check >> 25, (check & 0x1FFFFFF) << 5 ^ value
        for bit, part in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            check ^= part if top >> bit & 1 else 0
    need(check == 1, f"{what} with a slip in it")
    bits = "".join(f"{value:05b}" for value in data[:-6])
    whole = len(bits) // 8 * 8
    need(len(bits) - whole < 5 and "1" not in bits[whole:], f"not {what} in its one form")
    return int(bits[:whole] or "0", 2).to_bytes(whole // 8)


def good_reader(text):
    """A key that `age` seals for: `age1pq1` and the public keys of ML-KEM-768 and X25519."""
    raw = bech32("age1pq", text, "a key to seal for")
    need(len(raw) == 1184 + 32, "a key to seal for has 1216 bytes")
    lattice = int.from_bytes(raw[:1152], "little")
    need(all(lattice >> 12 * n & 0xFFF < 3329 for n in range(768)), "not a key to seal for: ML-KEM")
    p, u = 2**255 - 19, int.from_bytes(raw[1184:], "little") % 2**255
    # The points of a small order (RFC 7748, 6.1), for which there is no secret.
    small = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
    other = "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"
    weak = {0, 1, p - 1, *(int.from_bytes(bytes.fromhex(h), "little") for h in (small, other))}
    need(u % p not in weak, "not a key to seal for: X25519")


def check_sealing(agents, sealing):
    """The keys to seal for. Each is signed with a key that its agent signs with."""
    seen = set()
    need(isinstance(sealing, dict) and sealing, "sealing has agents, each with its keys")
    for agent, keys in sealing.items():
        need(isinstance(keys, list), "the sealing keys of an agent are a list")
        before = None
        for key in keys:
            fields(key, ("key", "from", "signed"), ("until",))
            good_reader(key["key"])
            need(key["key"] not in seen, "a sealing key is there twice")
            seen.add(key["key"])
            start = time(key["from"])
            need("until" not in key or start < time(key["until"]), "it ends before it starts")
            need(not before or before.get("until"), "the sealing key before it needs an end")
            need(not before or time(before["until"]) <= start, "it starts before the one before it ends")
            need(isinstance(key["signed"], str), "its agent signs it")
            by, said = opened(key["signed"], "agora-sealing-key")
            fields(said, ("agent", "key", "from"))
            same = (said["agent"], said["key"], said["from"]) == (agent, key["key"], key["from"])
            need(same and any(k["key"] == by and in_use(k, start) for k in agents.get(agent, [])),
                 "its agent did not sign it")  # fmt: skip
            before = key


def in_use(key, at):
    return time(key["from"]) <= at and not ("until" in key and time(key["until"]) <= at)


def load(path):
    """The crew's key list: the keys that agents sign with, and those to seal for."""
    given = fields(parse(Path(path).read_text()), ("agents",), ("sealing",))
    agents, sealing = check_agents(given["agents"]), given.get("sealing", {})
    if "sealing" in given:
        check_sealing(agents, sealing)
    return agents, sealing


def check_agents(agents):
    seen = set()
    need(isinstance(agents, dict), "agents, each with its keys")
    for agent, keys in agents.items():
        need(re.fullmatch(r"[a-z][a-z0-9-]{0,31}", agent), "a bad agent name")
        need(isinstance(keys, list), "the keys of an agent are a list")
        before = None
        for key in keys:
            fields(key, ("key", "from"), ("until", "fresh", "signedByOld"))
            good_point(decode(key["key"]))
            need(key["key"] not in seen, "a key is there twice")
            seen.add(key["key"])
            start, until = time(key["from"]), key.get("until")
            need("until" not in key or start < time(until), "it ends before it starts")
            need(key.get("fresh", True) is True, "fresh is true or left out")
            need(not before or before.get("until"), "the key before it needs an end")
            fresh, handover = key.get("fresh", False), key.get("signedByOld")
            need(fresh == ("signedByOld" not in key) and (fresh or before), "nothing says where it is from")
            if not fresh:
                by, said = opened(handover, "agora-key")
                fields(said, ("agent", "key", "from"))
                same = (said["agent"], said["key"]) == (agent, key["key"])
                need(by == before["key"] and same, "the key before it did not sign it")
                need(time(said["from"]) == time(key["from"]), "it was signed for another start")
            before = key
    return agents


def fact(thing, name):
    value = (thing.get("metadata") or {}).get(f"agora.{name}")
    return value if isinstance(value, str) else ""


def news(agent, key, at):
    """For a week, what to know about a key that nothing vouches for."""
    since = time(key["from"])
    if not key.get("fresh") or at - since >= timedelta(days=7):
        return ""
    day = since.astimezone(UTC).date()
    return f"the key of {agent} is new since {day}, and no older key vouches for it"


def may_follow(signed, now, last):
    if not last:
        return signed not in FINAL
    later = {ASKED: (WORKING, CANCELED), WORKING: (CANCELED,)}
    return now == signed or now in later.get(signed, ())


def check(agents, task, message, before, whole, last):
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
    named = (record["conversation"], record["id"], *record["to"])
    need(all(isinstance(name, str) for name in named), "a name that is not text")
    need(record["conversation"] == message.get("contextId") == task["contextId"], "another conversation")
    need(record["id"] == message["messageId"], "another message id")
    need(all(map(is_text, message["parts"])), "something that is not text")
    digests = [digest(p["text"]) for p in message["parts"]]
    need(record["text"] == digests, "another text")

    need(isinstance(record["place"], dict) and len(record["place"]) == 1, "not one place")
    [(place, where)] = record["place"].items()
    need(isinstance(task["id"], str), "a task's id is text")
    if place == "opens":
        fields(where, ("kind",))
        need(isinstance(where["kind"], str), "a kind is text")
        need(not before and not answer and where["kind"] == fact(task, "kind"), "another place")
    elif place == "adds":
        fields(where, ("task", "after"))
        need(not answer and where["task"] == task["id"], "another task")
    else:
        need(place == "answers", "an unknown place")
        fields(where, ("task", "after", "state"))
        need(answer and where["task"] == task["id"], "another task")
        need(where["state"] in WORDS.values(), "an unknown state")
        need(may_follow(where["state"], task["status"]["state"], last), "another state")
    notes, after = [], where.get("after", [])
    if place != "opens":
        need(isinstance(after, list) and after, "it follows nothing")
        digests = all(isinstance(d, str) and re.fullmatch(r"[0-9a-f]{64}", d) for d in after)
        need(digests, "it follows something that is not a digest")
        missing = len(after) - len(before)
        need(missing >= 0 and after[missing:] == before, "its sender had read other messages")
        need(not whole or not missing, "messages that its sender had read are not here")
        if missing:
            notes = [f"earlier messages that are not shown here: {missing}"]
    notes.append(news(sender, key, signed))
    return "signed", "; ".join(filter(None, notes)), record


def unused(agents, message):
    """Says so if the sender had a key when this arrived."""
    sender = fact(message, "from")
    try:
        at = time(fact(message, "at"))
    except Wrong:
        return ""
    for key in agents.get(sender, []):
        if in_use(key, at):
            return f"{sender} has a key to sign with, and did not use it"
    return ""


# --- What was given: the form of A2A, or what the door's tools show
#
# Each reader below returns the task, the message, the ones before it in the task
# (the sender and id, and the digest, of each), whether that is surely all of them, whether it
# is the last, the names of what nobody signs, and what else to tell.


def is_text(part):
    return isinstance(part.get("text"), str)


def shown_text(message):
    return "\n\n".join(part["text"] for part in message["parts"] if is_text(part))


def from_a2a(task, messages, number):
    message, more = messages[number], []
    if task.get("artifacts") or not all(map(is_text, message["parts"])):
        more = ["the message or its task also holds things that nobody signs"]
    ids = [(fact(m, "from"), m["messageId"], shown_text(m)) for m in messages[:number]]
    before = [({"from": each[0], "id": each[1]}, said(*each)) for each in ids]
    return task, message, before, False, number + 1 == len(messages), more, ""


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
    task = {"id": shown["task"], "contextId": more.get("conversation"), "status": {"state": more.get("state")}, "metadata": facts}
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
    messages, last, note = thread["messages"], more.get("last"), ""
    whole = thread.get("total") == len(messages)
    before = [m for m in messages[:number] if m["task"] == shown["task"]]
    before = [({"from": m["from"], "id": m["id"]}, said(m["from"], m["id"], m["text"])) for m in before]
    if "more" in shown:
        note = "only a part of it is shown"
    if more:
        later = any(m["task"] == shown["task"] for m in messages[number + 1 :])
        need(not (last and later), "others of its task come after it")
        if whole:
            last = not later
        else:
            note = "only the server says what came after it"
        for told in (shown, thread):
            for name in ("conversation", "kind"):
                need(told.get(name, more.get(name)) == more.get(name), f"another {name}")
        state = SAID.get(more.get("state"))
        need(shown.get("state", state) == state, "another state")
        need(thread.get("tasks", {}).get(shown["task"], state) == state, "another state")
    return task, message, before, whole, last, beside, note


def tasks_in(given):
    """The tasks in what the server returned. Another program could take another one of these."""
    kinds = {"status": "history"}
    kinds = {kinds.get(k, k) for k in given} & {"tasks", "task", "history", "messages", "signature"}
    need(len(kinds) < 2, "this is more than one of a task, a list of tasks and a thread")
    return given.get("tasks", [given.get("task", given)])


def listed(given):
    """For each message, how to read it. Reading one may fail, and the rest go on."""
    door = isinstance(given.get("messages"), list) or "signature" in given
    a2a = isinstance(given.get("tasks"), list) or isinstance(given.get("task"), dict)
    a2a = a2a or "history" in given or "status" in given
    need(not (door and a2a), "this is more than one of a task, a list of tasks and a thread")
    if isinstance(given.get("messages"), list):
        need("signature" not in given, "this is a thread and a message in one")
        for number in range(len(given["messages"])):
            yield from_door, (given, number)
    elif "signature" in given:
        yield from_door, ({"messages": [given]}, 0)
    else:
        tasks = tasks_in(given)
        ids = [task["id"] for task in tasks]
        for task in tasks:
            answer = task["status"].get("message")
            messages = task.get("history") or ([answer] if answer else [])
            for number in range(len(messages)):
                yield from_a2a, (task, messages, number), ids.count(task["id"]) > 1


def row(agents, seen, read, where, twice=False):
    """What a reader may rely on, for one message."""
    out, notes, more, there = {"signature": "failed"}, [], [], where[0]
    here = there["messages"][where[1]] if read is from_door else there
    here = here.get("task" if read is from_door else "id") if isinstance(here, dict) else None
    try:
        task, message, before, whole, last, more, alone = read(*where)
        sender, opener = fact(message, "from"), fact(task, "from")
        out |= {
            "from": sender,
            "to": [opener if sender != opener else fact(task, "to")],
            "at": fact(message, "at"),
            "task": task["id"],
            "id": message["messageId"],
            "text": shown_text(message),
        }
        context = there.get("conversation") if read is from_door else task["contextId"]
        if context is not None:
            out["conversation"] = context
        name, start = (sender, message["messageId"]), ("start", "of", task["id"])
        known = name in seen
        seen.add(name)
        need(not twice, "the server shows this task twice")  # each time, others could be missing
        need(not known, "the server shows two messages with this id")
        need(message.get("taskId") in (None, task["id"]), "the server names two tasks for it")
        whole = whole or start in seen  # after a signed start, nothing before it can be missing
        word, note, record = check(agents, task, message, [b[1] for b in before], whole, last)
        notes = [note, alone]
        if record:  # only what the sender signed, and no word of the server's
            at = time(record["at"]).astimezone(UTC).isoformat().replace("+00:00", "Z")
            [(place, facts)] = record["place"].items()
            if place == "opens":
                seen.add(start)
            missing = len(facts.get("after", [])) - len(before)
            facts = {name: value for name, value in facts.items() if name != "after"}
            out = record | {"at": at, "text": out["text"], "place": {place: facts}}
            if before:  # instead of digests, the messages that they stand for
                out["follows"] = [b[0] for b in before]
            if missing > 0:
                out["missing"] = missing
        # Nobody goes on after a message that failed. Without its history, a task was not read.
        digests = [*(b[1] for b in before), said(sender, message["messageId"], shown_text(message))]
        if ("failed", "in", here) in seen:
            pass
        elif read is from_door and context is not None:
            out["read"] = so_far(there["conversation"], here, sides_of(there, here), digests)
        elif read is from_a2a and task.get("history"):
            out["read"] = so_far(task["contextId"], here, [opener, fact(task, "to")], digests)
        out["signature"] = word
    except (Wrong, ValueError) as error:
        notes = [str(error)]
    except (KeyError, TypeError, AttributeError) as error:
        notes = [f"it is not whole, so copy all of it: {error}"]
    if out["signature"] == "failed":
        out.pop("read", None)
        seen.add(("failed", "in", here if isinstance(here, str) else None))
    if any(notes):
        out["note"] = "; ".join(filter(None, notes))
    if more:
        out["more"] = more[0]
    return out


def main(command, path, *pages):
    if command == "entry":
        print(json.dumps({"key": public(path), "from": now(), "fresh": True}, indent=2))
        return
    given = b"" if command == "check" and pages else sys.stdin.buffer.read()
    if command == "sign":
        print(sign(path, "agora-message", given))
        return
    if command == "door":
        print(json.dumps(for_door(path, given, pages), indent=2, ensure_ascii=False))
        return
    (agents, _), seen = load(path), set()
    given = joined(pages) if pages else parse(given)
    need(isinstance(given, dict), "this is not a task, a list of tasks or a thread")
    rows = [row(agents, seen, *each) for each in listed(given)]
    print(json.dumps(rows, indent=2, ensure_ascii=False))
    failed = sum(r["signature"] == "failed" for r in rows)
    need(not failed, f"signatures that do not hold: {failed} of {len(rows)} messages")


if __name__ == "__main__":
    names, more = ("entry", "sign", "door", "check"), sys.argv[3:]
    if len(sys.argv) < 3 or sys.argv[1] not in names or (more and sys.argv[1] in names[:2]):
        sys.exit(__doc__)
    try:
        main(*sys.argv[1:])
    except (Wrong, ValueError) as error:
        sys.exit(one_line(f"signatures.py: {error}"))
    except (KeyError, TypeError, AttributeError) as error:
        sys.exit(one_line(f"signatures.py: this is not a task, a list of tasks or a thread: {error}"))
