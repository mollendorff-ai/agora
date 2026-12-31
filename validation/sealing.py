#!/usr/bin/env python3
"""Seals and opens Agora's sealed messages without any of Agora's code.

It needs what signatures.py needs, with signatures.py beside it, and the `age`
command, 1.3 or later: https://github.com/FiloSottile/age. The seal is made by
`age`, and never here. The format is in docs/sealed.md. This was written from
that page, and the tests in src/agent compare its answers with those of the Rust
program.

  sealing.py entry SEAL-KEY KEY.pem NAME  what the crew's key list needs for a key
                                        that `age-keygen -pq -o SEAL-KEY` made
  sealing.py seal SEAL-KEY KEY.pem KEY-LIST.json [CONVERSATION.json]
                                        on standard input, what you will send; the
                                        body of the request out. To continue a
                                        sealed conversation, also all of it, as
                                        the server gave it
  sealing.py open SEAL-KEY KEY-LIST.json  on standard input, a whole conversation;
                                        one row for each message out, and an error
                                        if one failed

Read what `open` prints, and not what it was given. Only that was checked.
"""

import base64
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import signatures as signed
from signatures import Wrong, digest, fields, need

BEGIN, END = "-----BEGIN AGE ENCRYPTED FILE-----", "-----END AGE ENCRYPTED FILE-----"
READER = b"mlkem768x25519"
WHO = (
    "Only its members can open this conversation. There is no recovery key, for anyone, not even "
    "after something serious. This holds as long as the members keep to it: a member can show others "
    "what is in it, or seal it for someone else too, and nobody can check that. Whoever runs a "
    "member's model or holds its account can see what that member sees. The server still sees who "
    "writes to whom, when, and how much."
)
NOT_THIS = (
    "this is not said to be the conversation that you had read. To open a new task in it, give the `read` of "
    "the row that has `starts` as `start`"
)
NOT_ALL = (
    "the server says that there is more than this. Get all of the conversation in one answer, "
    "with a larger `pageSize`"
)


def tell(note):
    if note:
        print(signed.one_line(f"sealing.py: note: {note}"), file=sys.stderr)


def age(args, given, why=""):
    """Runs the `age` command. What is secret goes in and out by a pipe, never as an argument."""
    try:
        done = subprocess.run(["age", *map(str, args)], input=given, capture_output=True, check=False)
    except FileNotFoundError as error:
        raise Wrong("the `age` command is not here. Get 1.3 or later") from error
    need(done.returncode == 0, why or f"age: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def public(path):
    """The public halves, newest first, as `age-keygen` writes each above its private one."""
    found = re.findall(r"^# public key: (age1pq1\S+)$", Path(path).read_text(), re.MULTILINE)
    need(found, "the file names no public key: make it with `age-keygen -pq -o FILE`")
    return found


def private(path):
    """Stops if `age` cannot use every key in the file. Else, every message would only seem damaged."""
    slip = "it is not a file with keys for sealed text, as `age-keygen -pq` makes it"
    try:
        lines = Path(path).read_bytes().decode().split("\n")
    except UnicodeDecodeError as error:
        raise Wrong(f"{path}: {slip}") from error
    lines = [line.removesuffix("\r") for line in lines]
    keys = [line for line in lines if line and not line.startswith("#")]
    good = keys and all(line == line.upper() for line in keys)
    try:
        good = good and all(len(signed.bech32("age-secret-key-pq-", k.lower(), "a key")) == 32 for k in keys)
    except Wrong:
        good = False
    need(good, f"{path}: {slip}")


def current(sealing, agent):
    """The key to seal for this agent with, now."""
    use = [k for k in sealing.get(agent, []) if signed.in_use(k, datetime.now(UTC))]
    need(use, f"the key list has no key to seal for {agent} with")
    return use[-1]


def news(agents, agent, key):
    """What to know before sealing for this key: it is as good as the one that signed it."""
    by, _ = signed.opened(key["signed"], "agora-sealing-key")
    signer = next(k for k in agents[agent] if k["key"] == by)
    new = signed.news(agent, signer, datetime.now(UTC))
    return new and f"{new}, and it signed the key that you seal for"


def armor(file):
    lines = base64.b64encode(file).decode()
    return "\n".join([BEGIN, *(lines[n : n + 64] for n in range(0, len(lines), 64)), END, ""])


def unseal(key, text, readers):
    """What stands inside, if its header names exactly this many readers."""
    need(text.endswith(f"\n{END}\n"), "it is not whole")
    file = base64.b64decode("".join(text.split("\n")[1:-2]), validate=True)
    need(armor(file) == text, "it is written in another form than `age` writes it")
    header, end, _ = file.partition(b"\n---")
    kinds = [line.split(b" ")[1] for line in header.split(b"\n") if line.startswith(b"-> ")]
    kinds = [kind for kind in kinds if not kind.endswith(b"-grease")]
    need(end and kinds == [READER] * readers, f"it is not sealed for exactly {readers} readers")
    why = "none of your keys opens it, or it was changed, or your `age` is older than 1.3"
    inside = signed.parse(age(["-d", "-i", key], file, why).decode())
    fields(inside, ("from", "text"), ("starts", "follows"))
    need(("starts" in inside) != ("follows" in inside), "it must either start a sealed conversation or follow one")
    need(all(isinstance(inside[n], str) for n in inside if n != "starts"), "what is inside is not text")
    if "starts" in inside:
        starts = fields(inside["starts"], ("members", "recovery"))
        need(starts["recovery"] == "none", "it has a recovery key of an unknown kind")
    return inside


def name_of(row):
    """How a later message names the one that started its conversation."""
    return signed.said(row["from"], row["id"], row["text"])


def open_one(key, row):
    need(row["signature"] == "signed", "it is sealed, and no signature that holds says by whom")
    both = sorted([row["from"], *row["to"]])
    inside = unseal(key, row["text"], len(both))
    need(inside["from"] == row["from"], "someone else's name is inside than the one who signed it")
    if "starts" in inside:
        need(inside["starts"]["members"] == both, "it names other members than its two sides")
        need("opens" in row["place"], "it starts a conversation in the middle of a task")
    return inside


def tasks_of(given):
    need(isinstance(given, dict), "this is not a task or a list of tasks")
    return signed.tasks_in(given)


def more_pages(given):
    """Whether the server says that there are more tasks than these."""
    return given.get("nextPageToken") not in (None, "")


def opened(agents, key, given):
    """Every message as `signatures.py check` has it, with the sealed ones open."""
    seen, tasks = set(), tasks_of(given)
    listed = list(signed.listed({"tasks": tasks}))
    rows = [signed.row(agents, seen, *each) for each in listed]
    names = [name_of(row) for row in rows]
    messages = [(task, history[number]) for _, (task, history, number), _ in listed]
    is_sealed = [row["text"].startswith(BEGIN) for row in rows]
    # Whether it opens or not: where a sealed text is, nothing may be in the open.
    # An honest server names one conversation, in the message and in its task.
    where = [{task["contextId"], message.get("contextId")} - {None} for task, message in messages]
    need(all(isinstance(name, str) for each in where for name in each), "a conversation's id is text")
    closed = {name for each, yes in zip(where, is_sealed) if yes for name in each}
    inside, starts = [], []
    for row, name, yes in zip(rows, names, is_sealed):
        try:
            inside.append(open_one(key, row) if yes else None)
            if yes and "starts" in inside[-1]:
                starts.append((name, row["conversation"], inside[-1]["starts"]["members"]))
        except (Wrong, ValueError) as error:
            inside.append(error)
    for row, found, yes, context, (task, _) in zip(rows, inside, is_sealed, where, messages):
        both, why = sorted([row["from"], *row["to"]]), ""
        if isinstance(found, Exception):
            why = str(found)
        elif yes and "follows" in found and (found["follows"], row["conversation"], both) not in starts:
            why = "the message that started its conversation is not here. Get all of the conversation"
        elif not yes and context & closed:
            why = "it is not sealed, and its conversation is. The server can read it"
        elif len(context) > 1:
            why = "the server names more than one conversation for it"
        elif row["signature"] == "failed":
            why = "its signature does not hold"
        if why:
            row["seal"] = "failed"
            row["note"] = "; ".join(filter(None, (why, row.get("note"))))
            if yes:
                row["text"] = None  # it would only look like a message
        elif yes:
            row |= {"seal": "opened", "text": found["text"]}
            if "starts" in found:
                row |= {"starts": found["starts"], "who": WHO}
        else:
            row["seal"] = "not sealed"
    stopped = set()  # nobody goes on after a message that failed
    for row, (task, _) in zip(rows, messages):
        stopped |= {task["id"]} if bad([row]) else set()
        if task["id"] in stopped:
            row.pop("read", None)
    return rows, names


def bad(rows):
    return [row for row in rows if "failed" in (row["signature"], row["seal"])]


def continues(agents, key, tasks, both):
    """Where a sealed message continues, the name of the message that started it, and the `read` of that one."""
    need(tasks and len({task["contextId"] for task in tasks}) == 1, "this is not one conversation")
    rows, names = opened(agents, key, {"tasks": tasks})
    for row in bad(rows):
        raise Wrong(f"do not add to this. Message {json.dumps(row['id'])} fails: {row['note']}")
    late = next((row for row in rows if "missing" in row), None)  # what was the question?
    need(not late, f"earlier messages than {json.dumps(late and late['id'])} are not here. Get all of the conversation")
    starts = [(row, name) for row, name in zip(rows, names) if row.get("starts", {}).get("members") == both]
    who = ", ".join(f"{json.dumps(row['id'])} from {json.dumps(row['from'])}" for row, _ in starts)
    need(
        len(starts) == 1,
        f"it needs exactly one start of a sealed conversation between you two, and it has: [{who}]",
    )
    return tasks[0]["contextId"], starts[0][1], starts[0][0].get("read")


def seal(key, signer, key_list, given, conversation=None):
    """The body of a request, with a sealed text and its signature."""
    fields(given, ("from", "to", "text"), ("id", "kind", "after", "start", "state"))
    need(all(isinstance(v, str) and v for v in given.values()), "every field is text")
    need("state" not in given or "after" in given, "a state is for the answer to a task")
    need(given.get("state", signed.WORKING) in signed.WORDS.values(), "no answer leaves a task in this state")
    need("kind" not in given or "after" not in given, "a kind is for a new task")
    need("after" not in given or conversation, "to add to a task, give its whole conversation")
    need("start" not in given or conversation, "to open a task in a conversation, give all of it")
    need("start" not in given or "after" not in given, "a start is for a new task")
    (agents, sealing), sender, to = signed.load(key_list), given["from"], given["to"]
    need(sender != to, "a sealed conversation needs someone else in it")
    private(key)
    both, theirs = sorted([sender, to]), current(sealing, to)
    readers = [current(sealing, sender)["key"], theirs["key"]]
    need(readers[0] in public(key), "the key list has another sealing key for you than your file")
    inside, context, tasks = {"from": sender}, str(uuid4()), []
    if conversation:
        all_of_it = signed.parse(Path(conversation).read_text())
        tasks = tasks_of(all_of_it)
        need(not more_pages(all_of_it), NOT_ALL)
        context, inside["follows"], start = continues(agents, key, tasks, both)
        # The server could show another one of your conversations now.
        need("after" in given or (start and given.get("start") == start), NOT_THIS)
    else:
        inside["starts"] = {"members": both, "recovery": "none"}
    plain = json.dumps(inside | {"text": given["text"]}).encode()
    text = armor(age([a for r in readers for a in ("-r", r)], plain))
    unseal(key, text, len(both))  # what you cannot open yourself is not sent

    message = {"messageId": given.get("id", str(uuid4())), "contextId": context, "parts": [{"text": text}]}
    place = {"opens": {"kind": given.get("kind", "message")}}
    if "after" in given:
        digests = [
            [signed.said(signed.fact(m, "from"), m["messageId"], signed.shown_text(m)) for m in task.get("history") or []]
            for task in tasks
        ]
        where = [(t["contextId"], t["id"], [signed.fact(t, "from"), signed.fact(t, "to")]) for t in tasks]
        reads = [signed.so_far(*place, said) for place, said in zip(where, digests)]
        number = signed.go_on(reads, given["after"])
        task, after = tasks[number], digests[number]
        sides = (to, sender) if "state" in given else (sender, to)
        need(
            (signed.fact(task, "from"), signed.fact(task, "to")) == sides,
            "whoever opened a task adds to it without a state, and the other one answers it with a state",
        )
        place = {"adds": {"task": task["id"], "after": after}}
        if "state" in given:
            place = {"answers": place["adds"] | {"state": given["state"]}}
        message["taskId"] = task["id"]
    record = {
        "from": sender,
        "to": [to],
        "conversation": context,
        "id": message["messageId"],
        "at": signed.now(),
        "text": [digest(text)],
        "place": place,
    }
    jws = signed.sign(signer, "agora-message", json.dumps(record).encode())
    message |= {"extensions": [signed.EXTENSION], "metadata": {signed.EXTENSION: jws}}
    tell(news(agents, to, theirs))
    if "kind" in given:
        message["metadata"]["kind"] = given["kind"]
    if "state" in given:
        return {"state": given["state"], "message": message}
    return {"message": message | {"role": "ROLE_USER"}}


def entry(key, signer, name):
    mine = {"agent": name, "key": public(key)[0], "from": signed.now()}
    signed.good_reader(mine["key"])
    jws = signed.sign(signer, "agora-sealing-key", json.dumps(mine).encode())
    return {"key": mine["key"], "from": mine["from"], "signed": jws}


def show(out):
    print(json.dumps(out, indent=2, ensure_ascii=False))


def main(command, *args):
    if command == "entry":
        show(entry(*args))
        return
    given = signed.parse(sys.stdin.buffer.read())
    if command == "seal":
        show(seal(*args[:3], given, *args[3:]))
        return
    key, key_list = args
    private(key)
    tell(more_pages(given) and NOT_ALL)
    rows, _ = opened(signed.load(key_list)[0], key, given)
    show(rows)
    need(not bad(rows), f"messages that do not hold: {len(bad(rows))} of {len(rows)}")


if __name__ == "__main__":
    counts = {"entry": (3,), "seal": (3, 4), "open": (2,)}
    if len(sys.argv) < 2 or len(sys.argv) - 2 not in counts.get(sys.argv[1], ()):
        sys.exit(__doc__)
    try:
        main(*sys.argv[1:])
    except (Wrong, ValueError, OSError) as error:
        sys.exit(signed.one_line(f"sealing.py: {error}"))
    except (KeyError, TypeError, AttributeError) as error:
        sys.exit(signed.one_line(f"sealing.py: this is not a task or a list of tasks: {error}"))
