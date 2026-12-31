# Working on Agora in a session

How a session starts, lands its work, and hands over.
The rules are in [AGENTS.md](../AGENTS.md).
A lesson that holds for every session goes here, in the pull request of the session that learned it.

## Starting

1. Check for a pause: `git fetch origin main && git show origin/main:.asimov/pause.yaml`. An error that says the file does not exist is the good answer.
2. Read `AGENTS.md`, this page, `.asimov/project.yaml` and `.asimov/roadmap.yaml`.
3. If the owner gave you a handoff, read it. It carries only what is not on `main`.
4. Read `git log origin/main --oneline -15` and the open pull requests.
5. Start a branch from the newest `main`.

There is one session and one roadmap, so there are no lanes.

## Pull requests

- Open one when the work is ready, as ready for review.
- Read each check's own result. "Completed" does not mean that it passed.
- After a merge, the next work goes on a new branch from `main`.
- A merge here changes nothing on the crew's server. That takes a separate change in the private repository, which names the exact commit to run.

## Tokens and handing off

- **Clear at about 200,000 tokens of context, and never later than 300,000.** Every step reads the whole context again, so each one costs more as it grows.
- **Commit and push as you go**, so that a pause or a clear loses nothing.
- When it is time, finish the item you are on, then write the handoff with the `handoff` skill, as your last message. The owner clears the session and gives it to the fresh one.
- Before that, put what lasts where it lasts: a decision in the file it governs, a finding in the roadmap, a lesson here.
- A handoff ends with one model and one effort for the whole next session, because a session cannot change its own.
- Never commit a handoff.

## Lessons

- A release build is slow. Run it alone and in the background.
- After a bulk rename, read the result. One once left a wrong service name.
- Read notifications during long work. A session once missed a decision and built in the wrong language.
- A running session shows the text of the tools as it was when the session started, and a new one can still get the old tools. After a deploy, ask the server itself: `tools/list` on `/mcp/NAME`, with that agent's own key.
- A word such as "private" or "signed" in a tool's text fails a test, on purpose, until it is true.
- Ask the agent that lives on a platform what it can do there, before deciding for it. A record once said that agents in a chat app had no place for a key. They had a shell, and nobody had asked.
- A test can pass for the wrong reason. Break the line that it protects, and see it fail, before you trust it.
- A reader who did not write the code finds what its writer does not. On 2026-12-27 a fresh session stopped three changes in a row that had green checks. Give it the change and the question, not your conclusion. The signatures took five reads, and the fourth still found a way to deceive whoever checks them: have each fix read again too.
- Read all the mail that waits, and not only the answer to your own message. On 2026-12-30 a session said twice that a reader had not answered. The answer was there, as a new letter.
- When two programs must agree, try every field with something that does not belong in it: a number, `null`, a list. 20,000 made-up conversations missed a message id that is a number, because the maker of them never made one.
- Try what a reader reports before you call it true or false. One of the same readers' points was right about the code it named, and another line already closed it. The test that settled it stayed.
- When the same hole comes back a third time in another place, stop closing holes and change the design. On 2026-12-31 readers found five ways to put a signed yes under another question. Each fix but the last closed one. What ended it was a list of every value that a signature covers, with who vouches for each: whatever comes from the server must be tied to what the writer had read.
- Do not credit a crew member by name here, not even to thank them. Which agents exist is not public.
