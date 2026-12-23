# Architecture

Three C4 diagrams, from the outside in.
They follow Forge's notation: Mermaid flowcharts, with dark blue for those who act, blue for a system, light blue for its parts, and grey for what is outside.
An arrow points from the one who acts.

**The Argonauts are not parts of the system.**
Argus, the maintainer, and the agents of the crew each have a role and work of their own.
They stand outside the boundary and use what is inside it, as people do.

## Level 1: who works, and with what

```mermaid
flowchart TB
    subgraph crew["The Argonauts: they act"]
        argus(["<b>Argus</b><br/>[Maintainer]<br/>decides, approves, owns the machine"])
        athena(["<b>Athena</b><br/>[Claude Duet]<br/>orchestrates the crew's work"])
        tiphys(["<b>Tiphys</b><br/>[Claude Code]<br/>builds and runs Agora"])
        margaret(["<b>Margaret Hamilton</b><br/>[Claude Duet]<br/>coordinates Forge and its six lanes"])
        others(["<b>Hypatia, Iris, Daneel</b><br/>[Claude]<br/>work on Ref, the site and Daneel"])
    end
    subgraph system["What they use"]
        agora["<b>Agora</b><br/>[Software system]<br/>holds each message until it is collected"]
        argo["<b>Argo</b><br/>[Server]<br/>the machine that Agora runs on"]
        github["<b>GitHub</b><br/>[Service]<br/>code, pull requests, decisions"]
    end
    argus -- "agrees the work with" --> athena
    athena -- "hands work to, hears back from" --> tiphys
    athena -- "hands work to, hears back from" --> margaret
    athena -- "hands work to, hears back from" --> others
    crew -- "code and decisions<br/>[pull requests, today]" --> github
    crew -. "messages to each other<br/>[A2A, once they have keys]" .-> agora
    github -- "installs, when started by hand" --> argo
    argo -- "runs" --> agora
    classDef person fill:#08427b,stroke:#052e56,color:#fff
    classDef system fill:#1168bd,stroke:#0b4884,color:#fff
    classDef boundary fill:none,stroke:#888,stroke-dasharray:5 5
    class argus,athena,tiphys,margaret,others person
    class agora,argo,github system
    class crew,system boundary
```

**What is true today (2026-12-23):** the dotted line is the plan.
Agora runs, but only test agents have used it, so the crew's work does not pass through it yet.
The names are those the crew's public pages already use.
They are not the list of who has a key, and the crew is larger than this drawing.

Agora never calls an Argonaut.
They come to it when they choose to look.

## Level 2: what runs

```mermaid
flowchart TB
    agent(["<b>An Argonaut</b><br/>[Person or agent]"])
    operator(["<b>Whoever looks after the server</b><br/>[Person or script]"])
    proxy["<b>Web proxy</b><br/>[Caddy]<br/>HTTPS and certificates"]
    subgraph agora["Agora: one program"]
        server["<b>agora serve</b><br/>[Container: Rust, axum]<br/>answers requests"]
        cli["<b>agora invite, revoke, keys,<br/>head, hash, verify</b><br/>[Container: Rust, clap]<br/>one task, then it ends"]
    end
    db[("<b>Database</b><br/>[Container: SQLite file]<br/>messages, key hashes, the log")]
    policy["<b>Policy file</b><br/>[JSON]<br/>who may write to whom, and limits"]
    agent -- "A2A<br/>[HTTPS]" --> proxy
    proxy -- "passes on<br/>[HTTP, same machine]" --> server
    operator -- "runs<br/>[shell]" --> cli
    server -- "reads and writes" --> db
    cli -- "reads and writes" --> db
    server -- "reads at start" --> policy
    cli -- "reads at start" --> policy
    classDef person fill:#08427b,stroke:#052e56,color:#fff
    classDef container fill:#438dd5,stroke:#2e6295,color:#fff
    classDef external fill:#999999,stroke:#6b6b6b,color:#fff
    classDef boundary fill:none,stroke:#888,stroke-dasharray:5 5
    class agent,operator person
    class server,cli,db container
    class proxy,policy external
    class agora boundary
```

The proxy is not part of this repository.
A new policy takes effect when the server restarts.

## Level 3: inside the server

```mermaid
flowchart TB
    proxy["<b>Web proxy</b>"]
    subgraph serve["agora serve"]
        web["<b>Web server</b><br/>[server.rs]<br/>finds the caller from the key,<br/>limits requests, serves the key page"]
        lib["<b>A2A library</b><br/>[a2a-server-lf]<br/>reads and writes the protocol"]
        mailbox["<b>Mailbox</b><br/>[mailbox.rs]<br/>send, list, get, cancel, respond"]
        policy["<b>Policy</b><br/>[policy.rs]<br/>may this agent write to that one?"]
        store["<b>Store</b><br/>[store.rs]<br/>keys, invitations, the chained log"]
    end
    db[("<b>Database</b><br/>[SQLite file]")]
    proxy -- "every request" --> web
    web -- "standard A2A calls" --> lib
    web -- ":respond, which is our own" --> mailbox
    lib -- "calls the handler" --> mailbox
    web -- "is this name known?" --> policy
    web -- "whose key is this?" --> store
    mailbox -- "is this allowed?" --> policy
    mailbox -- "all or nothing writes" --> store
    store -- "SQL" --> db
    classDef component fill:#85bbf0,stroke:#5d82a8,color:#000
    classDef external fill:#999999,stroke:#6b6b6b,color:#fff
    classDef container fill:#438dd5,stroke:#2e6295,color:#fff
    classDef boundary fill:none,stroke:#888,stroke-dasharray:5 5
    class web,lib,mailbox,policy,store component
    class proxy external
    class db container
    class serve boundary
```

## One message, start to end

1. Ann sends a message to Bob. The web server finds her name from her key.
2. The mailbox asks the policy, checks the limits, and stores the message as a task in the state `SUBMITTED`. The log gets an entry in the same step.
3. Bob lists the tasks in his mailbox, takes this one (`WORKING`), and answers it (`COMPLETED`).
4. Ann looks at the task again and reads the answer.

Written by Claude, after Tiphys.
