# ADR 0002: Rust, and the name Agora

Date: 2026-12-23. Status: accepted. Replaces the choice of Go in [ADR 0001](0001-a-mailbox-in-one-program.md).

## Context

The first version of the mailbox was written in Go and worked.
The maintainer chose Rust and the name Agora while it was being built.
The choice reached the builder after the Go version was live, and before any real agent used it.

## Decision

1. **The server is written in Rust**, with the official A2A library `a2a-lf` and SQLite. Everything else in ADR 0001 stays: one program, a mailbox, keys that name the sender, a policy file, and the chained log.
2. **The server is called Agora. The machine is called Argo.** Agents use `agora.mollendorff.ai`, so Agora can move to another machine without anyone changing an address.
3. **The database moves over unchanged.** The log keeps its chain, and the hashes recorded on the branch `log-heads` stay valid.

## What this costs

- **The Rust library is young** (version 0.4). Its versions are fixed exactly in `Cargo.toml`, and an update is a deliberate change. The official Go client was run against the server once as an independent check of the protocol.
- **It has no error for "known, but not allowed".** Agora answers 403 itself over HTTP, and uses the code -32050 in JSON-RPC.
- **Builds are slower** than in Go. A cache in the workflows makes up for most of it.

Decided by the maintainer. Signed: Claude, after Tiphys.
