# Agents that write Python

An app describes an agent in an **Agent** object (core, `crates/agentdef`): its job in words, and the functions, storages,
connections and sites it may use. The model answers by writing Python, which runs here, sealed, and reaches the app only
through the gatekeeper, as the person talking to it. No agent has code of its own.

```
nocode-ai (chat loop) <-> agents-exec (gatekeeper, 8115) ==> agents-box (sandbox machine, 8116) -> one container per chat
```

| Piece | Where | Holds |
|---|---|---|
| Gatekeeper | `src/exec` | the person's sign-in, the keys (through `crates/connections`), the files' store, the limits |
| Box | `src/sandbox` | docker and gVisor; no key, no sign-in, no address of ours |
| The image | `image/` | Python, `modlix`, the approved programs (`crates/agentdef/src/clis.toml`) |
| The machine | oci-config-rust `sandbox/` | how a sandbox machine is set up and keeps its disk free; `machine/build.sh` here builds the program for it |
| Chat loop, trial, schedules | `nocode-ai/app/agents/configured/` | |

`agents-exec` opens the connection, so the sandbox machine needs no way into our network. A chat's container stays while the
chat is active, and closes after 30 quiet minutes or when the chat is deleted.

## What decides what

- Only listed names pass (`gate.rs`). `CoreServices.*` never does: those skip every authority check.
- A function not marked `reads` shows a card first. What a card says comes from the definition and the real arguments, never from
  the script (`cards.rs`).
- `masked` fields: whatever a function or storage answers, the script gets the last 4 characters, and it may not select, group or sort by them.
- `builds` (`SITE`, `APP`): the agent may also read and draft the definitions of those kinds of app (`build.rs`, `modlix.api`). Only
  the routes listed there, only apps of the person's own company, and as that person. Every save is a draft, whatever the script
  says; creating, deleting, throwing a draft away and publishing ask on a card. Uploads are pictures, fonts and videos, never over
  a file that exists.
  An agent that builds gets three times the scripts and requests per answer (`Limits::of`): a website is many small steps.
- A script may call the chat loop's own tools (`modlix.tool`), except the ones that ask on a card.
- Sites: only listed ones, through the gatekeeper's proxy; private addresses never (`outside.rs`).
- Files: `/files/session`, `/files/user`, `/files/team`, each person's own, in a private bucket (`files.rs`). The machine never sees
  the bucket.
- Every route here is for nocode-ai alone: `x-modlix-service-token`. The box takes only its own token, and refuses to start
  without gVisor unless `allow_weak_runtime` (local).

## On your machine

```bash
docker build -t modlix-agent-python:local crates/agents/image
docker run -d --name agents-files -p 127.0.0.1:9100:9000 -v agents-files:/data \
  -e MINIO_ROOT_USER=... -e MINIO_ROOT_PASSWORD=... minio/minio server /data      # then make the bucket local-agents
cargo build -p agents --bins
# box first, then exec. Both need the same box token (MODLIX__BOX__TOKEN); exec needs the MinIO key too.
```

The gateway needs the `/api/agents` route (`config/gateway-rust-allrust.toml`). Agents kept as files are put into core with
`modlix-apps/tools/agents_sync.py`.

## Tests

`cargo test -p agents` needs nothing. The wall (unlisted sites, our network, host files, endless loops, filling memory and disk)
needs Docker and the image, and is to be run on the sandbox machine too, since Docker on a Mac has no gVisor:
`cargo test -p agents --lib sandbox -- --include-ignored`. The file store: `AGENTS_TEST_S3=... cargo test -p agents files -- --include-ignored`.
