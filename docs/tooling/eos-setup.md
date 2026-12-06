# EOS: multi-agent coordination setup (global CLI + MCP, nothing vendored)

[EOS](https://github.com/novaspivack/eos) gives every agent one shared task board in Git: epics and
cards under `specs/`, an atomic claim/release lock, append-only decisions and a local dashboard.
Assessment and claim verdicts: `docs/research/eos-2026-12-06-assessment.md`.

**This repository commits no EOS code.** EOS is AGPL-3.0, and its installer's `eos/` directory
would stay AGPL inside a repository under our own license. Instead EOS runs from a global,
read-only install (`~/.eos/`), and each tool reaches it through a **user-level** MCP entry.
`.mcp.json` in this repository stays as it is. `eos verify-repo` reports this layout as
`clean_unvendored`.

## 0. Pin and date

| | |
|---|---|
| EOS commit | `063fc307d1e5331052c5d9c2d2e5e28c4762ce56` (v0.9.0, 2026-12-06), the commit the probes ran on |
| PyYAML | `6.0.3` (EOS declares `>=6.0.4,<7`; the probes ran on 6.0.3) |
| Earliest install | **2026-12-20**: the repository rule is exact pins at least two weeks old. EOS's public history began 2026-12-02 and has no release tags, so no older version exists. |
| Platforms | macOS or Linux, local disk. Not Windows, NFS or SMB. |

## 1. Install once per machine

```sh
git clone https://github.com/novaspivack/eos ~/src/eos
cd ~/src/eos && git checkout 063fc307d1e5331052c5d9c2d2e5e28c4762ce56
python3 -m pip install --user 'PyYAML==6.0.3'
python3 scripts/install_global.py          # writes ~/.eos/trusted (read-only) and ~/.eos/bin/eos

REPO="$HOME/path/to/Woven-Whale-Quantum-Ledger"   # absolute path to your checkout
~/.eos/bin/eos verify-repo --strict --repo "$REPO" # expect: status=clean_unvendored | critical=0
```

Run the `pip install` and `install_global.py` lines with the same `python3`: the launcher
records that interpreter's absolute path, so the tools started from the GUI use the interpreter that
has PyYAML. Always run `~/.eos/bin/eos --repo "$REPO" …`, never a copy of `epic.py` inside a
repository.

## 2. One MCP entry per tool (user config, never the repository)

Each tool gets its **own agent id**, so the board shows who holds which card. Coding agents get
the `full` profile (adds `eos_claim` / `eos_release`). Claude Desktop, which does not edit code,
gets `cos` (read, create cards, comment, inbox, board, pause/resume).

JSON configs need absolute paths (`~` is not expanded). Generate the exact JSON instead of
typing it:

```sh
~/.eos/bin/eos --repo "$REPO" mcp config --profile full --client cursor      --agent cursor
~/.eos/bin/eos --repo "$REPO" mcp config --profile full --client antigravity --agent antigravity
~/.eos/bin/eos --repo "$REPO" mcp config --profile cos  --client claude      --agent claude-desktop
```

| Tool | Where the entry goes | Agent id / profile |
|---|---|---|
| Claude Code | `claude mcp add --scope user eos -- "$HOME/.eos/bin/eos" --repo "$REPO" mcp serve --profile full --agent claude-code` | `claude-code` / `full` |
| Claude Desktop | Settings → Developer → Edit Config (`claude_desktop_config.json`), under `mcpServers` | `claude-desktop` / `cos` |
| Cursor (Grok Build) | `~/.cursor/mcp.json`, under `mcpServers` | `cursor` / `full` |
| Antigravity | Agent panel → MCP Servers → Manage MCP Servers → View raw config, under `mcpServers` | `antigravity` / `full` |
| Codex | `~/.codex/config.toml` (EOS has no Codex generator), see below | `codex` / `full` |

Codex (replace both absolute paths):

```toml
[mcp_servers.eos]
command = "/Users/YOU/.eos/bin/eos"
args = ["--repo", "/Users/YOU/path/to/Woven-Whale-Quantum-Ledger", "mcp", "serve", "--profile", "full", "--agent", "codex"]
```

Restart each tool and check that it lists the `eos_*` tools. Run one agent per id at a time.

## 3. Start using it

```sh
~/.eos/bin/eos --repo "$REPO" init --epic specs/EPIC_001_WWQ_FOUNDATION --id EPIC_001_WWQ --title "Foundation"
~/.eos/bin/eos --repo "$REPO" site serve --port 8765        # dashboard on 127.0.0.1; add --writable to edit
```

Epic ids are strict: `EPIC_<n>_<3 letters or digits>`, in a folder named `EPIC_<n>_<XXX>_<DESCRIPTION>`.
Run `render` (or `checkpoint`) after creating or editing cards; `validate --strict` reports stale
derived files until you do.

## Limits that matter here

- **The claim lock is one machine only.** It is a POSIX `flock` on the local disk. Desktop tools on
  the same Mac share it. Cloud agents (Codex Cloud, Cursor background agents, cloud Claude Code
  sessions) do not, and they cannot reach a local stdio MCP server either. Give a cloud agent its
  own card and branch, commit the claim, and push before it starts work.
- **The claim lock does not stop the CLI.** `eos status` can reassign a card another agent holds
  (only dashboard edits are refused). `AGENTS.md` forbids it; MCP clients have no status tool.
- **Card evidence is existence-checked, not hashed.** `stale --strict` flags a missing evidence
  file, not a changed one. Keep proving "done" with this repository's own checks (`npm run check`,
  the verification suites, the contract's `done_when`).
- **EOS does not replace this repository's harness.** `CLAUDE.md` rules, the task contract, hooks
  and CI still apply to every agent. EOS tracks who is doing what.
- **Upgrades:** re-pin only to a commit at least two weeks old, re-run
  `docs/research/probes/eos/probe_eos.sh` against it, and record the result.
