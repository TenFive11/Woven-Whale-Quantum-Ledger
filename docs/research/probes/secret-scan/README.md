# Credential scan (assessment finding 4 of the a616149 package)

`scripts/secret-scan.mjs` scans every tracked file in the working tree and every blob reachable
from every ref (`git rev-list --all --objects`, `git cat-file --batch`), skipping binary blobs,
for credential patterns: PEM private keys of every kind, AWS access key IDs and secret-key
assignments, GitHub, GitLab and Slack tokens, Slack webhooks, Google API keys and OAuth client
secrets, Stripe live keys, OpenAI- and Anthropic-style keys, JWTs, high-entropy values assigned to
names such as password, secret, token, api_key or private_key (at least 16 characters quoted, 20
bare, with a letter and a digit, Shannon entropy at least 3.5 bits per character quoted, 3.8
bare), env-style files (`.env`, `.env.<name>`, not `.env.example`) and key files by name.
Findings print a masked preview (at most 8 characters and never more than a quarter of the
value) and a fingerprint (the first 12 hex digits of the value's SHA-256), never the value. CI
runs it in `.github/workflows/secret-scan.yml` with the full history.

| File | What it shows |
|---|---|
| `red.out` | `scripts/test/secret-scan.test.mjs` before the scanner existed: the module is missing |
| `red-stub.out` | The same tests against a stub that finds nothing: 10 of 11 fail (detection, masking, exit codes) |
| `green.out` | The same tests on the scanner: 11 of 11 pass (40 repeated runs also passed: the secrets are random) |
| `repo-scan.out` | The scanner on this repository, tree and full history, with no allowlist: 0 findings, exit 0 |

The tests build every synthetic secret at run time and plant them in a temporary repository, in
the tree and in a commit that is later deleted (and on a side branch), and check that the RFC 8032
section 7.1 vectors and the test seeds 00..1f, in the forms the repository holds them, are not
findings. The allowlist is empty: no false positive needed one.
