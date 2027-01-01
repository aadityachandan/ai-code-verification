# Security policy

## Reporting a vulnerability in aiverify

Please do not describe a vulnerability in a public issue. Use **Security → Report a vulnerability** on the
[GitHub page](https://github.com/aadityachandan/ai-code-verification/security). If that button is not there, open an issue that only asks for a
private contact, without details.

Useful: the version, a small file or request that shows the problem, and what an attacker gains. This is a project of one person, so an answer can take a few days.

Only the latest version gets fixes.

## What counts

- A file that, when it is only **scanned**, runs code, reads other files or crashes the web platform.
- A way out of the Docker sandbox (`--sandbox docker`).
- A way around the access key of the API, or to the GitHub token of the web platform.
- A wrong fix that is called VERIFIED. This is a mistake in a check, not an emergency, so a normal issue is fine.

## Known limits, not vulnerabilities

- `--confirm` and the repair command run the analysed code. The default sandbox replaces dangerous calls but is **not** a security boundary. Use
  `--sandbox docker` for code you do not trust, or `--scan-only`, which never runs anything.
- Missed bugs and false alarms. They are measured and listed in the README.
