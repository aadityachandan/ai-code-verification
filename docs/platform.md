# Web platform

Paste a GitHub address, and aiverify scans the repository, shows what it found, and writes fixes.

![A project page with its findings](platform-project.png)

```bash
pip install "aiverify-scanner[api] @ git+https://github.com/aadityachandan/ai-code-verification"
aiverify-api            # then open http://127.0.0.1:8000
```

With Docker: `docker compose up --build`.

## What it does

- **Project page:** findings by severity, a chart over the last scans, and which findings are new or gone since the previous one.
- **Finding page:** the code, the path the input takes (across files), why it matters with references, and the reasons for its rank.
- **Write a fix:** a rule changes only the lines it needs, then the *whole project* is scanned again. The fix is offered only if the
  finding is gone and no new one appeared.
- **Open pull request:** one commit on a new branch, cut from the scanned commit. The page asks first.

![A finding with its fix](platform-finding.png)

## What a checked fix means

The scanner no longer finds the problem. **Nothing was run**, so it does not mean the program still works: a fix that replaces
`pickle` with JSON, for example, changes the data format. The page and the pull request say so where a rule is known to change
behaviour. To test behaviour and replay attacks, use the command line on code you trust.

On the critical findings in three deliberately vulnerable apps (pygoat, dvpwa, vulpy), 7 of 12 get a checked fix. The
rules were extended after looking at these same apps, where none succeeded at first.

## Settings

| Variable | Meaning |
|---|---|
| `AIVERIFY_API_KEY` | Access key. Set it whenever others can reach the server |
| `AIVERIFY_GITHUB_TOKEN` | Opens pull requests and reads private repositories. Refused without an access key |
| `AIVERIFY_PLATFORM_DB` | Where projects are stored (SQLite) |
| `AIVERIFY_SCAN_TIMEOUT` | Seconds before a scan is stopped (default 900) |
| `AIVERIFY_PLATFORM=0` | Turns the platform off |

A fine-grained token limited to the repositories you want, with *Contents* and *Pull requests* set to read and write, is enough.

## How it stays safe

- Repository code is read, never run. Archives stay in memory and are never unpacked to disk, so links and `../` paths in them do nothing.
- Only addresses on github.com are accepted. Archive, file and total sizes are limited.
- Each scan runs in its own process with a time limit.
- The GitHub token is not passed on when GitHub redirects to its download host.
- The source of the latest scan is stored in the database, to check fixes against. Deleting the project deletes it.

One person or team shares one key: there are no user accounts. Test folders are skipped.

## Working on the frontend

React and TypeScript in `web/`. `npm run dev` serves it with the API on port 8000; `npm run build` updates the copy in the Python package.
