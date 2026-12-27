# Use it from AI coding tools (MCP)

`aiverify-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server. It lets an AI coding
tool check the code it writes before you see it.

```bash
pip install "aiverify-scanner[mcp] @ git+https://github.com/aadityachandan/ai-code-verification"
claude mcp add aiverify -- aiverify-mcp      # Claude Code
```

Other clients (Cursor, VS Code, Claude Desktop) take the same command in their JSON settings:

```json
{ "mcpServers": { "aiverify": { "command": "aiverify-mcp", "env": { "AIVERIFY_MCP_ROOT": "/path/to/project" } } } }
```

| Tool | What it does |
|---|---|
| `scan_code` | Finds vulnerabilities in a piece of code |
| `scan_path` | Scans a file or folder of the workspace, including data flow between files |
| `suggest_fix` | Applies the rule-based fixes and reports which checks the result passed, for every finding |
| `verify_fix` | Checks whether a proposed fix really removes the vulnerabilities and, if it may run code, still does the job |

## What the server will not do

The arguments come from a language model that may have read hostile text, so the server treats them like any other
untrusted input:

- **It does not run code.** `verify_fix` answers `PASSED_STATIC_CHECKS`, never `VERIFIED`, because the fix was not
  attacked. Set `AIVERIFY_MCP_EXECUTE=1` for the full verification. That always uses the Docker sandbox and fails if
  Docker is missing.
- **It does not leave the workspace.** Only `.py` files below `AIVERIFY_MCP_ROOT` (default: the folder it was started
  in) are read, and links that point outside are skipped.
- **It does not change files.** Fixes are returned as text.
