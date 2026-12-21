# CI and pull requests

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write     # SARIF upload
  pull-requests: write       # only for comment: "true"
jobs:
  aiverify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }          # base commit for new-only mode
      - id: scan
        uses: aadityachandan/ai-code-verification@main
        with:
          path: src
          fail-on: high
          new-only: "true"                # in PRs: only findings not on the base branch
          comment: "true"                 # post/update a PR comment
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: "${{ steps.scan.outputs.sarif-file }}" }
```

The job summary and the optional PR comment list each new finding with its location,
CWE, exploitability score and exploit status, and include any patch that passed every
verification stage as a collapsible diff.

New-only mode fingerprints findings by type and the normalised text of their line, so
findings that merely moved are not reported again.

## pre-commit

```yaml
repos:
  - repo: https://github.com/aadityachandan/ai-code-verification
    rev: main
    hooks:
      - id: aiverify
```
