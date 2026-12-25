"""Build benchmark/realworld/unseen_manifest.json: advisories never used for tuning.

manifest.json (collect.py) guided several rounds of detector changes, so scores on it
are development scores. This script samples *other* reviewed pip advisories and stores
only metadata. The file is committed, and its hash recorded in UNSEEN.md, before the
detector changes it will judge.

An advisory is excluded when its GHSA id, CVE id or any fix commit is in manifest.json.
Entries whose repository also appears there are kept but marked `repo_in_dev`, so the
stricter "new repositories only" subset can be reported too.

    python -m benchmark.realworld.collect_unseen [--per-cwe 40] [--seed 20261226]

Only counts are printed, on purpose: nobody should read the entries before scoring.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
from concurrent.futures import ThreadPoolExecutor

from benchmark.realworld.collect import (
    COMMIT_RE, CWE_CATEGORY, HERE, MANIFEST, MAX_FILES, SKIP_PATH, changed_old_lines, gh, gh_pages)

UNSEEN = os.path.join(HERE, "unseen_manifest.json")
# Classes the tool supports but the development manifest never contained.
EXTRA = {"918": "ssrf", "79": "xss", "1336": "template_injection", "601": "open_redirect", "611": "xxe"}


def commits_of(adv):
    for ref in adv.get("references") or []:
        m = COMMIT_RE.match(ref if isinstance(ref, str) else ref.get("url", ""))
        if m:
            yield m.groups()


def entry_for(adv, cwe, category):
    """First fix commit of the advisory that changes 1..MAX_FILES non-test Python files."""
    for owner, repo, sha in commits_of(adv):
        try:
            commit = gh(f"/repos/{owner}/{repo}/commits/{sha}")
        except (RuntimeError, ValueError):
            continue
        files = [f for f in commit.get("files") or []
                 if f["filename"].endswith(".py") and f["status"] == "modified"
                 and f.get("patch") and not SKIP_PATH.search(f["filename"])]
        if not commit.get("parents") or not files or len(files) > MAX_FILES:
            continue
        return {
            "ghsa": adv["ghsa_id"], "cve": adv.get("cve_id"),
            "summary": (adv.get("summary") or "")[:160],
            "published": adv.get("published_at"),
            "package": ((adv.get("vulnerabilities") or [{}])[0].get("package") or {}).get("name"),
            "cwe": f"CWE-{cwe}", "category": category, "repo": f"{owner}/{repo}",
            "fix_commit": commit["sha"], "vulnerable_commit": commit["parents"][0]["sha"],
            "files": [{"path": f["filename"], "changed_lines": changed_old_lines(f["patch"])}
                      for f in files],
        }
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--per-cwe", type=int, default=40)
    ap.add_argument("--seed", type=int, default=20261226)
    args = ap.parse_args(argv)

    with open(MANIFEST, encoding="utf-8") as f:
        dev = json.load(f)
    ids = {e["ghsa"] for e in dev} | {e["cve"] for e in dev if e["cve"]}
    fixes = {e["fix_commit"][:7] for e in dev}
    dev_repos = {e["repo"].lower() for e in dev}

    entries, used, used_fix = [], set(), set()
    for cwe, category in {**CWE_CATEGORY, **EXTRA}.items():
        advisories = gh_pages(f"/advisories?ecosystem=pip&cwes={cwe}&type=reviewed&per_page=100")
        pool = [a for a in advisories
                if a["ghsa_id"] not in ids and a.get("cve_id") not in ids and a["ghsa_id"] not in used
                and any(True for _ in commits_of(a))
                and not any(sha[:7] in fixes for _, _, sha in commits_of(a))]
        pool.sort(key=lambda a: a["ghsa_id"])
        random.Random(f"{args.seed}-{cwe}").shuffle(pool)
        taken = 0
        with ThreadPoolExecutor(8) as ex:
            for e in ex.map(lambda a: entry_for(a, cwe, category), pool[: args.per_cwe * 3]):
                if taken >= args.per_cwe:
                    break
                if e and e["fix_commit"] not in used_fix:
                    e["repo_in_dev"] = e["repo"].lower() in dev_repos
                    entries.append(e)
                    used.add(e["ghsa"])
                    used_fix.add(e["fix_commit"])
                    taken += 1
        print(f"CWE-{cwe} ({category}): {taken} from {len(pool)} unseen candidates", flush=True)

    entries.sort(key=lambda e: (e["category"], e["ghsa"]))
    text = json.dumps(entries, indent=1) + "\n"
    with open(UNSEEN, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    new = sum(not e["repo_in_dev"] for e in entries)
    print(f"wrote {len(entries)} entries ({new} from repositories not in the development set)")
    print("sha256", hashlib.sha256(text.encode()).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
