## Every critical finding, read by hand

None of the 20 critical findings is a vulnerability.

| Findings | Where | Verdict |
|---|---|---|
| 9 | ERPNext | False alarm. Values are escaped or bound, column names come from the schema, files come from permission-checked records, the URL host comes from settings |
| 2 | Redash `query_results.py` | False alarm. Quotes are stripped from column names and table names are built from query ids |
| 2 | Salt `spm` | False alarm. The files are package files found in the repository directory |
| 1 | JupyterHub example | False alarm. The cookie is only a key into state kept on the server |
| 3 | Salt `timed_subprocess.py`, `thin.py` | The flow is real, but running commands chosen by the operator is what the program does |
| 2 | JupyterHub `dbutil.py`, Buildbot `run_maxq.py` | The flow is real, but the tool exists to run the script it is given |
| 1 | Buildbot `generate_changelog.py` | The flow is real: a developer script puts its own arguments in a shell command. No privilege is crossed |

Before this review the same scan reported 93 critical findings. Reading them led to general fixes: redirects to
`url_for()`, named validators such as `is_safe_path()`, calls that never return, argument lists held in variables, and files
named on the command line (now medium). **These projects therefore guided the fixes: 20 is not a result on unseen code.**
High and medium findings were not reviewed.

A finding here means "attacker-shaped input reaches this call", so on mature code expect to triage, not to find a bug
each time. The review was done by the tool's author, not by the projects' maintainers.
