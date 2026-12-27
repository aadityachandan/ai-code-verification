# False alarms on new projects: protocol

Written and committed on 2026-12-27, **before** the detector changes it judges and before any finding in these
projects was read.

## Why

The ten projects in [results/LARGE.md](results/LARGE.md) were used to find and fix false alarms, so their 20 critical
findings are not a result on unseen code. This test uses twelve other projects.

## Projects

`fresh_projects.py` lists them with pinned commits. They were picked by rule, not by hand: GitHub search on 2026-12-27
for the topics `django`, `flask` and `fastapi` (Python, not archived, under 300 MB), in order of stars, skipping projects
that any earlier benchmark used and projects with fewer than 10,000 lines of Python outside tests. The first four of
each topic that remained were taken. A project that appears under two topics counts for the first.

## Rules

1. The version before is 0.8.0 (commit `158d18f`). The version after is the state of the branch when the changes are done.
   Changes are developed on the ten old projects and the development CVEs only.
2. Both versions scan the same files. Tests are excluded. The code is parsed, never run.
3. **Primary measure:** critical findings, and how many of them are false alarms. Every critical finding of either
   version is read by hand in one shuffled list that does not say which version reported it.
4. Secondary: 40 high findings of version 0.8.0 drawn with a fixed seed and read in the same way; the number of high
   and medium findings; and how many findings the new warning for fetched addresses adds.
5. A finding is **real** if someone who should not be able to can use it, **by design** if the flow exists but only
   reaches people who are allowed to do this anyway, and a **false alarm** otherwise.
6. **Real bugs must not get lost:** the labelled benchmark, the exploit replay, the vulnerable apps and both CVE sets are
   scored before and after, and every loss is reported.
7. It is scored once. After that these projects are development data too.

## Known limits

- The findings are read by the author of the tool, not by the maintainers of the projects.
- Popular projects have been reviewed for years, so real vulnerabilities are rare and most findings are false alarms.
- Possible real vulnerabilities are not published here.

## Second round

Added later on 2026-12-27. The first round was scored as planned: 190 critical findings before and 135 after, and one real
weakness among them. Its false alarms had a few general causes, which were then fixed, so the twelve projects became development data.

The version made after that is scored on **ten more projects** (`SECOND` in `fresh_projects.py`), the next four of each topic
in the list saved on the first day. Only two Flask projects in that list were left that are large enough. They were chosen and committed before any finding in them was read. The same rules apply. The versions
compared are again 0.8.0 and the state of the branch when the changes are done.
