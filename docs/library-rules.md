# Rules for libraries the scanner does not know

A taint engine only sees dangers it has a rule for. Following the idea of [IRIS](https://openreview.net/forum?id=9LdJDU7E91),
`aiverify-learn` asks a language model which library functions return attacker input (sources) or are dangerous to
pass it to (sinks), and saves the answers. Scanning then uses the saved file and calls no model.

```bash
aiverify-learn --help
aiverify src/ --scan-only --rules my_rules.json
```

- **Only function names are sent**, never your code. `--dry-run` shows them without calling the model.
- **A label counts only if a second question confirms it.**
- **A model can add warnings, never remove them.** "This function makes data safe" is not accepted, because one wrong
  label would hide real bugs.
- Functions modelled by hand keep their hand-written rule.

## The bundled rules

`library_rules.json` ships 65 rules (22 sources, 43 sinks). Gemini produced 103 from the libraries used in the development CVEs;
the rest were removed by hand or because a hand-written rule existed. Typical removals: responses from
servers the program itself chose, and merely opening an archive.

On the 266 development CVEs the final engine localizes 92 fixes, against 91 without the bundled rules. **That is a small gain, and an
optimistic one**, because the function names came from those same files. The value is mainly in learning rules for your own dependencies.

## Repeat scans

`--cache DIR` stores results per project state, so an unchanged project is not analysed again. Any change to a file, to
the rules or to the scanner itself invalidates the entry. Scanning Celery (53,000 lines) went from 14.8 to 1.5 seconds.
