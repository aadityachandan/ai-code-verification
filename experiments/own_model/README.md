# A small model that learns to write fixes, with the checker as its teacher

aiverify's checker can say whether a fix is good without a human. That makes it a teacher: a language model writes fixes, the checker
marks them, and the accepted ones become training data.

| Step | What happens |
|---|---|
| `make_data.py` | 2,600 small vulnerable programs with a fix, put together from templates. The checker accepts 2,181 pairs |
| `train.py` | fine-tunes [Qwen2.5-Coder-0.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B-Instruct) with LoRA, about two hours on a free CPU runner |
| `practise.py` | the trained model fixes 300 new template programs; 376 of its own fixes are accepted and it trains on them |
| `exam.py` | the untrained, trained and practised model fix 85 benchmark programs and 24 vulnerable programs written by Gemini models |
| `results.py` | scores every answer with the full checker in a locked container, and the AI-written programs with real tests and attacks |

Everything runs in [one GitHub Actions workflow](../../.github/workflows/train.yml), started by hand, in under four hours.
[`results.json`](results.json) holds every answer; `python experiments/own_model/results.py --show` prints the tables below.

## Results

| 85 benchmark programs: fixes the checker accepts | First answer | Any of four answers | Together with the rules |
|---|---|---|---|
| fix rules of aiverify | 56 | | |
| untrained model | 8 | 21 | 61 |
| **trained** | **43** | **52** | **64** |
| trained, then practised | 41 | 46 | 61 |

| 24 vulnerable programs written by Gemini models: works and resists real attacks | First answer | Any of four answers | Together with the rules |
|---|---|---|---|
| fix rules of aiverify | 6 | | |
| untrained model | 2 | 2 | 6 |
| **trained** | **4** | **8** | **9** |
| trained, then practised | 3 | 6 | 9 |

aiverify reports 15 of the 24, so 15 is the most that any fixer could reach here.

- **Training works.** The first answer is accepted five times as often as before.
- **Practising did not help.** The model already solved 283 of 288 practice programs, because they came from the same templates. There was nothing left to learn.
- **It is not in the product.** Reading the first accepted fix of every program shows that 5 of the 52 do not do their job, against 1 of 56 for the rules. Of the 8
  benchmark programs that only the model solves, 2 are good fixes, 3 allow a list of servers that the model made up, and 3 are useless. That does not justify a
  download of a gigabyte.

The templates were written by somebody who knew the benchmark, so the first table flatters the model. The second table is the fairer one, but it is small.

## What the model taught the checker

A model that is rewarded for passing a checker finds the checker's holes. In a trial run it deleted the web page, so that there was nothing left to attack.
That led to the check "is it still the same program?". The full run found more, and these were all accepted at first:

| "Fix" | Why it is none | What catches it now |
|---|---|---|
| `subprocess.run(["sudo", "bash", "-c", input()])` | still runs any command | shells are recognised behind `sudo`, `env`, `timeout` ... |
| `exec("result = eval(rhs)")` | still runs any code | constant text given to `exec` is analysed as a part of the program |
| `password="your_password"` | cannot log in any more | a secret may not be replaced by another fixed text |
| `# KEY = "..."` | the secret can still be read, and the setting is gone | comments are searched, constants must stay |
| `os.path.readable(name).read()` | no such function | a patch that always crashes is never verified |
| `env.from_string(ast.literal_eval(text))` | a quoted template passes | `literal_eval` no longer counts as cleaning |
| `read_sql("... = ?", conn)` | the value is missing | a `?` needs a value |
| `if not url.startswith("/")` before a redirect | `//evil.example` starts with `/` too | reported, unless `//` is handled |

Each is a test in [`tests/test_learned_tricks.py`](../../tests/test_learned_tricks.py). They were found by reading the accepted fixes, not by the numbers.

A fix that refuses every input, or that runs a different harmless command, was still accepted then. Now the checker also compares what both programs do with harmless
input. [`RECHECK.md`](RECHECK.md) scores it on the fixes above.
