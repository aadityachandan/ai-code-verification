# Third-party notices

aiverify is under the [MIT License](LICENSE). The parts below come from other projects and keep their own terms.

## In the package: React

The page of the web platform (`aiverify/platform/static/assets/app.js`) contains React 19.3.1, React DOM 19.3.1 and
Scheduler 0.28.0, under this license:

```text
MIT License

Copyright (c) Meta Platforms, Inc. and affiliates.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## On the demo page: Pyodide and Python

The [browser demo](https://aadityachandan.github.io/ai-code-verification/try/) serves unmodified files of Pyodide 314.0.8.
They are not in this repository or in the package: `tools/docs_hooks.py` downloads them when the site is built.

- Pyodide is under the Mozilla Public License 2.0. Its source code is at <https://github.com/pyodide/pyodide/tree/314.0.8>.
- It contains Python and the standard library, under the [license of the Python Software Foundation](https://docs.python.org/3/license.html).

## In the benchmarks: GitHub Advisory Database

`benchmark/realworld/manifest.json`, `benchmark/realworld/unseen_manifest.json` and the results based on them contain data of the
[GitHub Advisory Database](https://github.com/advisories), under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Changes: only Python advisories with a known fix were kept, most fields were left out, and the class, the commits and the changed
files were added.

The source code that those advisories point to is not in this repository.
