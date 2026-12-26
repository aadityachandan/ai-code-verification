// The scanner compiled to WebAssembly must say exactly what it says in normal Python.
//   python tools/docs_hooks.py && python tests/browser/expected.py > expected.json && node tests/browser/check.mjs expected.json
import fs from "node:fs";
import { loadPyodide } from "../../docs/try/pyodide/pyodide.mjs";

const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const py = await loadPyodide({ indexURL: "docs/try/pyodide/" });
py.unpackArchive(new Uint8Array(fs.readFileSync("docs/try/aiverify.zip")), "zip", { extractDir: "/aiverify" });
py.runPython("import sys; sys.path.insert(0, '/aiverify')");
const api = py.pyimport("aiverify.browser");
api.cut_off();

// Windows paths have a few attacks of their own, so the number of attacks may differ from the page's.
const plain = (answer) => JSON.stringify(answer, (key, v) =>
  key === "attacks" ? undefined : typeof v === "string" ? v.replace(/\d+ attack variations/, "attack variations") : v);

let wrong = 0;
for (const { file, code, calls } of cases) {
  for (const [name, args, expected] of calls) {
    const got = plain(JSON.parse(api[name](code, ...args)));
    if (got !== plain(expected)) {
      wrong++;
      console.log(`${file} ${name}(${args})\n  expected ${plain(expected).slice(0, 300)}\n  got      ${got.slice(0, 300)}`);
    }
  }
}
const total = cases.reduce((n, c) => n + c.calls.length, 0);
console.log(`${total} answers compared, ${wrong} differ`);
process.exit(wrong ? 1 : 0);
