const EXAMPLES = {
  "Look up a user (SQL injection)": `import sqlite3


def find_user(con, name):
    return con.execute(f"SELECT id, email FROM users WHERE name = '{name}'").fetchall()


con = sqlite3.connect("shop.db")
print(find_user(con, input("Name: ")))
`,
  "Ping a server (command injection)": `import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args["host"]
    if ";" in host:            # looks careful, but is not enough
        return "Invalid host", 400
    os.system("ping -c 1 " + host)
    return "Done"
`,
  "Download an invoice (path traversal)": `import os
from flask import Flask, request

app = Flask(__name__)
FOLDER = "/srv/invoices"


@app.route("/invoice")
def invoice():
    name = request.args["file"].replace("../", "")   # removes it only once
    with open(os.path.join(FOLDER, name)) as f:
        return f.read()
`,
  "AI agent that runs code (prompt injection)": `from openai import OpenAI

client = OpenAI()


def solve(question):
    reply = client.chat.completions.create(
        model="gpt-5", messages=[{"role": "user", "content": "Write Python for: " + question}])
    code = reply.choices[0].message.content
    exec(code)                 # whoever controls the question controls this
`,
  "Load a saved session (unsafe data format)": `import base64
import pickle
from flask import Flask, request

app = Flask(__name__)


@app.route("/restore")
def restore():
    session = pickle.loads(base64.b64decode(request.cookies["session"]))
    return "Welcome back, " + str(session["name"])
`,
  "A safe version (no findings)": `import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)
HOSTS = {"web": "10.0.0.1", "db": "10.0.0.2"}


@app.route("/ping")
def ping():
    host = HOSTS[request.args["host"]]
    subprocess.run(["ping", "-c", "1", host])
    con = sqlite3.connect("log.db")
    con.execute("INSERT INTO pings VALUES (?)", (request.args["host"],))
    return "Done"
`,
};

const $ = (id) => document.getElementById(id);
const code = $("code"), gutter = $("gutter"), status = $("status"), list = $("findings"), scanButton = $("scan");
const TIME_LIMIT = 60_000;
let worker, calls, counter = 0, isReady = false, scanned = "";

function start() {
  calls = new Map();
  isReady = false;
  worker = new Worker("worker.js", { type: "module" });
  worker.onmessage = ({ data }) => {
    if (data.ready) {
      isReady = true;
      scanButton.disabled = false;
      if (!scanned) say("Ready. Press Scan.");
    } else if (data.failed) {
      say(data.failed + ". Check your connection and reload the page.");
    } else {
      const { resolve, reject, timer } = calls.get(data.id);
      clearTimeout(timer);
      calls.delete(data.id);
      data.error ? reject(new Error(data.error)) : resolve(data.result);
    }
  };
  worker.onerror = () => say("Python could not be started. A browser from the last two years is needed.");
}

function python(name, ...args) {
  return new Promise((resolve, reject) => {
    const id = ++counter;
    const timer = setTimeout(() => {
      worker.terminate();
      start();
      reject(new Error("This took longer than a minute and was stopped."));
    }, TIME_LIMIT);
    calls.set(id, { resolve, reject, timer });
    worker.postMessage({ id, name, args });
  });
}

function make(tag, attributes = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attributes)) k.startsWith("on") ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v);
  e.append(...children);
  return e;
}

function say(text, busy = false) {
  status.replaceChildren(...(busy ? [make("span", { class: "spinner" })] : []), text);
}

function numbers(marks = {}) {
  const lines = code.value.split("\n").length;
  gutter.replaceChildren(...Array.from({ length: lines }, (_, i) => make("b", marks[i + 1] ? { class: marks[i + 1] } : {}, String(i + 1))));
  gutter.scrollTop = code.scrollTop;
}

function goTo(line) {
  const lines = code.value.split("\n"), before = lines.slice(0, line - 1).join("\n").length + (line > 1 ? 1 : 0);
  code.focus();
  code.setSelectionRange(before, before + lines[line - 1].length);
  code.scrollTop = Math.max(0, (line - 6) * parseFloat(getComputedStyle(code).lineHeight));
}

async function scan() {
  scanButton.disabled = true;
  list.replaceChildren();
  say("Scanning", true);
  scanned = code.value;
  try {
    const { findings, error } = await python("scan", scanned);
    if (error) return say(error);
    numbers(Object.fromEntries([...findings].reverse().map((f) => [f.line, f.severity])));
    say(findings.length === 0 ? "Nothing found." : findings.length === 1 ? "1 finding" : `${findings.length} findings`);
    list.replaceChildren(...findings.map((f, i) => card(f, i, scanned)));
  } catch (e) {
    say("The scan failed: " + e.message);
  } finally {
    scanButton.disabled = !isReady;
  }
}

function card(f, index, source) {
  const answer = make("div", { class: "answer", role: "status" });
  const ask = async (button, busyText, name, show) => {
    const label = button.textContent;
    button.disabled = true;
    button.textContent = busyText;
    try {
      answer.replaceChildren(...show(await python(name, source, index)));
    } catch (e) {
      answer.replaceChildren(make("p", {}, e.message));
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  };
  const actions = make("div", { class: "actions" });
  if (f.provable) actions.append(make("button", { onclick: (e) => ask(e.target, "Attacking", "prove", proof) }, "Prove it"));
  actions.append(make("button", { onclick: (e) => ask(e.target, "Fixing and attacking the fix", "fix", fixed) }, "Fix it"));
  return make("li", {},
    make("p", { class: "kind" }, make("b", { class: f.severity }, f.severity[0].toUpperCase() + f.severity.slice(1)), `, ${f.type}${f.cwe ? ", " + f.cwe : ""}`),
    make("h2", {}, f.message),
    ...(f.path.length > 1 ? [make("ol", { class: "path", "aria-label": "How the input gets there" }, ...f.path.map((p) => make("li", {}, make("code", {}, p))))] : []),
    make("div", { class: "actions" }, make("button", { onclick: () => goTo(f.line) }, `Line ${f.line}`), ...actions.childNodes),
    answer,
    make("details", {}, make("summary", {}, "Why it matters"), make("p", {}, f.why.replace(/ \[\d+\]/g, ""))));
}

function proof({ status, evidence }) {
  if (status === "CONFIRMED" || status === "CONDITIONAL") {
    const [, call, text] = evidence.match(/([\w.()]+) received: ([\s\S]*)$/) || [null, "The call", evidence];
    return [
      make("p", {}, make("span", { class: "wrong" }, status === "CONFIRMED" ? "The attack works. " : "The attack works if a caller passes in attacker input. "),
        make("code", {}, call), " would have received:"),
      make("pre", {}, text),
      make("p", { class: "kind" }, "AIVX7 only marks the attack text. Nothing was executed."),
    ];
  }
  return [make("p", {}, "No attack got through: " + evidence + ". That does not prove the code is safe.")];
}

function passed({ name, status, attacks }) {
  if (status !== "pass") return "";
  return { syntax: "It is valid Python.", program: "It is still the same program.", security: "A new scan no longer finds the problem.", effect: "It still does its job with harmless input.", exploit: `${attacks} variations of the attack fail.` }[name];
}

function fixed({ status, code: patched, diff, checks }) {
  if (status === "NO_RULE") return [make("p", {}, "There is no automatic rule for this code. The command line can also ask a language model.")];
  const verdict = {
    VERIFIED: ["good", "The fix passed every check."], PARTIAL: ["", "The fix helps, but did not pass every check."],
    REJECTED: ["wrong", "The automatic fix was rejected by the checks."],
  }[status];
  const line = (l) => make("span", { class: l[0] === "+" ? "add" : l[0] === "-" ? "del" : "same" }, l || " ");
  return [
    make("p", {}, make("span", { class: verdict[0] }, verdict[1])),
    make("pre", {}, ...diff.filter((l) => !l.startsWith("@@")).map(line)),
    make("ul", { class: "checks" }, ...checks.map((c) => make("li", {}, passed(c) || c.message))),
    ...(status === "REJECTED" ? [] : [make("button", { onclick: () => { code.value = patched; numbers(); scan(); } }, "Use this fix and scan again")]),
  ];
}

$("example").append(...Object.keys(EXAMPLES).map((name) => make("option", {}, name)));
$("example").addEventListener("change", (e) => {
  code.value = EXAMPLES[e.target.value];
  numbers();
  list.replaceChildren();
  if (isReady) scan();
});
code.addEventListener("input", () => numbers());
code.addEventListener("scroll", () => { gutter.scrollTop = code.scrollTop; });
scanButton.addEventListener("click", scan);
code.value = Object.values(EXAMPLES)[0];
numbers();
start();
