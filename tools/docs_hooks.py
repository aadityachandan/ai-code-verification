"""MkDocs hook for the "try it" page: adds the scanner and Pyodide (Python for WebAssembly), so that
the page loads nothing from other sites.

    python tools/docs_hooks.py      # the same for docs/try/, to open it with any local web server
"""

import base64
import hashlib
import io
import os
import tarfile
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEFT_OUT = {"__pycache__", "static", "api", "platform"}  # not used by aiverify/browser.py
PYODIDE = "https://registry.npmjs.org/pyodide/-/pyodide-314.0.8.tgz"
SHA512 = "74Wq1kXOC+CCEzAfxuRAO701nAcCMLjf8NrwvWpu8S41dVMXwXmLQ05dYB+F4e46AdnGo0oq7YHSVUpHsoarLQ=="
NEEDED = {"pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"}


def pack_scanner(folder: str) -> None:
    with zipfile.ZipFile(os.path.join(folder, "aiverify.zip"), "w", zipfile.ZIP_DEFLATED) as archive:
        for parent, folders, files in os.walk(os.path.join(ROOT, "aiverify")):
            folders[:] = sorted(f for f in folders if f not in LEFT_OUT)
            for name in sorted(files):
                if name.endswith((".py", ".json")):
                    path = os.path.join(parent, name)
                    archive.write(path, os.path.relpath(path, ROOT))


def add_pyodide(folder: str) -> None:
    target = os.path.join(folder, "pyodide")
    if os.path.isdir(target) and NEEDED <= set(os.listdir(target)):
        return
    with urllib.request.urlopen(PYODIDE, timeout=120) as response:  # noqa: S310 - fixed https address
        data = response.read()
    if base64.b64encode(hashlib.sha512(data).digest()).decode() != SHA512:
        raise RuntimeError("The Pyodide download does not have the expected checksum")
    os.makedirs(target, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for name in NEEDED:
            with open(os.path.join(target, name), "wb") as f:
                f.write(archive.extractfile(f"package/{name}").read())


def on_post_build(config, **_):
    folder = os.path.join(config["site_dir"], "try")
    pack_scanner(folder)
    add_pyodide(folder)


if __name__ == "__main__":
    here = os.path.join(ROOT, "docs", "try")
    pack_scanner(here)
    add_pyodide(here)
    print(f"{here} is ready")
