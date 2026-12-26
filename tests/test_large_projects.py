"""Scanning large projects: bounded source labels and the result cache."""

import json

from aiverify import cli
from aiverify.analyzer.engine import detect_project


def test_source_labels_do_not_grow_with_every_file_they_cross():
    # Seen on SaltStack: each hop added " [file:line]" to every label, until memory ran out.
    n = 12
    files = {"m0.py": "import os\ndef f(x):\n    os.system(x)\n    import m1\n    m1.f(x)\n    m1.g(x)\n"}
    for i in range(1, n):
        nxt = (i + 1) % n
        files[f"m{i}.py"] = (f"import m{nxt}\ndef f(x):\n    m{nxt}.f(x)\n    m{nxt}.g(x)\n"
                             f"def g(x):\n    m{nxt}.f(x)\n    m{nxt}.f(x)\n")
    files["m0.py"] += "def g(x):\n    m1.f(x)\n"
    files["main.py"] = "import m1\nm1.f(input())\n"
    out = detect_project(files, ".")
    found = [i for i in out["m0.py"]["issues"] if i["type"] == "CommandInjection"]
    assert found and found[0]["sources"] == ["input() [main:2]"]
    assert max(len(e["from"]) for a in out.values() for e in a["flow_edges"]) < 60


def project(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "ask.py").write_text("def ask():\n    return input()\n")
    (root / "main.py").write_text("import os\nfrom ask import ask\nos.system(ask())\n")
    return root


def types(out):
    return sorted((f.replace("\\", "/").split("/")[-1], i["type"]) for f, a in out.items() for i in a["issues"])


def test_cache_is_used_only_while_nothing_changed(tmp_path, monkeypatch):
    root, cache = project(tmp_path), str(tmp_path / "cache")
    runs = []
    real = cli.detect_project
    monkeypatch.setattr(cli, "detect_project", lambda *a: runs.append(1) or real(*a))
    first = cli.project_analyses([str(root)], cache_dir=cache)
    assert types(first) == [("main.py", "CommandInjection")]
    assert cli.project_analyses([str(root)], cache_dir=cache) == json.loads(json.dumps(first))
    assert len(runs) == 1
    (root / "ask.py").write_text("def ask():\n    return 'ls'\n")  # changes the result of main.py
    assert ("main.py", "CommandInjection") not in types(cli.project_analyses([str(root)], cache_dir=cache))
    monkeypatch.setattr(cli, "_engine_id", lambda: "a newer scanner")
    cli.project_analyses([str(root)], cache_dir=cache)
    assert len(runs) == 3


def test_damaged_cache_is_ignored(tmp_path):
    root, cache = project(tmp_path), tmp_path / "cache"
    cli.project_analyses([str(root)], cache_dir=str(cache))
    for f in cache.iterdir():
        f.write_text("{")
    assert types(cli.project_analyses([str(root)], cache_dir=str(cache))) == [("main.py", "CommandInjection")]
