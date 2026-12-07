#!/usr/bin/env python3
"""Mutation-test chosen functions of one netstate module with mutmut 3.

A development tool, never shipped (the wheel carries netstate/ only). It
copies the tracked tree into a work directory, fences every top-level
function and class of the module that is not a target inside
`# pragma: no mutate start` / `end`, writes mutmut's configuration into the
copy's pyproject.toml only, runs mutmut there and prints the result per
function. Fencing is what makes collector.py workable: unfenced, mutmut
writes every mutant of the whole 6.8k-line module into one file.

    pip install -c constraints/dev.txt hypothesis mutmut pytest
    python tools/mutation_run.py netstate/collector.py redact _secret_line \\
        --tests tests/test_collector_redaction.py tests/test_redaction_battery.py

mutmut 3 mutates code inside functions only. A module-level `re.compile`
is never mutated, so a score from this tool says nothing about a regex
written as a module constant; tests/test_parser_fuzz.py covers those with
properties instead.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def fence(source: str, targets: set[str]) -> str:
    """The module with every top-level definition not in ``targets`` fenced off from mutation."""
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    spans = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name not in targets:
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            spans.append((start, node.end_lineno))
    missing = targets - {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    if missing:
        raise SystemExit(f"no top-level definition named {sorted(missing)}")
    for start, end in reversed(spans):
        lines.insert(end, "# pragma: no mutate end\n")
        lines.insert(start - 1, "# pragma: no mutate start\n")
    return "".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("module", help="repository-relative path, e.g. netstate/readers.py")
    parser.add_argument("functions", nargs="+", help="top-level functions or classes to mutate")
    parser.add_argument("--tests", nargs="+", required=True, help="test files mutmut runs against each mutant")
    parser.add_argument("--work", help="work directory (default: a new temporary one, kept)")
    parser.add_argument("--max-children", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    parser.add_argument("--show", action="store_true", help="print the diff of every survivor")
    args = parser.parse_args(argv)

    work = Path(args.work or tempfile.mkdtemp(prefix="netstate-mutation-"))
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    for name in filter(None, tracked.split("\0")):
        target = work / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
    module = work / args.module
    module.write_text(fence(module.read_text(encoding="utf-8"), set(args.functions)), encoding="utf-8")
    config = {
        "source_paths": [args.module],
        # Every tracked top-level entry: tests read NOTICE, README.md, the workflows.
        "also_copy": sorted({name.split("/")[0] for name in filter(None, tracked.split("\0"))} | {".git"}),
        "pytest_add_cli_args_test_selection": list(args.tests),
        "pytest_add_cli_args": ["-q", "-p", "no:cacheprovider"],
    }
    with open(work / "pyproject.toml", "a", encoding="utf-8") as handle:
        handle.write("\n[tool.mutmut]\n" + "".join(f"{key} = {json.dumps(value)}\n" for key, value in config.items()))
    # The hygiene tests read `git ls-files`, so the copy is a repository too.
    git = ["git", "-c", "user.name=mutation", "-c", "user.email=mutation@example.com"]
    subprocess.run(["git", "init", "-q", "."], cwd=work, check=True)
    subprocess.run(["git", "add", "-A"], cwd=work, check=True)
    subprocess.run(git + ["commit", "-q", "-m", "mutation copy"], cwd=work, check=True)

    mutmut = [sys.executable, "-m", "mutmut"]
    with open(work / "mutmut-run.log", "w", encoding="utf-8") as log:
        subprocess.run(mutmut + ["run", "--max-children", str(args.max_children)], cwd=work,
                       stdout=log, stderr=subprocess.STDOUT, check=False)
    listed = subprocess.run(mutmut + ["results", "--all", "true"], cwd=work, capture_output=True, text=True).stdout
    per_function: dict[str, Counter] = defaultdict(Counter)
    survivors = []
    for line in listed.splitlines():
        found = re.match(r"\s*(\S+__mutmut_\d+): (.+)$", line)
        if not found:
            continue
        name, status = found.group(1), found.group(2).strip()
        function = re.sub(r"^.*\.x[_ǁ]", "", name.split("__mutmut_")[0])
        per_function[function][status] += 1
        if status in ("survived", "no tests"):
            survivors.append(name)
    total = Counter()
    for function, counts in sorted(per_function.items()):
        total.update(counts)
        print(f"{function:40s} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    killed = total["killed"] + total["timeout"]
    print(f"{'TOTAL':40s} " + " ".join(f"{k}={v}" for k, v in sorted(total.items())))
    if total and total["not checked"] == sum(total.values()):
        tail = (work / "mutmut-run.log").read_text(encoding="utf-8", errors="replace")[-3000:]
        print("mutmut checked nothing; the end of its log:\n" + tail.replace("\r", "\n"))
        return 1
    if total:
        print(f"score {killed}/{sum(total.values())} = {100 * killed / sum(total.values()):.1f}%  (work: {work})")
    if args.show:
        for name in survivors:
            print(subprocess.run(mutmut + ["show", name], cwd=work, capture_output=True, text=True).stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
