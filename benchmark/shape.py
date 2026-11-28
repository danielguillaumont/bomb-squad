"""How a package's code is written, as counts, for finding why a static rule missed what
detonation saw. The code is parsed, never run. Only counts, rule IDs and
program base names are kept: no code, strings, paths or commands, which are sample content.
"""

from __future__ import annotations

import ast
import json
import re
from collections import Counter
from pathlib import Path

from benchmark.detonation import PROGRAM_NAME
from bombsquad.code.javascript import _Analysis, _string_value, _text, _walk
from bombsquad.code.shell import command_words
from bombsquad.discovery import program_name

SUFFIXES = (".js", ".cjs", ".mjs")
MAX_FILES = 200
MAX_BYTES = 2_000_000
HOOKS = ("preinstall", "install", "postinstall", "prepare")
SPAWNS = frozenset({"spawn", "spawnSync", "execFile", "execFileSync", "fork"})
COMMANDS = re.compile(r"\b(hostname|whoami|uname|id|curl|wget|nslookup|ping)\b")
OBFUSCATED = re.compile(r"_0x[0-9a-fA-F]{3,}")


def hook_programs(root: Path) -> dict[str, int]:
    """Base names of the programs the package's install hooks run."""
    try:
        scripts = json.loads((root / "package.json").read_text(encoding="utf-8"))["scripts"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    counts: Counter[str] = Counter()
    for hook in HOOKS:
        command = scripts.get(hook) if isinstance(scripts, dict) else None
        if not isinstance(command, str):
            continue
        for words in command_words(command):
            if words:
                name = program_name(words[0])
                counts[name if PROGRAM_NAME.fullmatch(name) else "(other)"] += 1
    return dict(sorted(counts.items()))


def _last_name(analysis: _Analysis, function) -> str | None:
    if function.type == "identifier":
        return _text(function)
    if function.type == "member_expression":
        prop = function.child_by_field_name("property")
        return _text(prop) if prop is not None else None
    if function.type == "subscript_expression":
        return analysis.fold(function.child_by_field_name("index"))
    return None


def _count_file(text: str, name: str, counts: Counter[str]) -> None:
    analysis = _Analysis(text, name)
    result = analysis.run()
    rules = {hit.rule_id for hit in result.hits}
    counts["files"] += 1
    counts["files_with_syntax_errors"] += analysis.tree.root_node.has_error
    counts["files_with_process_rule"] += "BS-PRC-001" in rules
    counts["files_with_network_rule"] += "BS-NET-003" in rules
    obfuscated = set()
    for node in _walk(analysis.tree.root_node):
        kind = node.type
        if kind == "identifier" and OBFUSCATED.fullmatch(_text(node)):
            obfuscated.add(_text(node))
        if kind == "string_fragment":
            fragment = _text(node)
            if "child_process" in fragment:
                exact = _string_value(node.parent) in ("child_process", "node:child_process")
                counts["process_module_strings" if exact else
                       "process_module_in_longer_strings"] += 1
            if COMMANDS.search(fragment):
                counts["strings_naming_recon_commands"] += 1
        if kind == "identifier" and _text(node) == "require":
            parent = node.parent
            if parent is not None and not (parent.type == "call_expression"
                                           and parent.child_by_field_name("function") == node):
                counts["require_used_as_value"] += 1
        if kind == "new_expression":
            constructor = node.child_by_field_name("constructor")
            if constructor is not None and _text(constructor) == "Function":
                counts["function_constructors"] += 1
        if kind != "call_expression":
            continue
        function = node.child_by_field_name("function")
        if function is None:
            continue
        args = node.child_by_field_name("arguments")
        first = args.named_children[0] if args is not None and args.named_children else None
        if analysis.is_require(function):
            counts["require_calls"] += 1
            if first is not None and analysis.fold(first) is None:
                counts["require_not_worked_out"] += 1
            continue
        last = _last_name(analysis, function)
        if last == "eval":
            counts["eval_calls"] += 1
        if last in ("exec", "execSync") or last in SPAWNS:
            group = "exec" if last in ("exec", "execSync") else "spawn"
            traced = analysis.resolve(function).split(".")[0] in ("child_process",
                                                                   "node:child_process")
            counts[f"{group}_calls_{'traced' if traced else 'not_traced'}"] += 1
    counts["obfuscator_names"] += len(obfuscated)


NETWORK_CALLS = ("urllib.request.", "urllib3.", "requests.", "httpx.", "aiohttp.",
                 "http.client.", "socket.", "ftplib.", "smtplib.", "telnetlib.")
PROCESS_CALLS = ("subprocess.", "os.system", "os.popen", "os.exec", "os.spawn",
                 "pty.spawn", "commands.")
CODE_CALLS = ("exec", "eval", "compile", "builtins.exec", "builtins.eval")


def _kind(name: str | None) -> str | None:
    if not name:
        return None
    if name.startswith(NETWORK_CALLS):
        return "network"
    if name.startswith(PROCESS_CALLS):
        return "process"
    if name in CODE_CALLS:
        return "code"
    return None


def _dotted(node: ast.AST, names: dict[str, str]) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(names.get(node.id, node.id))
    return ".".join(reversed(parts))


def _calls(body: list[ast.AST], names: dict[str, str]) -> list[str | None]:
    """Dotted names of the calls in this code, not entering function or class bodies."""
    out = []
    pending = list(body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Call):
            out.append(_dotted(node.func, names))
        pending.extend(ast.iter_child_nodes(node))
    return out


def _python_file(text: str, counts: Counter[str], is_setup: bool) -> None:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        counts["files_not_parsed"] += 1
        return
    names: dict[str, str] = {}  # local name -> module or module.member
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    functions = {node.name: node for node in ast.walk(tree)
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    where = "setup_py" if is_setup else "module_level"
    for name in _calls(list(getattr(tree, "body", [])), names):
        kind = _kind(name)
        if kind:
            counts[f"{where}_{kind}_calls"] += 1
        if name in functions:
            counts[f"{where}_calls_to_own_functions"] += 1
            for inner in _calls(list(functions[name].body), names):
                kind = _kind(inner)
                if kind:
                    counts[f"{where}_{kind}_calls_one_function_down"] += 1
    for function in functions.values():
        for name in _calls(list(function.body), names):
            kind = _kind(name)
            if kind:
                counts[f"{'setup_py_' if is_setup else ''}in_functions_{kind}_calls"] += 1


def python_shape(root: Path) -> dict:
    """Counts for a PyPI package: network, process and exec calls in setup.py, in other
    files' module-level code, which runs on import, and inside functions."""
    counts: Counter[str] = Counter()
    for path in sorted(root.rglob("*.py")):
        if not path.is_file():
            continue
        if counts["files"] >= MAX_FILES:
            counts["files_skipped"] += 1
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > MAX_BYTES:
            counts["files_skipped"] += 1
            continue
        counts["files"] += 1
        is_setup = path.name == "setup.py" and path.parent == root
        counts["setup_py"] += is_setup
        counts["init_files"] += path.name == "__init__.py"
        _python_file(data.decode("utf-8", "replace"), counts, is_setup)
    return {"counts": {k: v for k, v in sorted(counts.items()) if v}}


def shape(root: Path) -> dict:
    counts: Counter[str] = Counter()
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SUFFIXES or (
                "node_modules" in path.relative_to(root).parts):
            continue
        if counts["files"] >= MAX_FILES:
            counts["files_skipped"] += 1
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > MAX_BYTES:
            counts["files_skipped"] += 1
            continue
        try:
            _count_file(data.decode("utf-8", "replace"), path.name, counts)
        except (RecursionError, ValueError):
            counts["files_failed"] += 1
    return {"hook_programs": hook_programs(root),
            "counts": {key: value for key, value in sorted(counts.items()) if value}}
