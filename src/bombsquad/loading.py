"""The modules a published package exposes, which run when another program loads it: an
npm package's `main` and `exports`, and a Python distribution's top-level packages and
modules. Only their load-time code counts: top-level code and the functions it calls, not
other function bodies."""

from __future__ import annotations

import json
from pathlib import Path

from bombsquad.code.common import CodeHit
from bombsquad.discovery import node_target, target_path
from bombsquad.model import EntryPoint, Region

NPM_MAIN = "main module"
PYTHON_IMPORT = "package import"
LOAD_KINDS = frozenset({NPM_MAIN, PYTHON_IMPORT})
NPM_TRIGGER = "require or import of the package"
PYTHON_TRIGGER = "import of the package"
NOT_PACKAGES = frozenset({"test", "tests", "testing", "doc", "docs", "example", "examples",
                          "benchmark", "benchmarks", "script", "scripts", "build", "dist",
                          "tools", "bin", "site-packages", "node_modules"})
NOT_MODULES = frozenset({"setup.py", "conftest.py", "noxfile.py", "fabfile.py", "tasks.py",
                         "manage.py", "__main__.py"})
PYTHON_MARKERS = ("setup.py", "pyproject.toml", "setup.cfg", "PKG-INFO")
MAX_MODULES = 20
START = Region(1, 1, 1, 1)


def counts_on_load(hit: CodeHit) -> bool:
    """A hit that runs when the module loads. Loading a network or process module is not
    using it: `import requests` and `require('https')` alone do not count."""
    if hit.load_time is not True:
        return False
    first = hit.via[0] if hit.via else ""
    return not (hit.rule_id in ("BS-NET-003", "BS-PRC-001")
                and first.startswith(("imports", "loads the")))


def _exports(value) -> list[str]:
    """The files named in package.json `exports`, under any condition."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [path for item in value.values() for path in _exports(item)]
    if isinstance(value, list):
        return [path for item in value for path in _exports(item)]
    return []


def npm_modules(root: Path, display) -> list[tuple[EntryPoint, Path, str]]:
    manifest = root / "package.json"
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    name = data.get("name") if isinstance(data.get("name"), str) else root.name
    words = [w for w in [data.get("main"), *_exports(data.get("exports"))]
             if isinstance(w, str) and w and not w.endswith((".json", ".node", ".css"))]
    out: list[tuple[EntryPoint, Path, str]] = []
    seen: set[Path] = set()
    for word in words or ["."]:
        path = target_path(root, word) or node_target(root, word)
        if path is None or path in seen or path.suffix.lower() not in (".js", ".cjs", ".mjs"):
            continue
        seen.add(path)
        entry = EntryPoint("npm", NPM_MAIN, NPM_TRIGGER, display(manifest), START,
                           f"require('{name}')")
        out.append((entry, path, "javascript"))
        if len(out) >= MAX_MODULES:
            break
    return out


def _python_root(root: Path) -> Path | None:
    """The folder laid out as installed: a release unpacked as `wheel/` and `sdist/` is read
    from its wheel, else its sdist, so the same code is not read twice."""
    for folder in (root / "wheel", root / "sdist", root):
        if folder.is_dir() and (any((folder / m).exists() for m in PYTHON_MARKERS)
                                or any(folder.glob("*.dist-info"))):
            return folder
    return None


def python_modules(root: Path, display) -> list[tuple[EntryPoint, Path, str]]:
    found = _python_root(root)
    if found is None:
        return []
    out: list[tuple[EntryPoint, Path, str]] = []
    for base in (found, found / "src"):
        if not base.is_dir():
            continue
        for path in sorted(base.iterdir()):
            name = path.name
            if name.startswith((".", "_")) or name.lower() in NOT_PACKAGES:
                continue
            if path.is_dir() and (path / "__init__.py").is_file():
                module, target = name, path / "__init__.py"
            elif path.is_file() and path.suffix == ".py" and name not in NOT_MODULES and (
                    not name.startswith("test_") and not name.endswith("_test.py")):
                module, target = path.stem, path
            else:
                continue
            entry = EntryPoint("python", PYTHON_IMPORT, PYTHON_TRIGGER, display(target),
                               START, f"import {module}")
            out.append((entry, target.resolve(), "python"))
            if len(out) >= MAX_MODULES:
                return out
    return out


def package_modules(root: Path, display) -> list[tuple[EntryPoint, Path, str]]:
    return npm_modules(root, display) + python_modules(root, display)
