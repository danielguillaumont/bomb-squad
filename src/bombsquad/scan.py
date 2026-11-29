"""Scan files or pasted text and build a report.

A scan has three parts. Inventory finds entry points: things that run without anyone
choosing to run them, such as npm install scripts or Python .pth lines. The analyzers
then read the code those entry points run, following local JavaScript imports, and the
code embedded in them (`node -e`, `python -c`, PowerShell command lines). Finally,
findings reachable from one entry point are correlated: reading secrets and talking to
the network from the same entry point is reported on its own.

PowerShell files are analysed wherever they are, as in Bomb Squad 1. JavaScript, Python
and shell files are analysed when an entry point reaches them or when they are named on
the command line, so ordinary application code does not drown the report.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from bombsquad import __version__
from bombsquad.catalogue import ALL_RULES
from bombsquad.code.common import CodeHit, Snippet, clip, hidden_characters, whitespace_padding
from bombsquad.code.javascript import analyze_javascript
from bombsquad.code.python import analyze_python
from bombsquad.code.shell import analyze_shell
from bombsquad.discovery import LANGUAGE_BY_SUFFIX, Discovery
from bombsquad.inventory import NESTED_SETUP, NPM_PREPARE, discover, is_detected, surface
from bombsquad.loading import LOAD_KINDS, counts_on_load, package_modules
from bombsquad.model import EntryPoint, FileResult, Finding, Level, Region, ScanReport
from bombsquad.powershell.analyze import Source, analyze_tagged
from bombsquad.powershell.parser import ParserUnavailable
from bombsquad.sources import (
    POWERSHELL_SUFFIXES,
    InputError,
    collect_files,
    display_path,
    read_source,
)
from bombsquad.textpos import Positions

STDIN_PATH = "<stdin>"
MAX_IMPORT_DEPTH = 5
MAX_FOLLOWED_FILES = 500
MAX_SNIPPET_DEPTH = 3
JS_RESOLVE_SUFFIXES = (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")

# Files whose text is checked for hidden characters and whitespace padding.
TEXT_SUFFIXES = frozenset({
    *LANGUAGE_BY_SUFFIX, ".psd1", ".json", ".jsonc", ".toml", ".yml", ".yaml", ".cfg", ".ini",
    ".pth", ".gyp", ".md", ".mdc", ".txt", ".zsh", ".fish", ".cmd", ".bat", ".rb", ".go", ".rs",
    ".java", ".kt", ".cs", ".php", ".lua", ".vue", ".svelte", ".html", ".css",
})
TEXT_NAMES = frozenset({"makefile", "dockerfile", "justfile", ".npmrc", ".yarnrc", ".cursorrules",
                        ".windsurfrules", ".clinerules"})

NOT_RUN_FROM_PACKAGE = ("Found in a published package, where installing it does not run "
                        "this. It runs only where the package's files are used as a "
                        "project or repository, so it is reported at info.")


# Reading the environment or credentials, or evaluating text, is common in libraries as
# they load, so on load alone these are reported at info. Sending what was read is
# BS-EX-001 and keeps its level.
READ_ON_LOAD = frozenset({"BS-CR-001", "BS-ENV-001", "BS-DE-006"})
READ_ON_LOAD_NOTE = ("Found in code that runs when a program loads the package, and nothing "
                     "that runs on install reaches it. Libraries often do this as they load, "
                     "so on its own it is reported at info. If the same code also sends "
                     "data, BS-EX-001 reports it.")

NOT_REACHED_IN_PACKAGE = ("Found in a published package, in a PowerShell file that no entry "
                          "point runs, so installing does not run it. It is reported at info.")


def runs_on_install(surface: str, kind: str, trigger: str) -> bool:
    """Whether installing a published package, or starting Python with it installed, runs
    an entry point of this surface, kind and trigger. Workflows, git hooks, editor and agent
    settings, conftest.py, and a setup.py below the project root do not run: they belong to
    the project the package was built from, or are modules that happen to share the name.
    Nor do npm `prepare` scripts, which npm runs for a local or git install, not for a
    package installed from the registry."""
    if surface == "npm":
        return trigger != NPM_PREPARE
    return surface == "python" and kind not in ("conftest.py", NESTED_SETUP)


def runs_from_package(entry: EntryPoint) -> bool:
    """Whether a published package runs this entry point: on install, or when a program
    loads the package."""
    return entry.kind in LOAD_KINDS or runs_on_install(entry.surface, entry.kind,
                                                       entry.trigger)


PROSE_SUFFIXES = frozenset({".md", ".markdown", ".txt", ".rst"})
SECRET_RULES = frozenset({"BS-CR-001", "BS-ENV-001", "BS-AG-003"})
IDENTITY_RULES = frozenset({"BS-RC-002"})
NETWORK_RULES = frozenset({"BS-NET-001", "BS-NET-002", "BS-NET-003", "BS-AG-004"})


@dataclass
class _File:
    """One file read from disk, with what its analyzer found."""

    path: Path
    shown: str
    text: str
    language: str
    hits: list[CodeHit] = field(default_factory=list)
    snippets: list[Snippet] = field(default_factory=list)
    imports: list[Path] = field(default_factory=list)
    entries: list[EntryPoint] = field(default_factory=list)  # entry points that reach it
    load_hits: list[CodeHit] = field(default_factory=list)  # network calls run on load
    named: bool = False  # named on the command line


@dataclass
class _Tagged:
    finding: Finding
    entries: tuple[EntryPoint, ...]
    unit: str  # correlation unit for findings no entry point reaches


class _Scan:
    def __init__(self, package: bool = False) -> None:
        self.package = package
        self.results: dict[str, FileResult] = {}
        self.files: dict[Path, _File] = {}
        self.texts: dict[Path, str] = {}
        self.encodings: dict[str, str] = {}  # shown path -> encoding
        self.found = Discovery()
        self.tagged: list[_Tagged] = []
        self.powershell: list[Source] = []
        self.files_read = 0
        self.roots: list[Path] = []

    # Reading -----------------------------------------------------------------------------

    def read(self, path: Path) -> str | None:
        key = path.resolve()
        if key in self.texts:
            return self.texts[key]
        shown = display_path(path)
        try:
            text, encoding = read_source(path)
        except (InputError, OSError) as exc:
            self.result(shown, LANGUAGE_BY_SUFFIX.get(path.suffix.lower(), "unknown"),
                        "unreadable").notes.append(str(exc))
            return None
        self.texts[key] = text
        self.encodings[shown] = encoding
        self.files_read += 1
        return text

    def result(self, shown: str, language: str, status: str = "analysed") -> FileResult:
        if shown not in self.results:
            self.results[shown] = FileResult(shown, language, status,
                                             encoding=self.encodings.get(shown))
        return self.results[shown]

    def inside_roots(self, path: Path) -> bool:
        for root in self.roots:
            try:
                path.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    # Analysis ----------------------------------------------------------------------------

    def analyse_file(self, path: Path, language: str, named: bool = False) -> _File | None:
        key = path.resolve()
        if key in self.files:
            self.files[key].named |= named
            return self.files[key]
        text = self.read(key)
        if text is None:
            return None
        item = _File(key, display_path(key), text, language, named=named)
        self.files[key] = item
        self.result(item.shown, language)
        if language == "javascript":
            js = analyze_javascript(text, item.shown)
            item.hits, item.snippets = js.hits, js.snippets
            item.load_hits = js.load_network_calls
            item.imports = [p for p in (self.resolve_import(key, spec)
                                        for spec in js.relative_imports) if p]
            self.results[item.shown].notes.extend(js.notes)
        elif language == "python":
            py = analyze_python(text)
            item.hits, item.snippets = py.hits, py.snippets
            item.load_hits = py.load_network_calls
            item.imports = list(dict.fromkeys(
                p for module, level in py.imports
                for p in self.resolve_python_import(key, module, level)))
            for relative, held in py.exec_files:
                target = (key.parent / relative).resolve()
                if target.is_file() and self.inside_roots(target):
                    item.imports.append(target)  # analysed as part of what runs this
                else:
                    item.hits.append(held)
            self.results[item.shown].notes.extend(py.notes)
        elif language == "shell":
            sh = analyze_shell(text)
            item.hits, item.snippets = sh.hits, sh.snippets
            self.results[item.shown].notes.extend(sh.notes)
        return item

    def resolve_import(self, importer: Path, spec: str) -> Path | None:
        base = (importer.parent / spec.split("?")[0]).resolve()
        candidates = [base, *(base.with_name(base.name + s) for s in JS_RESOLVE_SUFFIXES),
                      *(base / f"index{s}" for s in JS_RESOLVE_SUFFIXES)]
        for candidate in candidates:
            if candidate.is_file() and candidate.suffix.lower() in JS_RESOLVE_SUFFIXES and (
                    self.inside_roots(candidate)):
                return candidate
        return None

    def resolve_python_import(self, importer: Path, module: str, level: int) -> list[Path]:
        """Local files an import runs: each package's __init__.py on the way and the
        module itself. Absolute imports are looked up from the importer's folder upwards,
        as the folder of the script Python runs is first on its path."""
        if level:
            bases = [importer.parents[level - 1]] if level <= len(importer.parents) else []
        else:
            bases = []
            folder = importer.parent
            while self.inside_roots(folder) and len(bases) < MAX_IMPORT_DEPTH:
                bases.append(folder)
                folder = folder.parent
        parts = [p for p in module.split(".") if p] if module else []
        for base in bases:
            found = [base / "__init__.py"] if level and (base / "__init__.py").is_file() else []
            folder = base
            for i, part in enumerate(parts):
                if (folder / part / "__init__.py").is_file():
                    folder = folder / part
                    found.append(folder / "__init__.py")
                elif i == len(parts) - 1 and (folder / f"{part}.py").is_file():
                    found.append(folder / f"{part}.py")
                else:
                    break
            found = [f.resolve() for f in found if self.inside_roots(f.resolve())]
            if found:
                return found
        return []

    def follow(self, entry: EntryPoint, start: Path, language: str) -> None:
        """Analyse an entry point's target and the local files it imports."""
        frontier = [(start, language, 0)]
        visited: set[Path] = set()
        while frontier:
            path, lang, depth = frontier.pop(0)
            if path in visited:
                continue
            visited.add(path)
            if lang == "powershell":
                self.add_powershell_file(path, entry)
                continue
            if len(self.files) >= MAX_FOLLOWED_FILES:
                self.found.notes.append((entry.path, f"Stopped following imports after "
                                                     f"{MAX_FOLLOWED_FILES} files."))
                return
            item = self.analyse_file(path, lang)
            if item is None:
                continue
            if entry not in item.entries:
                item.entries.append(entry)
            if item.shown not in entry.targets:
                entry.targets.append(item.shown)
            if depth >= MAX_IMPORT_DEPTH:
                if item.imports:
                    self.results[item.shown].notes.append(
                        f"Imports more than {MAX_IMPORT_DEPTH} levels from {entry.path} "
                        "were not followed.")
                continue
            frontier.extend((p, lang, depth + 1) for p in item.imports)

    def add_powershell_file(self, path: Path, entry: EntryPoint | None) -> None:
        shown = display_path(path)
        for i, source in enumerate(self.powershell):
            if source.path == shown and source.anchor is None:
                entries = source.tag if entry is None or entry in source.tag else (
                    (*source.tag, entry))
                self.powershell[i] = Source(shown, source.text, tag=entries)
                return
        text = self.read(path)
        if text is None:
            return
        self.result(shown, "powershell")
        self.powershell.append(Source(shown, text, tag=(entry,) if entry else ()))

    # Snippets ----------------------------------------------------------------------------

    def snippet(self, shown: str, snippet: Snippet, entries: tuple[EntryPoint, ...],
                via: tuple[str, ...], anchor: Region | None, depth: int) -> None:
        """Analyse code embedded in a file. Findings point at where it is embedded: the
        exact line when the snippet is a verbatim block of the file, else its anchor."""
        anchor = anchor or snippet.region
        via = (*via, snippet.origin)

        def place(region: Region) -> Region:
            if snippet.offset is None:
                return anchor
            lines, columns = snippet.offset
            return Region(region.line + lines, region.column + columns,
                          region.end_line + lines, region.end_column + columns)

        self.result(shown, "unknown")
        if snippet.language == "powershell":
            self.powershell.append(Source(shown, snippet.text, anchor, via, entries))
            return
        snippets: list[Snippet] = []
        if snippet.language == "javascript":
            js = analyze_javascript(snippet.text, "snippet.js")
            hits = js.hits
            if js.relative_imports:
                self.results[shown].notes.append(
                    f"Code embedded at line {anchor.line} loads local files "
                    f"({', '.join(sorted(set(js.relative_imports)))}); they were not followed.")
        elif snippet.language == "python":
            hits = analyze_python(snippet.text).hits
        else:
            sh = analyze_shell(snippet.text)
            hits, snippets = sh.hits, sh.snippets
        for h in hits:
            self.add(h, shown, entries, via, place(h.region), unit=shown)
        if snippets and depth >= MAX_SNIPPET_DEPTH:
            self.results[shown].notes.append(
                f"Code nested more than {MAX_SNIPPET_DEPTH} levels deep at line {anchor.line} "
                "was not analysed.")
            return
        for inner in snippets:
            self.snippet(shown, inner, entries, via, place(inner.region), depth + 1)

    # Findings ----------------------------------------------------------------------------

    def add(self, hit: CodeHit, shown: str, entries: tuple[EntryPoint, ...],
            via: tuple[str, ...], anchor: Region | None, unit: str) -> None:
        rule = ALL_RULES[hit.rule_id]
        finding = Finding(rule, shown, anchor or hit.region, hit.evidence, hit.level or rule.level,
                          [*via, *hit.via], list(hit.limitations))
        self.tagged.append(_Tagged(finding, entries, unit))

    def text_rules(self, path: Path) -> None:
        key = path.resolve()
        text = self.texts.get(key)
        if text is None:
            return
        positions = Positions(text)
        hits = hidden_characters(text, positions)
        # Rendered Markdown and plain prose collapse whitespace, so padding hides nothing
        # from a reader there; agent instruction files are read raw, so they are checked.
        if key.suffix.lower() not in PROSE_SUFFIXES or surface(key) == "agent":
            hits += whitespace_padding(text, positions)
        if not hits:
            return
        shown = display_path(key)
        item = self.files.get(key)
        entries = tuple(item.entries) if item else ()
        for source in self.powershell:
            if source.path == shown and source.anchor is None:
                entries = tuple(source.tag)
        language = item.language if item else LANGUAGE_BY_SUFFIX.get(key.suffix.lower(), "text")
        self.result(shown, language)
        via = (entries[0].describe(),) if entries and entries[0].path != shown else ()
        for h in hits:
            self.add(h, shown, entries, via, None, unit=shown)

    def correlate(self) -> list[Finding]:
        """One BS-EX-001 per entry point (or unreached file) that reads secrets and has
        network access somewhere in the code it runs, and one BS-RC-001 for one that reads
        who and where it runs (BS-RC-002) and has network access.

        GitHub Actions entry points are left out: workflows and actions use tokens and the
        network by design, and the official toolkit reads the OIDC token variables. There,
        BS-GHA-006 looks at secrets sent from a step's own script instead."""
        units: dict[object, list[Finding]] = {}
        anchors: dict[object, EntryPoint | None] = {}
        for t in self.tagged:
            if t.entries:
                if all(e.surface == "github-actions" for e in t.entries):
                    continue
                for entry in t.entries:
                    if entry.surface == "github-actions":
                        continue
                    units.setdefault(id(entry), []).append(t.finding)
                    anchors[id(entry)] = entry
            else:
                units.setdefault(t.unit, []).append(t.finding)
                anchors.setdefault(t.unit, None)
        out: list[Finding] = []
        for key, findings in units.items():
            network = [f for f in findings if f.rule.id in NETWORK_RULES]
            for rule_id, collected in (("BS-EX-001", SECRET_RULES),
                                       ("BS-RC-001", IDENTITY_RULES)):
                secrets = [f for f in findings if f.rule.id in collected]
                if not secrets or not network or any(f.rule.id == rule_id for f in findings):
                    continue
                out.append(self.correlated(ALL_RULES[rule_id], anchors[key], secrets[0],
                                           network[0]))
        return out

    def correlated(self, rule, entry: EntryPoint | None, collected: Finding,
                   net: Finding) -> Finding:
        """A finding at the entry point for what its code collects and can send."""
        via = [f"collects: {collected.rule.title.lower()} at {collected.path}:"
               f"{collected.region.line} ({clip(collected.evidence)[:120]})",
               f"network: {net.rule.title.lower()} at {net.path}:{net.region.line} "
               f"({clip(net.evidence)[:120]})"]
        if entry is not None:
            finding = Finding(rule, entry.path, entry.region, clip(entry.runs), rule.level,
                              [entry.describe(), *via])
            if self.package and not runs_from_package(entry):
                _not_run(finding)
            return finding
        finding = Finding(rule, collected.path, collected.region, collected.evidence,
                          rule.level, via, ["No entry point was found that runs this file; "
                                            "it was scanned because it was named or is "
                                            "PowerShell."])
        if self.package:
            self.unreached_in_package(finding)
        return finding

    def unreached_in_package(self, finding: Finding) -> None:
        """In a published package, a finding no entry point reaches keeps its level only
        when it is about hidden content (BS-UC-001, BS-OB-001), which misleads a reviewer
        whether or not the file runs. Settings of a workflow, hook, editor or agent file
        and PowerShell files that nothing runs drop to info."""
        if finding.rule.id in ("BS-UC-001", "BS-OB-001"):
            return
        path = Path(finding.path)
        if surface(path) not in (None, "package"):
            _not_run(finding)
        elif path.suffix.lower() in POWERSHELL_SUFFIXES:
            _not_run(finding, NOT_REACHED_IN_PACKAGE)

    # Whole scan --------------------------------------------------------------------------

    def run(self, paths: list[Path], stdin_text: str | None) -> ScanReport:
        self.roots = [p.resolve() if p.is_dir() else p.resolve().parent for p in paths
                      if p.exists()]
        self.found.roots = self.roots
        files = collect_files(paths)
        for path, named in files:
            suffix = path.suffix.lower()
            if suffix in POWERSHELL_SUFFIXES:
                self.add_powershell_file(path, None)
            elif is_detected(path):
                text = self.read(path)
                if text is not None:
                    discover(path, display_path(path), text, self.found, display_path)
            elif named and suffix in LANGUAGE_BY_SUFFIX:
                self.analyse_file(path, LANGUAGE_BY_SUFFIX[suffix], named=True)
            elif named and (suffix in TEXT_SUFFIXES or path.name.lower() in TEXT_NAMES):
                if self.read(path) is not None:
                    self.result(display_path(path), "text").notes.append(
                        "Checked for hidden characters and whitespace padding only.")
            elif named:
                shown = display_path(path)
                self.results[shown] = FileResult(
                    shown, "unknown", "not_analysed",
                    notes=["Not a file type Bomb Squad analyses, and no entry point runs it."])

        for target in self.found.targets:
            self.follow(target.entry, target.path, target.language)
        if self.package:
            # The modules the package exposes run when a program loads it. Only their
            # load-time code counts (see loading.py).
            for root in self.roots:
                for entry, path, language in package_modules(root, display_path):
                    self.found.entry_points.append(entry)
                    self.follow(entry, path, language)
        for entry in self.found.entry_points:
            self.result(entry.path, "manifest")

        # Hits found by the analyzers, in files that were read whole.
        for item in self.files.values():
            entries = tuple(item.entries)
            loaded = tuple(e for e in entries if e.kind in LOAD_KINDS)
            others = tuple(e for e in entries if e.kind not in LOAD_KINDS)
            for h in item.hits:
                reach = others + loaded if counts_on_load(h) else others
                if entries and not reach:
                    continue  # only loading reaches this file, and this does not run then
                self.add(h, item.shown, reach, _via(reach, item.shown), None, unit=item.shown)
            if loaded:
                for h in item.load_hits:
                    self.add(h, item.shown, loaded, _via(loaded, item.shown), None,
                             unit=item.shown)
            on_load = {(h.region.line, h.region.column) for h in item.hits if counts_on_load(h)}
            for s in item.snippets:
                reach = others + loaded if (s.region.line, s.region.column) in on_load else others
                if entries and not reach:
                    continue
                self.snippet(item.shown, s, reach, _via(reach, item.shown), None, 1)
        for shown, hit, entry in self.found.hits:
            self.add(hit, shown, (entry,) if entry else (), (), None, unit=shown)
        for shown, s, entry in self.found.snippets:
            self.snippet(shown, s, (entry,), (entry.describe(),), None, 1)
        for shown, note in self.found.notes:
            self.result(shown, "manifest").notes.append(note)

        for path, _ in files:
            if path.suffix.lower() in TEXT_SUFFIXES or path.name.lower() in TEXT_NAMES or (
                    path.resolve() in self.files):
                if path.resolve() not in self.texts:
                    try:
                        text, encoding = read_source(path)
                    except (InputError, OSError):
                        continue  # too large or unreadable; not part of any entry point
                    self.texts[path.resolve()] = text
                    self.encodings[display_path(path)] = encoding
                    self.files_read += 1
                self.text_rules(path)

        if stdin_text is not None:
            self.results[STDIN_PATH] = FileResult(STDIN_PATH, "powershell", "analysed",
                                                  encoding="utf-8")
            self.powershell.append(Source(STDIN_PATH, stdin_text, tag=()))

        parser_info: dict | None = None
        ps_findings: list = []
        if self.powershell:
            try:
                parser_info, ps_findings = analyze_tagged(self.powershell, self.results)
            except ParserUnavailable as exc:
                # A PowerShell file that was asked for still needs a parser. PowerShell
                # embedded in a workflow, task or agent file is noted instead.
                if any(s.anchor is None for s in self.powershell):
                    raise
                for s in self.powershell:
                    self.result(s.path, "unknown").notes.append(
                        f"PowerShell embedded at line {s.anchor.line} was not analysed: {exc}")
            for finding, entries in ps_findings:
                entries = tuple(entries or ())
                first = entries[0].describe() if entries else None
                if first and entries[0].path != finding.path and finding.via[:1] != [first]:
                    finding.via.insert(0, first)
                self.tagged.append(_Tagged(finding, entries, finding.path))
            if parser_info and parser_info.get("edition") == "Desktop":
                for r in self.results.values():
                    if r.parse_errors:
                        r.notes.append(
                            "Parsed with Windows PowerShell 5.1, which rejects PowerShell 7 "
                            "syntax such as && and ternaries. Install pwsh to parse it as "
                            "PowerShell 7.")

        if self.package:
            for t in self.tagged:
                if t.entries:
                    running = [e for e in t.entries if runs_from_package(e)]
                    if not running:
                        _not_run(t.finding)
                    elif t.finding.rule.id in READ_ON_LOAD and all(
                            e.kind in LOAD_KINDS for e in running):
                        _not_run(t.finding, READ_ON_LOAD_NOTE)
                else:
                    self.unreached_in_package(t.finding)
        findings = _dedupe([t.finding for t in self.tagged]) + self.correlate()
        if self.found.expressions:
            for f in findings:
                f.evidence = _restore(f.evidence, self.found.expressions)
                f.via = [_restore(step, self.found.expressions) for step in f.via]
        findings.sort(key=lambda f: (f.path, f.region.line, f.region.column, f.rule.id))
        for f in findings:
            if f.path not in self.results:
                self.result(f.path, "unknown")
        ordered = sorted(self.results.values(), key=lambda r: r.path)
        return ScanReport(__version__, ordered, findings,
                          {"name": "PowerShell", **parser_info} if parser_info else None,
                          self.found.entry_points, self.files_read)


def _via(entries: tuple[EntryPoint, ...], shown: str) -> tuple[str, ...]:
    return (entries[0].describe(),) if entries and entries[0].path != shown else ()


def _restore(text: str, expressions: dict[str, str]) -> str:
    """Put back the ${{ }} expressions that placeholders stood in for while parsing."""
    if "_BS" not in text:
        return text
    for token in sorted((t for t in expressions if t in text), key=len, reverse=True):
        text = text.replace(token, expressions[token])
    return text


def _not_run(finding: Finding, note: str = NOT_RUN_FROM_PACKAGE) -> None:
    finding.level = Level.INFO
    if note not in finding.limitations:
        finding.limitations.append(note)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop exact repeats: the same rule at the same place with the same evidence."""
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule.id, f.path, f.region, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def scan(paths: list[Path] | None = None, stdin_text: str | None = None,
         package: bool = False) -> ScanReport:
    """Scan files and directories, and optionally pasted PowerShell. `package`: the paths
    are a published package, so only what installing it runs keeps its level."""
    return _Scan(package).run(paths or [], stdin_text)


__all__ = ["STDIN_PATH", "scan"]
