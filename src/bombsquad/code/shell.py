"""Shell analysis with tree-sitter-bash: npm scripts, hook scripts, `run:` steps.

The script is parsed, never run. Code embedded with `node -e`, `python -c` or a
PowerShell command line is returned as snippets for the matching analyzer.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from functools import cache

import tree_sitter
import tree_sitter_bash

from bombsquad.code.common import CodeHit, Snippet, clip, credential_reference
from bombsquad.model import Region
from bombsquad.textpos import Positions

DOWNLOADERS = frozenset({"curl", "wget", "fetch", "aria2c", "iwr", "invoke-webrequest"})
NETWORK_TOOLS = DOWNLOADERS | {"nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp",
                               "ftp", "rsync"}
INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python3",
                          "node", "nodejs", "bun", "deno", "perl", "ruby", "php", "pwsh",
                          "powershell", "iex", "source", ".", "eval"})
WRAPPERS = frozenset({"sudo", "doas", "env", "exec", "command", "nohup", "time", "nice"})
DECODERS = frozenset({"base64", "base32", "xxd", "openssl", "gunzip", "zcat", "uudecode"})
# Commands that print who and where the code runs, and the tools that can send it.
IDENTITY_COMMANDS = frozenset({"hostname", "whoami", "id", "uname", "pwd", "ifconfig", "ip",
                               "logname", "hostnamectl", "who", "users"})
IDENTITY_VARIABLES = frozenset({"USER", "LOGNAME", "USERNAME", "HOSTNAME"})
SENDERS = NETWORK_TOOLS | {"nslookup", "dig", "host", "ping"}


@cache
def _parser() -> tree_sitter.Parser:
    return tree_sitter.Parser(tree_sitter.Language(tree_sitter_bash.language()))


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _unquote(word: str) -> str:
    """The word as the program receives it, for simple quoted and unquoted words."""
    if len(word) >= 2 and word[0] == word[-1] == "'":
        return word[1:-1]
    if len(word) >= 2 and word[0] == word[-1] == '"':
        # Inside double quotes a backslash escapes only $ ` " \ and newline.
        return re.sub(r'\\([$`"\\\n])', r"\1", word[1:-1])
    if "\\" in word and not word.startswith(("'", '"')):
        return re.sub(r"\\(.)", r"\1", word)
    return word


def _words(command) -> list[str]:
    """Command name (after wrappers such as sudo or env VAR=x) and its arguments."""
    words = [_unquote(_text(c)) for c in command.named_children
             if c.type not in ("variable_assignment", "file_redirect", "heredoc_redirect",
                               "herestring_redirect")]
    while words and (words[0].rsplit("/", 1)[-1] in WRAPPERS):
        words = words[1:]
        while words and ("=" in words[0] and not words[0].startswith("-")
                         or words[0].startswith("-")):
            words = words[1:]
    return words


def _name(command) -> str:
    words = _words(command)
    return words[0].rsplit("/", 1)[-1].lower() if words else ""


def _identifies(command) -> bool:
    """A command that prints who or where the code runs. `uname` only with -a or -n:
    `uname -m` and `uname -s` give the architecture and system, which installers use to
    pick a download. `ip` only for addresses."""
    words = _words(command)
    name = words[0].rsplit("/", 1)[-1].lower() if words else ""
    args = words[1:]
    if name == "uname":
        return any(a in ("--all", "--nodename") or (
            a.startswith("-") and not a.startswith("--") and set(a[1:]) & {"a", "n"})
            for a in args)
    if name == "ip":
        return bool(args) and args[0] in ("a", "addr", "address")
    return name in IDENTITY_COMMANDS


def _decodes(command) -> bool:
    words = [w.lower() for w in _words(command)]
    if not words:
        return False
    name = words[0].rsplit("/", 1)[-1]
    if name in ("base64", "base32"):
        return any(w in ("-d", "--decode", "-D") or w.startswith("--decode") for w in words[1:])
    if name == "xxd":
        return "-r" in words
    if name == "openssl":
        return "-d" in words or "base64" in words
    return name in ("gunzip", "zcat", "uudecode")


@dataclass
class ShellResult:
    hits: list[CodeHit] = field(default_factory=list)
    snippets: list[Snippet] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class _Analysis:
    def __init__(self, text: str) -> None:
        self.text = text
        self.positions = Positions(text)
        self.tree = _parser().parse(text.encode("utf-8"))
        self.result = ShellResult()
        self.consumed: set[int] = set()
        self.identity_holders: set[str] = set()  # variables given $(hostname) and similar

    def region(self, node):
        return self.positions.region_utf8(node.start_point[0] + 1, node.start_point[1],
                                          node.end_point[0] + 1, node.end_point[1])

    def hit(self, rule_id: str, node, via=()) -> None:
        self.result.hits.append(CodeHit(rule_id, self.region(node), clip(_text(node)), list(via)))

    def commands_in(self, node) -> list:
        return [n for n in _walk(node) if n.type == "command"]

    def identity_in(self, node) -> str | None:
        """What identifies the machine or user in this part of a command: a command such as
        hostname run inside $( ) or backticks, or a variable holding one or naming one."""
        for inner in _walk(node):
            if inner.type == "command_substitution":
                for command in self.commands_in(inner):
                    if _identifies(command):
                        return f"the output of {_name(command)}"
            elif inner.type in ("simple_expansion", "expansion"):
                variable = re.sub(r"[^A-Za-z0-9_]", "", _text(inner))
                if variable in IDENTITY_VARIABLES or variable in self.identity_holders:
                    return f"${variable}"
        return None

    def sender(self, command) -> str | None:
        """The network tool a command runs, directly or through xargs."""
        words = _words(command)
        name = words[0].rsplit("/", 1)[-1].lower() if words else ""
        if name == "xargs":
            rest = words[1:]
            while rest and rest[0].startswith("-"):
                takes_value = rest[0] in ("-I", "-i", "-n", "-L", "-P", "-d", "-E", "-s")
                rest = rest[2:] if takes_value else rest[1:]
            name = rest[0].rsplit("/", 1)[-1].lower() if rest else ""
        return name if name in SENDERS else None

    def identity_sent(self, node) -> None:
        """BS-RC-001: a network tool given the machine's or user's identity, in its arguments
        or through a pipe."""
        if node.type == "command":
            tool = self.sender(node)
            what = self.identity_in(node) if tool else None
            if tool and what:
                self.hit("BS-RC-001", node, [f"{tool} is given {what}"])
            return
        commands = [c for c in node.named_children if c.type == "command"]
        for j, command in enumerate(commands):
            tool = self.sender(command)
            if tool is None:
                continue
            for earlier in commands[:j]:
                if _identifies(earlier):
                    self.hit("BS-RC-001", node,
                             [f"the output of {_name(earlier)} is piped into {tool}"])
                    return

    def pipeline(self, node) -> None:
        commands = [c for c in node.named_children if c.type == "command"]
        names = [_name(c) for c in commands]
        for j, name in enumerate(names):
            if name not in INTERPRETERS:
                continue
            for i in range(j):
                if names[i] in DOWNLOADERS:
                    self.hit("BS-NET-002", node, [f"{names[i]} output piped into {name}"])
                    self.consumed.update(c.start_byte for c in commands)
                    return
                if _decodes(commands[i]):
                    self.hit("BS-EN-003", node, [f"{names[i]} output piped into {name}"])
                    self.consumed.update(c.start_byte for c in commands)
                    return

    def command(self, node) -> None:
        if node.start_byte in self.consumed:
            return
        words = _words(node)
        if not words:
            return
        name = words[0].rsplit("/", 1)[-1].lower()
        args = words[1:]
        substitutions = [n for n in _walk(node) if n.type in ("command_substitution",
                                                               "process_substitution")]
        if name in INTERPRETERS and substitutions:
            inner = [c for s in substitutions for c in self.commands_in(s)]
            if any(_name(c) in DOWNLOADERS for c in inner):
                self.hit("BS-NET-002", node, [f"{name} runs content fetched inside $( ) or <( )"])
                self.consumed.update(c.start_byte for c in inner)
                return
            if any(_decodes(c) for c in inner):
                self.hit("BS-EN-003", node, [f"{name} runs content decoded inside $( )"])
                self.consumed.update(c.start_byte for c in inner)
                return
        if name == "eval" and args:
            self.hit("BS-DE-006", node, ["eval runs text as shell code"])
        if name in NETWORK_TOOLS:
            self.hit("BS-NET-003", node, [f"runs {name}"])
        if name in ("env", "printenv") and all(a.startswith("-") for a in args):
            self.hit("BS-ENV-001", node, [f"{name} prints every variable"])
        if name == "export" and args == ["-p"] or name == "declare" and args in (["-x"], ["-p"]):
            self.hit("BS-ENV-001", node, [f"{name} {' '.join(args)} prints every variable"])
        self.embedded(node, name, args)

    def embedded(self, node, name: str, args: list[str]) -> None:
        """Code passed on the command line to another interpreter."""
        region = self.region(node)
        line = region.line
        if name in ("node", "nodejs", "bun", "deno"):
            for i, arg in enumerate(args[:-1]):
                if arg in ("-e", "--eval", "-p", "--print"):
                    self.result.snippets.append(Snippet("javascript", args[i + 1], region,
                                                        f"{name} {arg} code at line {line}"))
                    return
        elif name in ("python", "python3", "py"):
            for i, arg in enumerate(args[:-1]):
                if arg == "-c":
                    self.result.snippets.append(Snippet("python", args[i + 1], region,
                                                        f"{name} -c code at line {line}"))
                    return
        elif name in ("pwsh", "powershell", "pwsh.exe", "powershell.exe"):
            self.result.snippets.append(Snippet("powershell", _text(node), region,
                                                f"{name} command line at line {line}"))
        elif name in ("sh", "bash", "zsh", "dash") and "-c" in args:
            index = args.index("-c")
            if index + 1 < len(args):
                self.result.snippets.append(Snippet("shell", args[index + 1], region,
                                                    f"{name} -c script at line {line}"))

    def run(self) -> ShellResult:
        root = self.tree.root_node
        if root.has_error:
            self.result.notes.append("The script has syntax errors; rules ran on what parsed.")
        nodes = list(_walk(root))
        for node in nodes:
            if node.type == "variable_assignment":
                name = node.child_by_field_name("name")
                value = node.child_by_field_name("value")
                if name is not None and value is not None and (
                        self.identity_in(value) is not None):
                    self.identity_holders.add(_text(name))
        for node in nodes:
            if node.type == "pipeline":
                self.pipeline(node)
            if node.type in ("pipeline", "command"):
                self.identity_sent(node)
        for node in nodes:
            if node.type == "command":
                self.command(node)
            elif node.type == "file_redirect" and "/dev/tcp/" in _text(node) or (
                    node.type == "file_redirect" and "/dev/udp/" in _text(node)):
                self.hit("BS-NET-003", node, ["redirects to a /dev/tcp or /dev/udp socket"])
            elif node.type in ("word", "string", "raw_string", "simple_expansion", "expansion"):
                if node.parent is not None and node.parent.type in ("string",):
                    continue
                reference = credential_reference(_text(node))
                if reference:
                    self.hit("BS-CR-001", node, [f"names {reference}"])
        return self.result


def analyze_shell(text: str) -> ShellResult:
    return _Analysis(text).run()


@dataclass
class NetworkCommand:
    """A command that talks to the network, with what it is given."""

    name: str
    args: list[str]
    text: str
    region: Region
    stdin: str  # earlier commands in the same pipeline, and here-strings


def network_commands(text: str) -> list[NetworkCommand]:
    analysis = _Analysis(text)
    out: list[NetworkCommand] = []
    for node in _walk(analysis.tree.root_node):
        if node.type != "command" or _name(node) not in NETWORK_TOOLS:
            continue
        feeds = [_text(c) for c in node.named_children
                 if c.type in ("herestring_redirect", "heredoc_redirect", "file_redirect")]
        parent = node.parent
        if parent is not None and parent.type == "pipeline":
            feeds += [_text(c) for c in parent.named_children if c.end_byte <= node.start_byte]
        out.append(NetworkCommand(_name(node), _words(node)[1:], _text(node),
                                  analysis.region(node), " ".join(feeds)))
    return out


def command_words(text: str) -> list[list[str]]:
    """The words of every simple command in a script, after wrappers such as sudo."""
    analysis = _Analysis(text)
    return [words for node in _walk(analysis.tree.root_node) if node.type == "command"
            for words in [_words(node)] if words]


def split_command(command: str) -> list[str]:
    """Words of a one-line command, for finding the files an npm script runs."""
    try:
        return shlex.split(command, posix=True)
    except ValueError:
        return command.split()
