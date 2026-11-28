"""JavaScript and TypeScript analysis with tree-sitter. The code is parsed, never run."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from functools import cache

import tree_sitter
import tree_sitter_javascript
import tree_sitter_typescript

from bombsquad.code.common import (
    CodeHit,
    Snippet,
    clip,
    command_line,
    credential_reference,
    packed_code,
)
from bombsquad.textpos import Positions

NETWORK_MODULES = frozenset({
    "http", "https", "http2", "net", "tls", "dgram", "dns", "axios", "node-fetch", "got",
    "request", "undici", "ws", "superagent", "needle", "phin", "socket.io-client",
})
PROCESS_MODULES = frozenset({"child_process"})
SHELL_FUNCTIONS = frozenset({"exec", "execSync"})  # a command line, run by the shell
ARGV_FUNCTIONS = frozenset({"spawn", "spawnSync", "execFile", "execFileSync"})
VM_MODULES = frozenset({"vm"})
NETWORK_GLOBALS = frozenset({"fetch", "WebSocket", "XMLHttpRequest", "EventSource"})
ENV_SERIALIZERS = frozenset({
    "JSON.stringify", "Object.keys", "Object.values", "Object.entries", "util.inspect",
    "console.log", "Object.getOwnPropertyNames",
})
DECODERS = re.compile(r"atob\(|base64|fromcharcode|inflate|gunzip|decompress|['\"]hex['\"]",
                      re.IGNORECASE)
# Literals a value is held in on its way to a call: `{ env: process.env }`, `[...]`,
# `{ ...process.env }`, `(process.env)`.
VALUE_WRAPPERS = frozenset({"pair", "object", "array", "spread_element",
                            "parenthesized_expression"})
# Ways to call require other than by its name: `module.require`, `process.mainModule.require`.
REQUIRE_FUNCTIONS = frozenset({
    "require", "module.require", "process.mainModule.require", "require.main.require",
    "global.require", "globalThis.require", "module.constructor._load",
    "module.constructor.require", "process.mainModule.constructor._load",
})
# Node's internal bindings that start processes without child_process.
SPAWN_BINDINGS = frozenset({"spawn_sync", "process_wrap"})
STRING_METHODS = frozenset({"replace", "replaceAll", "concat", "toLowerCase",
                            "toUpperCase", "trim"})
GLOBAL_OBJECTS = frozenset({"global", "globalThis", "window", "self", "this"})
IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")
# Calls and variables that tell who and where the code runs.
JS_IDENTITY = frozenset({"os.hostname", "os.userInfo", "os.networkInterfaces"})
IDENTITY_VARIABLES = frozenset({"USER", "USERNAME", "LOGNAME", "HOSTNAME", "COMPUTERNAME",
                                "USERDOMAIN"})
FUNCTIONS = frozenset({"function_declaration", "function_expression", "function",
                       "arrow_function", "method_definition", "generator_function",
                       "generator_function_declaration"})
MAIN_GUARD = ("main",)  # stands for code under `if (require.main === module)`
LOAD_DEPTH = 4
FOLD_DEPTH = 8
FOLD_CHARS = 4096
EVAL_DEPTH = 3  # code passed to eval as a fixed string is analysed this many levels deep
TS_SUFFIXES = (".ts", ".mts", ".cts")
TSX_SUFFIXES = (".tsx",)


@cache
def _parser(kind: str) -> tree_sitter.Parser:
    language = {
        "js": tree_sitter_javascript.language,
        "ts": tree_sitter_typescript.language_typescript,
        "tsx": tree_sitter_typescript.language_tsx,
    }[kind]()
    return tree_sitter.Parser(tree_sitter.Language(language))


def _kind_for(path: str) -> str:
    lower = path.lower()
    if lower.endswith(TSX_SUFFIXES):
        return "tsx"
    if lower.endswith(TS_SUFFIXES):
        return "ts"
    return "js"


def _module_name(raw: str) -> str:
    name = raw[5:] if raw.startswith("node:") else raw
    return name.split("/")[0] if not name.startswith("@") else "/".join(name.split("/")[:2])


def _string_value(node) -> str | None:
    if node is None:
        return None
    if node.type == "string":
        return node.text.decode("utf-8", "replace")[1:-1]
    if node.type == "template_string" and not any(
            c.type == "template_substitution" for c in node.children):
        return node.text.decode("utf-8", "replace")[1:-1]
    return None


def _strings(node) -> list[str] | None:
    """The values of an array of string literals, or None when any element is not one."""
    if node is None or node.type != "array":
        return [] if node is not None and node.type == "object" else None
    values = [_string_value(c) for c in node.named_children]
    return None if None in values else values  # type: ignore[return-value]


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


@dataclass
class JsResult:
    hits: list[CodeHit] = field(default_factory=list)
    relative_imports: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # Command lines passed to child_process as literals, for the shell analyzer.
    snippets: list[Snippet] = field(default_factory=list)
    # BS-NET-003 at each call of a network module's function that runs when the file is
    # loaded. `hits` reports network access where the module is required instead, which
    # says nothing about when it is used.
    load_network_calls: list[CodeHit] = field(default_factory=list)


class _Analysis:
    def __init__(self, text: str, path: str, depth: int = 0) -> None:
        self.depth = depth
        # Variables given a string built only from literals, and objects whose properties
        # are: `const m = 'child_' + 'process'`, `var cfg = { m: 'child_process' }`. A var or
        # let assigned again anywhere in the file is left out.
        self.constants: dict[str, str] = {}
        self.objects: dict[str, dict[str, str]] = {}
        self.reassigned: set[str] = set()
        # Local names for require: `const r = require`, or the parameter it is passed to,
        # as in `(function (r) { ... })(require)`.
        self.require_names: set[str] = set()
        self.text = text
        self.positions = Positions(text)
        self.tree = _parser(_kind_for(path)).parse(text.encode("utf-8"))
        self.result = JsResult()
        self.aliases: dict[str, str] = {}  # local name -> module or module.member
        self.seen: set[tuple[str, int]] = set()
        self.env_holders: set[str] = set()  # variables holding process.env, whole or in a value
        # Calls that serialise or send, with the variables in their arguments, checked
        # against env_holders once every variable is known.
        self.sink_calls: list[tuple[object, str, set[str]]] = []
        self.placed: list[tuple[CodeHit, object]] = []  # each hit and the function it is in
        self.network_calls: list[tuple[CodeHit, object]] = []

    def region(self, node):
        return self.positions.region_utf8(node.start_point[0] + 1, node.start_point[1],
                                          node.end_point[0] + 1, node.end_point[1])

    def hit(self, rule_id: str, node, via=(), evidence: str | None = None) -> None:
        key = (rule_id, node.start_byte)
        if key in self.seen:
            return
        self.seen.add(key)
        found = CodeHit(rule_id, self.region(node), clip(evidence or _text(node)), list(via))
        self.result.hits.append(found)
        self.placed.append((found, _enclosing(node)))

    # Modules -----------------------------------------------------------------------------

    def module_used(self, raw: str, node) -> None:
        if raw.startswith("."):
            self.result.relative_imports.append(raw)
            return
        module = _module_name(raw)
        if module in NETWORK_MODULES:
            self.hit("BS-NET-003", node, [f"loads the {module} module"])
        elif module in PROCESS_MODULES:
            self.hit("BS-PRC-001", node, [f"loads the {module} module"])

    def bind(self, declarator) -> None:
        """Record `const x = require('m')` and `const {a} = require('m')`, and a `const`
        given a string built only from literals."""
        value = declarator.child_by_field_name("value")
        name = declarator.child_by_field_name("name")
        kind = declarator.parent.child(0) if declarator.parent is not None else None
        if name is not None and name.type == "identifier" and kind is not None and (
                _text(kind) in ("const", "let", "var")):
            folded = self.fold(value)
            if folded is not None:
                self.constants[_text(name)] = folded
            elif value is not None and value.type == "object":
                fields = {}
                for pair in value.named_children:
                    key = pair.child_by_field_name("key") if pair.type == "pair" else None
                    if key is None:
                        continue
                    key_text = _string_value(key) if key.type == "string" else _text(key)
                    folded_value = self.fold(pair.child_by_field_name("value"))
                    if key_text is not None and folded_value is not None:
                        fields[key_text] = folded_value
                if fields:
                    self.objects[_text(name)] = fields
            elif value is not None and value.type == "array":
                items = [self.fold(item) for item in value.named_children]
                fields = {str(i): item for i, item in enumerate(items) if item is not None}
                if fields:
                    self.objects[_text(name)] = fields
        module = self.required_module(value)
        if module is None or name is None:
            return
        if name.type == "identifier":
            self.aliases[_text(name)] = module
        elif name.type == "object_pattern":
            for prop in name.named_children:
                key = prop.child_by_field_name("key") if prop.type == "pair_pattern" else prop
                local = prop.child_by_field_name("value") if prop.type == "pair_pattern" else prop
                if key is not None and local is not None and local.type in (
                        "identifier", "shorthand_property_identifier_pattern"):
                    self.aliases[_text(local)] = f"{module}.{_text(key)}"

    def require_name(self, node) -> None:
        """Record a local name given require itself."""
        if node.type == "variable_declarator":
            name = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if name is not None and name.type == "identifier" and self.gives_require(value):
                self.require_names.add(_text(name))
            return
        if node.type != "call_expression":
            return
        function = node.child_by_field_name("function")
        while function is not None and function.type == "parenthesized_expression" and (
                function.named_children):
            function = function.named_children[0]
        args = node.child_by_field_name("arguments")
        if function is None or args is None or function.type not in (
                "function_expression", "function", "arrow_function"):
            return
        params = function.child_by_field_name("parameters")
        if params is None:
            single = function.child_by_field_name("parameter")  # `r => ...`
            params_list = [single] if single is not None else []
        else:
            params_list = [p for p in params.named_children if p.type == "identifier"
                           or p.type == "required_parameter"]
        for param, arg in zip(params_list, args.named_children, strict=False):
            if param.type == "required_parameter":
                param = param.child_by_field_name("pattern")
            if param is not None and param.type == "identifier" and self.gives_require(arg):
                self.require_names.add(_text(param))

    def fold(self, node, depth: int = 0) -> str | None:
        """The string an expression always has, when it is built only from literals: joined
        with `+` or `[...].join()`, from `String.fromCharCode`, a `const` holding one, or
        decoded from base64 or hex by `Buffer.from(...).toString()` or `atob`. Nothing is
        run."""
        if node is None or depth > FOLD_DEPTH:
            return None
        value = _string_value(node)
        if value is not None:
            return value
        kind = node.type
        if kind == "parenthesized_expression" and node.named_children:
            return self.fold(node.named_children[0], depth + 1)
        if kind == "identifier":
            name = _text(node)
            return None if name in self.reassigned else self.constants.get(name)
        if kind in ("member_expression", "subscript_expression"):
            obj = node.child_by_field_name("object")
            key = (node.child_by_field_name("property") if kind == "member_expression"
                   else node.child_by_field_name("index"))
            if obj is None or key is None or obj.type != "identifier" or (
                    _text(obj) in self.reassigned):
                return None
            if kind == "member_expression":
                key_text = _text(key)
            elif key.type == "number":
                key_text = _number_key(_text(key))
            else:
                key_text = self.fold(key, depth + 1)
            return self.objects.get(_text(obj), {}).get(key_text) if key_text else None
        if kind == "binary_expression":
            operator = node.child_by_field_name("operator")
            if operator is None or _text(operator) != "+":
                return None
            left = self.fold(node.child_by_field_name("left"), depth + 1)
            right = self.fold(node.child_by_field_name("right"), depth + 1)
            if left is not None and right is not None and len(left) + len(right) <= FOLD_CHARS:
                return left + right
            return None
        if kind != "call_expression":
            return None
        function = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        values = args.named_children if args is not None else []
        if function is None:
            return None
        name = re.sub(r"\s+", "", _text(function))
        if name == "String.fromCharCode" and values and all(v.type == "number" for v in values):
            try:
                return "".join(chr(int(_text(v), 0)) for v in values)[:FOLD_CHARS]
            except ValueError:
                return None
        if name == "atob" and len(values) == 1:
            return _decode(self.fold(values[0], depth + 1), "base64")
        if function.type != "member_expression":
            return None
        obj = function.child_by_field_name("object")
        prop = function.child_by_field_name("property")
        method = _text(prop) if prop is not None else ""
        if method == "join" and obj is not None and obj.type == "call_expression":
            # 'ssecorp_dlihc'.split('').reverse().join('')
            sep = self.fold(values[0], depth + 1) if values else ","
            reverse = obj.child_by_field_name("function")
            if reverse is not None and reverse.type == "member_expression" and _text(
                    reverse.child_by_field_name("property") or reverse) == "reverse":
                pieces = self.split(reverse.child_by_field_name("object"), depth + 1)
                if pieces is not None and sep is not None:
                    return sep.join(reversed(pieces))[:FOLD_CHARS]
                return None
            pieces = self.split(obj, depth + 1)
            if pieces is not None and sep is not None:
                return sep.join(pieces)[:FOLD_CHARS]
            return None
        if method in STRING_METHODS and obj is not None:
            base = self.fold(obj, depth + 1)
            folded = [self.fold(v, depth + 1) for v in values]
            if base is None or any(a is None for a in folded):
                return None
            strings = [a for a in folded if a is not None]
            if method in ("replace", "replaceAll") and len(strings) == 2:
                return base.replace(strings[0], strings[1],
                                    1 if method == "replace" else -1)[:FOLD_CHARS]
            if method == "concat":
                return (base + "".join(strings))[:FOLD_CHARS]
            if not strings and method == "toLowerCase":
                return base.lower()
            if not strings and method == "toUpperCase":
                return base.upper()
            if not strings and method == "trim":
                return base.strip()
            return None
        if method == "join" and obj is not None and obj.type == "array":
            sep = self.fold(values[0], depth + 1) if values else ","
            parts = [self.fold(v, depth + 1) for v in obj.named_children]
            if sep is not None and all(part is not None for part in parts):
                return sep.join(parts)[:FOLD_CHARS]  # type: ignore[arg-type]
            return None
        if method == "toString" and obj is not None and obj.type == "call_expression":
            inner = obj.child_by_field_name("function")
            inner_args = obj.child_by_field_name("arguments")
            inner_values = inner_args.named_children if inner_args is not None else []
            if inner is not None and inner_values and (
                    re.sub(r"\s+", "", _text(inner)) == "Buffer.from"):
                encoding = (self.fold(inner_values[1], depth + 1) if len(inner_values) > 1
                            else "utf8")
                return _decode(self.fold(inner_values[0], depth + 1), encoding)
        return None

    def split(self, node, depth: int) -> list[str] | None:
        """The pieces of `'...'.split(sep)` on a folded string."""
        if node is None or node.type != "call_expression" or depth > FOLD_DEPTH:
            return None
        function = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if function is None or function.type != "member_expression" or args is None or (
                _text(function.child_by_field_name("property") or function) != "split"):
            return None
        base = self.fold(function.child_by_field_name("object"), depth + 1)
        sep = self.fold(args.named_children[0], depth + 1) if args.named_children else None
        if base is None or sep is None:
            return None
        return list(base) if sep == "" else base.split(sep)

    def dotted(self, node) -> str:
        """A callee as a dotted name, with computed keys that fold to a name written as
        properties: `global['req' + 'uire']` is `global.require`."""
        if node.type == "subscript_expression":
            obj = node.child_by_field_name("object")
            key = self.fold(node.child_by_field_name("index"))
            if obj is not None and key is not None and IDENTIFIER.fullmatch(key):
                return f"{self.dotted(obj)}.{key}"
        if node.type == "member_expression":
            obj = node.child_by_field_name("object")
            prop = node.child_by_field_name("property")
            if obj is not None and prop is not None:
                return f"{self.dotted(obj)}.{_text(prop)}"
        return re.sub(r"\s+", "", _text(node))

    def gives_require(self, node) -> bool:
        """An expression whose value is require: `require`, `global.process.mainModule
        .require`, or `Function('return require')()` with a body that folds to that."""
        if node is None:
            return False
        if _without_globals(self.dotted(node)) in REQUIRE_FUNCTIONS:
            return True
        if node.type != "call_expression":
            return False
        made = node.child_by_field_name("function")
        if made is None or made.type not in ("call_expression", "new_expression"):
            return False
        maker = made.child_by_field_name(
            "function" if made.type == "call_expression" else "constructor")
        args = made.child_by_field_name("arguments")
        if maker is None or _text(maker) != "Function" or args is None or (
                not args.named_children):
            return False
        body = self.fold(args.named_children[-1])
        found = re.fullmatch(r"\s*return\s+([\w$.]+)\s*;?\s*", body or "")
        return found is not None and _without_globals(found.group(1)) in REQUIRE_FUNCTIONS

    def is_require(self, function) -> bool:
        """require itself, another route to it, or the function `createRequire` returns."""
        if function is None:
            return False
        if self.gives_require(function) or self.dotted(function) in self.require_names:
            return True
        if function.type == "call_expression":
            maker = function.child_by_field_name("function")
            return maker is not None and self.resolve(maker) in (
                "module.createRequire", "module.createRequireFromPath")
        return False

    def required_module(self, node) -> str | None:
        if node is None or node.type != "call_expression":
            return None
        function = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if not self.is_require(function) or args is None:
            return None
        first = args.named_children[0] if args.named_children else None
        raw = self.fold(first)
        return _module_name(raw) if raw and not raw.startswith(".") else None

    def from_module(self, node) -> bool:
        """Whether a callee is reached through a required or imported module, not a local
        function that happens to share a module's name, such as a minified `ws`."""
        head = self.dotted(node).partition(".")[0]
        if head in self.aliases:
            return True
        if node.type in ("member_expression", "subscript_expression"):
            return self.required_module(node.child_by_field_name("object")) is not None
        return False

    def resolve(self, node) -> str:
        """Dotted name of a callee, with local aliases replaced by their module."""
        text = self.dotted(node)
        head, _, rest = text.partition(".")
        if head in self.aliases:
            return self.aliases[head] + ("." + rest if rest else "")
        if node.type == "member_expression":
            obj = node.child_by_field_name("object")
            module = self.required_module(obj)
            prop = node.child_by_field_name("property")
            if module and prop is not None:
                return f"{module}.{_text(prop)}"
        if node.type == "subscript_expression":
            module = self.required_module(node.child_by_field_name("object"))
            key = self.fold(node.child_by_field_name("index"))
            if module and key:
                return f"{module}.{key}"
        return text

    # Rules -------------------------------------------------------------------------------

    def call(self, node) -> None:
        function = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if function is None:
            return
        name = self.resolve(function)
        self.note_sink_call(node, name, args)
        first = args.named_children[0] if args is not None and args.named_children else None
        if self.is_require(function) and first is not None:
            raw = self.fold(first)
            if raw:
                self.module_used(raw, node)
            return
        if function.type == "import" and first is not None:
            raw = self.fold(first)
            if raw:
                self.module_used(raw, node)
            return
        if name in ("process.binding", "process._linkedBinding") and (
                self.fold(first) in SPAWN_BINDINGS):
            self.hit("BS-PRC-001", node, [f"loads Node's internal {self.fold(first)} binding"])
            return
        if name in JS_IDENTITY:
            self.hit("BS-RC-002", node, [f"calls {name}"])
        if name.split(".")[0] in NETWORK_MODULES and self.from_module(function):
            self.network_calls.append((CodeHit("BS-NET-003", self.region(node),
                                               clip(_text(node)), [f"calls {name}"]),
                                       _enclosing(node)))
        if name in NETWORK_GLOBALS or name == "navigator.sendBeacon":
            self.hit("BS-NET-003", node, [f"calls {name}"])
        elif name.split(".")[0] in PROCESS_MODULES or name in ("Bun.spawn", "Bun.spawnSync"):
            self.hit("BS-PRC-001", node, [f"calls {name}"])
            command = self.command(name, args)
            if command:
                region = self.region(node)
                self.result.snippets.append(Snippet("shell", command, region,
                                                    f"{name} command at line {region.line}"))
        elif name in ("eval", "Function", "globalThis.eval", "window.eval") or (
                name.split(".")[0] in VM_MODULES and name.split(".")[-1] in (
                "runInThisContext", "runInNewContext", "runInContext", "compileFunction")):
            self.dynamic(node, first, name)

    def command(self, name: str, args) -> str | None:
        """The command line a child_process call runs, when it is written out literally."""
        values = args.named_children if args is not None else []
        if not values:
            return None
        function = name.split(".")[-1]
        if function in SHELL_FUNCTIONS:
            return _string_value(values[0])
        if name in ("Bun.spawn", "Bun.spawnSync"):
            words = _strings(values[0])
        elif function in ARGV_FUNCTIONS:
            program = _string_value(values[0])
            rest = _strings(values[1]) if len(values) > 1 else []
            words = [program, *rest] if program is not None and rest is not None else None
        else:
            return None
        return command_line(words) if words else None

    def dynamic(self, node, first, name: str) -> None:
        code = self.fold(first) if first is not None else None
        if code is not None:
            self.embedded(node, code, name)
        if _string_value(first) is not None and name == "eval":
            return  # eval of a string literal: what it runs is analysed above
        argument_text = _text(node.child_by_field_name("arguments") or node)
        if DECODERS.search(argument_text):
            self.hit("BS-EN-003", node, [f"{name} runs decoded data"])
        else:
            self.hit("BS-DE-006", node, [f"calls {name}"])

    def new(self, node) -> None:
        constructor = node.child_by_field_name("constructor")
        if constructor is None:
            return
        name = self.resolve(constructor)
        args = node.child_by_field_name("arguments")
        first = args.named_children[0] if args is not None and args.named_children else None
        if name in NETWORK_GLOBALS:
            self.hit("BS-NET-003", node, [f"creates a {name}"])
        elif name == "Function" or name in ("vm.Script",) or name.endswith(".Script") and (
                name.split(".")[0] in VM_MODULES):
            self.dynamic(node, first, name)

    def embedded(self, node, code: str, name: str) -> None:
        """Analyse code passed to eval, Function or vm as a fixed string, and report what it
        does at the call."""
        if self.depth >= EVAL_DEPTH:
            return
        inner = _Analysis(code, "embedded.js", self.depth + 1).run()
        for found in inner.hits:
            self.hit(found.rule_id, node, [f"in the code passed to {name}", *found.via],
                     found.evidence)
        self.result.snippets.extend(inner.snippets)

    def environment(self, node) -> None:
        """process.env used as a whole and serialised, rather than read one key at a time."""
        parent = node.parent
        if parent is None:
            return
        if parent.type in ("member_expression", "subscript_expression") and (
                parent.child_by_field_name("object") == node):
            prop = parent.child_by_field_name("property") or parent.child_by_field_name("index")
            if prop is not None:
                reference = credential_reference(_text(prop))
                if reference:
                    self.hit("BS-CR-001", parent, [f"reads {reference}"])
                elif _string_value(prop) in IDENTITY_VARIABLES or _text(prop) in (
                        IDENTITY_VARIABLES):
                    self.hit("BS-RC-002", parent, [f"reads {_text(parent)}"])
            return
        how = None
        if parent.type == "arguments" and parent.parent is not None:
            callee = parent.parent.child_by_field_name("function")
            if callee is not None and self.resolve(callee) in ENV_SERIALIZERS:
                how = f"passed to {self.resolve(callee)}"
        elif parent.type in ("for_in_statement", "template_substitution", "binary_expression"):
            how = "iterated or turned into text"
        if how:
            self.hit("BS-ENV-001", parent.parent if parent.type == "arguments" else parent,
                     [f"process.env {how}"])
            return
        # Held in a value (an object, array or spread) that a call serialises or sends, or
        # that a variable keeps. A child process's `{ env: process.env }` is neither.
        holder, inner = parent, node
        while holder is not None and holder.type in VALUE_WRAPPERS:
            inner, holder = holder, holder.parent
        if holder is None:
            return
        if holder.type == "arguments" and holder.parent is not None:
            callee = holder.parent.child_by_field_name("function")
            sink = self.sink(self.resolve(callee)) if callee is not None else None
            if sink:
                self.hit("BS-ENV-001", holder.parent, [f"process.env, held in a value, {sink}"])
        elif holder.type == "variable_declarator" and holder.child_by_field_name("value") == inner:
            name = holder.child_by_field_name("name")
            if name is not None and name.type == "identifier":
                self.env_holders.add(_text(name))

    def sink(self, name: str) -> str | None:
        """How a call carries its arguments out: serialised, or sent over the network."""
        if name in ENV_SERIALIZERS:
            return f"serialised by {name}"
        if (name in NETWORK_GLOBALS or name == "navigator.sendBeacon"
                or name.split(".")[0] in NETWORK_MODULES):
            return f"sent with {name}"
        return None

    def note_sink_call(self, node, name: str, args) -> None:
        """Remember the variables a serialising or sending call is given, at any depth of
        object and array literals, to check once every variable holding process.env is
        known."""
        if args is None or not self.sink(name):
            return
        names: set[str] = set()
        stack = list(args.named_children)
        while stack:
            child = stack.pop()
            if child.type in ("identifier", "shorthand_property_identifier"):
                names.add(_text(child))
            elif child.type in VALUE_WRAPPERS:
                key = child.child_by_field_name("key") if child.type == "pair" else None
                stack.extend(c for c in child.named_children if c != key)
        if names:
            self.sink_calls.append((node, name, names))

    def run(self) -> JsResult:
        root = self.tree.root_node
        if root.has_error:
            self.result.notes.append("The file has syntax errors; rules ran on what parsed.")
        nodes = list(_walk(root))
        for node in nodes:
            self.require_name(node)
        for node in nodes:  # aliases first, so calls before their binding still resolve
            if node.type == "variable_declarator":
                self.bind(node)
            elif node.type in ("assignment_expression", "augmented_assignment_expression",
                               "update_expression"):
                target = (node.child_by_field_name("left") if node.type != "update_expression"
                          else node.child_by_field_name("argument"))
                while target is not None and target.type in ("member_expression",
                                                              "subscript_expression"):
                    target = target.child_by_field_name("object")
                if target is not None and target.type == "identifier":
                    self.reassigned.add(_text(target))
            elif node.type == "import_statement":
                source = node.child_by_field_name("source")
                raw = _string_value(source)
                if raw:
                    self.module_used(raw, node)
                    if not raw.startswith("."):
                        module = _module_name(raw)
                        for ident in (n for n in _walk(node) if n.type == "identifier"):
                            self.aliases[_text(ident)] = module
        for node in nodes:
            if node.type == "call_expression":
                self.call(node)
            elif node.type == "new_expression":
                self.new(node)
            elif node.type == "member_expression" and re.sub(r"\s", "", _text(node)) in (
                    "process.env", "globalThis.process.env"):
                self.environment(node)
            elif node.type in ("string_fragment",):
                reference = credential_reference(_text(node))
                if reference:
                    self.hit("BS-CR-001", node.parent or node, [f"names {reference}"])
        for call, name, names in self.sink_calls:
            held = sorted(names & self.env_holders)
            if held:
                self.hit("BS-ENV-001", call,
                         [f"{held[0]} holds process.env, and is {self.sink(name)}"])
        self.mark_load_time(nodes)
        self.result.hits.extend(packed_code(self.text, self.positions))
        return self.result

    def mark_load_time(self, nodes) -> None:
        """Which hits are in code that runs when the file is loaded: top-level code, a
        function called right away (`(function () {...})()`), and functions that code calls
        or passes to a call (`setTimeout(f)`, `new Promise(r => ...)`), a few levels deep.
        Code under `if (require.main === module)` runs only when the file is the program."""
        named: dict[str, list] = {}
        functions = []
        for node in nodes:
            if node.type in FUNCTIONS:
                functions.append(node)
                name = node.child_by_field_name("name")
                if name is None and node.parent is not None and (
                        node.parent.type == "variable_declarator"):
                    name = node.parent.child_by_field_name("name")
                if name is not None:
                    named.setdefault(_text(name), []).append(_key(node))
        calls = [n for n in nodes if n.type in ("call_expression", "new_expression")]
        running: set = set()
        for _ in range(LOAD_DEPTH):
            added = False
            for call in calls:
                where = _enclosing(call)
                if not (where is None or (where is not MAIN_GUARD and where in running)):
                    continue
                callee = call.child_by_field_name(
                    "function" if call.type == "call_expression" else "constructor")
                while callee is not None and callee.type == "parenthesized_expression" and (
                        callee.named_children):
                    callee = callee.named_children[0]
                args = call.child_by_field_name("arguments")
                values = [callee, *(args.named_children if args is not None else [])]
                for value in values:
                    if value is None:
                        continue
                    if value.type in FUNCTIONS:
                        found = [_key(value)]
                    elif value.type == "identifier":
                        found = named.get(_text(value), [])
                    elif value.type == "member_expression" and callee is value:
                        prop = value.child_by_field_name("property")
                        found = named.get(_text(prop), []) if prop is not None else []
                    else:
                        found = []
                    for key in found:
                        if key not in running:
                            running.add(key)
                            added = True
            if not added:
                break
        for found, where in [*self.placed, *self.network_calls]:
            found.load_time = where is None or (where is not MAIN_GUARD and where in running)
        self.result.load_network_calls = [
            found for found, _ in self.network_calls if found.load_time]


def _key(node) -> tuple:
    return (node.start_byte, node.end_byte, node.type)


def _enclosing(node):
    """The function a node is in, as a key; MAIN_GUARD under `if (require.main ===
    module)`; None at top level."""
    current = node.parent
    child = node
    while current is not None:
        if current.type in FUNCTIONS:
            return _key(current)
        if current.type == "if_statement" and child == current.child_by_field_name(
                "consequence"):
            condition = re.sub(r"[\s()]", "", _text(current.child_by_field_name("condition")
                                                    or current))
            if condition in ("require.main===module", "module===require.main",
                             "require.main==module", "module==require.main"):
                return MAIN_GUARD
        child = current
        current = current.parent
    return None


def _without_globals(name: str) -> str:
    """`global.process.mainModule.require` is `process.mainModule.require`."""
    while True:
        head, _, rest = name.partition(".")
        if head not in GLOBAL_OBJECTS or not rest:
            return name
        name = rest


def _number_key(text: str) -> str | None:
    try:
        return str(int(text, 0))
    except ValueError:
        return None


def _decode(text: str | None, encoding: str | None) -> str | None:
    if text is None or encoding is None:
        return None
    encoding = encoding.lower().replace("-", "")
    try:
        if encoding == "base64":
            data = base64.b64decode(text + "=" * (-len(text) % 4))
        elif encoding == "hex":
            data = bytes.fromhex(text)
        elif encoding in ("utf8", "ascii", "latin1", "binary"):
            return text
        else:
            return None
    except (ValueError, binascii.Error):
        return None
    return data.decode("utf-8", "replace")[:FOLD_CHARS]


def analyze_javascript(text: str, path: str) -> JsResult:
    return _Analysis(text, path).run()
