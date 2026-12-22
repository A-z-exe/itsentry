"""A small, dependency-free subset of the YARA rule language (Phase 5).

Supported syntax:

* ``rule NAME [: tag ...] { meta: ... strings: ... condition: ... }``
* text strings ``$a = "text" [nocase] [wide] [ascii] [fullword]``
* regex strings ``$a = /regex/ [nocase]``
* ``meta`` key/value pairs (strings, booleans, numbers)
* conditions using ``and``, ``or``, ``not``, parentheses, ``$a``,
  ``any/all/N of them``, ``N of ($a, $b)`` and ``filesize`` comparisons.

It is not a complete YARA implementation but provides deterministic
matching with no native dependencies, suitable for tests and content scans.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MAX_RULE_SOURCE_CHARS = 100_000
MAX_STRING_PATTERN_CHARS = 1024
MAX_CONDITION_CHARS = 2048


class YaraSyntaxError(ValueError):
    """Raised when YARA source text cannot be parsed or validated."""


@dataclass(frozen=True)
class YaraString:
    identifier: str
    kind: str  # "text" | "regex"
    pattern: str
    nocase: bool = False
    wide: bool = False
    ascii: bool = True
    fullword: bool = False
    compiled_regex: re.Pattern[str] | None = None


@dataclass(frozen=True)
class YaraRule:
    name: str
    tags: tuple[str, ...] = ()
    meta: dict[str, Any] = field(default_factory=dict)
    strings: tuple[YaraString, ...] = ()
    condition: str = "false"


@dataclass(frozen=True)
class YaraMatchResult:
    rule: str
    tags: tuple[str, ...]
    meta: dict[str, Any]
    matched_strings: tuple[str, ...]


def _decode_escape(value: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch != "\\" or i + 1 >= len(value):
            out.append(ch)
            i += 1
            continue
        nxt = value[i + 1]
        mapping = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}
        if nxt in mapping:
            out.append(mapping[nxt])
            i += 2
        elif nxt == "x" and i + 3 < len(value):
            try:
                out.append(chr(int(value[i + 2 : i + 4], 16)))
            except ValueError:
                out.append("\\x")
            i += 4
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def _strip_comments(source: str) -> str:
    """Remove // and /* */ comments without touching quoted literals."""
    out: list[str] = []
    i = 0
    in_string = False
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < len(source):
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < len(source) and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                raise YaraSyntaxError("Unterminated block comment")
            out.append(" ")
            i = end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_rule_blocks(source: str) -> list[tuple[str, tuple[str, ...], str]]:
    blocks: list[tuple[str, tuple[str, ...], str]] = []
    pattern = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_\s]+?))?\s*\{")
    pos = 0
    while True:
        match = pattern.search(source, pos)
        if not match:
            break
        name = match.group(1)
        tags = tuple((match.group(2) or "").split())
        start = match.end()
        depth = 1
        i = start
        in_string = False
        in_regex = False
        while i < len(source) and depth > 0:
            ch = source[i]
            if in_string:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
            elif in_regex:
                if ch == "\\":
                    i += 2
                    continue
                if ch == "/":
                    in_regex = False
            elif ch == '"':
                in_string = True
            elif ch == "/":
                # Treat a slash immediately after '=' as the start of a regex literal.
                j = i - 1
                while j >= 0 and source[j] in " \t":
                    j -= 1
                if j >= 0 and source[j] == "=":
                    in_regex = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth != 0:
            raise YaraSyntaxError(f"Unterminated rule block: {name}")
        blocks.append((name, tags, source[start:i]))
        pos = i + 1
    return blocks


def _split_sections(body: str) -> dict[str, str]:
    markers: list[tuple[str, int, int]] = []
    for match in re.finditer(r"\b(meta|strings|condition)\s*:", body):
        markers.append((match.group(1), match.start(), match.end()))
    if not markers:
        raise YaraSyntaxError("Rule has no condition section")
    sections: dict[str, str] = {}
    for idx, (name, _start, end) in enumerate(markers):
        stop = markers[idx + 1][1] if idx + 1 < len(markers) else len(body)
        if name in sections:
            raise YaraSyntaxError(f"Duplicate section: {name}")
        sections[name] = body[end:stop]
    return sections


def _parse_meta(section: str) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for line in section.splitlines():
        stripped = line.strip().rstrip(",")
        if not stripped:
            continue
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", stripped)
        if not match:
            raise YaraSyntaxError(f"Invalid meta entry: {stripped[:60]}")
        key, raw = match.group(1), match.group(2).strip()
        if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
            meta[key] = _decode_escape(raw[1:-1])
        elif raw.lower() in {"true", "false"}:
            meta[key] = raw.lower() == "true"
        else:
            try:
                meta[key] = int(raw)
            except ValueError as exc:
                raise YaraSyntaxError(f"Invalid meta value for {key}") from exc
    return meta


def _parse_strings(section: str) -> tuple[YaraString, ...]:
    strings: list[YaraString] = []
    seen: set[str] = set()
    lines = [line.strip() for line in section.splitlines() if line.strip()]
    entry_re = re.compile(
        r'^(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"((?:\\.|[^"\\])*)"|/((?:\\.|[^/\\])*)/)(.*)$'
    )
    for line in lines:
        match = entry_re.match(line)
        if not match:
            raise YaraSyntaxError(f"Invalid string definition: {line[:60]}")
        ident, text_val, regex_val, modifiers = match.groups()
        if len(ident) > 128:
            raise YaraSyntaxError(f"String identifier too long: {ident}")
        flags = modifiers.split()
        allowed = {"nocase", "wide", "ascii", "fullword"}
        unknown = [flag for flag in flags if flag not in allowed]
        if unknown:
            raise YaraSyntaxError(f"Unsupported string modifier: {unknown[0]}")
        nocase = "nocase" in flags
        wide = "wide" in flags
        ascii_flag = "ascii" in flags or not wide
        fullword = "fullword" in flags
        if ident in seen:
            raise YaraSyntaxError(f"Duplicate string identifier: {ident}")
        seen.add(ident)
        if text_val is not None:
            decoded = _decode_escape(text_val)
            if not decoded:
                raise YaraSyntaxError("Empty text string is not allowed")
            if len(decoded) > MAX_STRING_PATTERN_CHARS:
                raise YaraSyntaxError("Text string is too long")
            strings.append(
                YaraString(
                    identifier=ident,
                    kind="text",
                    pattern=decoded,
                    nocase=nocase,
                    wide=wide,
                    ascii=ascii_flag,
                    fullword=fullword,
                )
            )
        else:
            regex_text = regex_val or ""
            if not regex_text or len(regex_text) > MAX_STRING_PATTERN_CHARS:
                raise YaraSyntaxError("Invalid or oversized regular expression")
            try:
                compiled = re.compile(regex_text, re.IGNORECASE if nocase else 0)
            except re.error as exc:
                raise YaraSyntaxError(f"Invalid regular expression: {exc}") from exc
            strings.append(
                YaraString(
                    identifier=ident,
                    kind="regex",
                    pattern=regex_text,
                    nocase=nocase,
                    compiled_regex=compiled,
                )
            )
    return tuple(strings)


# --------------------------------------------------------------------------- condition parser
_TOKEN_RE = re.compile(
    r"\s*(?:(?P<lparen>\()|(?P<rparen>\))|(?P<comma>,)|(?P<dollar>\$[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<op>>=|<=|==|!=|>|<)|(?P<number>\d+)|(?P<ident>[A-Za-z_][A-Za-z0-9_]*))"
)


def _tokenize_condition(condition: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(condition):
        if condition[pos].isspace():
            pos += 1
            continue
        match = _TOKEN_RE.match(condition, pos)
        if not match:
            raise YaraSyntaxError(f"Unexpected token in condition near: {condition[pos:pos + 20]}")
        kind = match.lastgroup or ""
        tokens.append((kind, match.group(kind)))
        pos = match.end()
    return tokens


class _ConditionParser:
    def __init__(self, tokens: list[tuple[str, str]], string_ids: set[str]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.string_ids = string_ids

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> tuple[str, str]:
        token = self.peek()
        if token is None:
            raise YaraSyntaxError("Unexpected end of condition")
        self.pos += 1
        return token

    def expect(self, value: str) -> None:
        token = self.take()
        if token[1] != value:
            raise YaraSyntaxError(f"Expected '{value}', got '{token[1]}'")

    def parse(self) -> Any:
        node = self.parse_or()
        if self.peek() is not None:
            raise YaraSyntaxError(f"Unexpected trailing token: {self.peek()[1]}")  # type: ignore[index]
        return node

    def parse_or(self) -> Any:
        node = self.parse_and()
        while self.peek() == ("ident", "or"):
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self) -> Any:
        node = self.parse_not()
        while self.peek() == ("ident", "and"):
            self.take()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self) -> Any:
        if self.peek() == ("ident", "not"):
            self.take()
            return ("not", self.parse_not())
        return self.parse_comparison()

    def parse_comparison(self) -> Any:
        left = self.parse_primary()
        token = self.peek()
        if token is not None and token[0] == "op":
            self.take()
            right = self.parse_primary()
            return ("cmp", token[1], left, right)
        return left

    def parse_primary(self) -> Any:
        token = self.take()
        kind, value = token
        if kind == "lparen":
            node = self.parse_or()
            self.expect(")")
            return node
        if kind == "dollar":
            if value not in self.string_ids:
                raise YaraSyntaxError(f"Unknown string identifier in condition: {value}")
            return ("str", value)
        if kind == "number":
            if self.peek() == ("ident", "of"):
                self.take()
                return ("of_n", int(value), self.parse_of_targets())
            return ("num", int(value))
        if kind == "ident":
            lowered = value.lower()
            if lowered == "true":
                return ("bool", True)
            if lowered == "false":
                return ("bool", False)
            if lowered == "filesize":
                return ("filesize",)
            if lowered in {"any", "all"}:
                self.expect("of")
                targets = self.parse_of_targets()
                return ("of", lowered, targets)
            raise YaraSyntaxError(f"Unsupported identifier in condition: {value}")
        raise YaraSyntaxError(f"Unexpected token in condition: {value}")

    def parse_of_targets(self) -> Any:
        token = self.peek()
        if token == ("ident", "them"):
            self.take()
            return ("them",)
        if token is None or token[0] != "lparen":
            raise YaraSyntaxError("Expected 'them' or '(' after 'of'")
        self.take()
        items: list[str] = []
        while True:
            tok = self.take()
            if tok[0] == "rparen":
                break
            if tok[0] != "dollar":
                raise YaraSyntaxError("Expected string identifier in 'of' list")
            if tok[1] not in self.string_ids:
                raise YaraSyntaxError(f"Unknown string identifier in condition: {tok[1]}")
            items.append(tok[1])
            nxt = self.peek()
            if nxt == ("comma", ","):
                self.take()
        if not items:
            raise YaraSyntaxError("Empty 'of' list")
        return ("list", tuple(items))


def _as_number(value: Any) -> float:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    raise YaraSyntaxError("Expected a numeric condition expression")


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return bool(value)


def _evaluate(node: Any, matched: set[str], all_ids: set[str], filesize: int) -> Any:
    op = node[0]
    if op == "bool":
        return node[1]
    if op == "num":
        return node[1]
    if op == "filesize":
        return filesize
    if op == "str":
        return node[1] in matched
    if op == "not":
        return not _as_bool(_evaluate(node[1], matched, all_ids, filesize))
    if op == "and":
        return _as_bool(_evaluate(node[1], matched, all_ids, filesize)) and _as_bool(
            _evaluate(node[2], matched, all_ids, filesize)
        )
    if op == "or":
        return _as_bool(_evaluate(node[1], matched, all_ids, filesize)) or _as_bool(
            _evaluate(node[2], matched, all_ids, filesize)
        )
    if op == "cmp":
        left = _as_number(_evaluate(node[2], matched, all_ids, filesize))
        right = _as_number(_evaluate(node[3], matched, all_ids, filesize))
        comparator = node[1]
        return {
            ">": left > right,
            ">=": left >= right,
            "<": left < right,
            "<=": left <= right,
            "==": left == right,
            "!=": left != right,
        }[comparator]
    if op == "of":
        mode, targets = node[1], node[2]
        ids = all_ids if targets[0] == "them" else set(targets[1])
        count = sum(1 for item in ids if item in matched)
        if mode == "any":
            return count > 0
        return bool(ids) and count == len(ids)
    if op == "of_n":
        minimum, targets = node[1], node[2]
        ids = all_ids if targets[0] == "them" else set(targets[1])
        return sum(1 for item in ids if item in matched) >= minimum
    raise YaraSyntaxError(f"Unsupported condition node: {op}")


def _validate_condition(condition: str, string_ids: set[str]) -> None:
    if len(condition) > MAX_CONDITION_CHARS:
        raise YaraSyntaxError("Condition is too long")
    tokens = _tokenize_condition(condition)
    if not tokens:
        raise YaraSyntaxError("Rule has an empty condition")
    parser = _ConditionParser(tokens, string_ids)
    tree = parser.parse()
    _evaluate(tree, set(), string_ids, 0)


def _parse_condition(condition: str, string_ids: set[str]) -> Any:
    tokens = _tokenize_condition(condition)
    if not tokens:
        raise YaraSyntaxError("Rule has an empty condition")
    return _ConditionParser(tokens, string_ids).parse()


def compile_yara_source(source: str) -> list[YaraRule]:
    """Parse and validate YARA source text into executable rule objects."""
    if not isinstance(source, str) or not source.strip():
        raise YaraSyntaxError("YARA source is empty")
    if len(source) > MAX_RULE_SOURCE_CHARS:
        raise YaraSyntaxError("YARA source is too large")
    cleaned = _strip_comments(source)
    blocks = _find_rule_blocks(cleaned)
    if not blocks:
        raise YaraSyntaxError("No rule definitions found")
    rules: list[YaraRule] = []
    names: set[str] = set()
    for name, tags, body in blocks:
        if name in names:
            raise YaraSyntaxError(f"Duplicate rule name: {name}")
        names.add(name)
        sections = _split_sections(body)
        if "condition" not in sections:
            raise YaraSyntaxError(f"Rule {name} has no condition section")
        meta = _parse_meta(sections.get("meta", ""))
        strings = _parse_strings(sections.get("strings", ""))
        condition = " ".join(sections["condition"].split())
        _validate_condition(condition, {s.identifier for s in strings})
        rules.append(
            YaraRule(
                name=name,
                tags=tags,
                meta=meta,
                strings=strings,
                condition=condition,
            )
        )
    return rules


def _text_occurrences(haystack: str, needle: str, *, nocase: bool, fullword: bool) -> bool:
    hay = haystack.lower() if nocase else haystack
    pin = needle.lower() if nocase else needle
    start = 0
    while True:
        idx = hay.find(pin, start)
        if idx == -1:
            return False
        if not fullword:
            return True
        before = hay[idx - 1] if idx > 0 else ""
        after_idx = idx + len(pin)
        after = hay[after_idx] if after_idx < len(hay) else ""
        if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
            return True
        start = idx + 1


def _string_matches(definition: YaraString, data: bytes, text_cache: dict[str, str]) -> bool:
    if definition.kind == "regex":
        text = text_cache.setdefault("latin1", data.decode("latin-1"))
        regex = definition.compiled_regex
        return bool(regex and regex.search(text))
    if definition.ascii:
        text = text_cache.setdefault("utf-8", data.decode("utf-8", errors="ignore"))
        if _text_occurrences(
            text,
            definition.pattern,
            nocase=definition.nocase,
            fullword=definition.fullword,
        ):
            return True
    if definition.wide:
        needle = definition.pattern.encode("utf-16-le")
        haystack = data
        if definition.nocase:
            haystack = data.lower()
            needle = needle.lower()
        idx = haystack.find(needle)
        if idx != -1:
            return True
    return False


def scan_bytes(data: bytes, rules: list[YaraRule]) -> list[YaraMatchResult]:
    """Scan ``data`` against compiled rules and return matching rules."""
    results: list[YaraMatchResult] = []
    text_cache: dict[str, str] = {}
    filesize = len(data)
    for rule in rules:
        matched: set[str] = set()
        for definition in rule.strings:
            if _string_matches(definition, data, text_cache):
                matched.add(definition.identifier)
        string_ids = {s.identifier for s in rule.strings}
        try:
            tree = _parse_condition(rule.condition, string_ids)
        except YaraSyntaxError:
            continue
        if _as_bool(_evaluate(tree, matched, string_ids, filesize)):
            results.append(
                YaraMatchResult(
                    rule=rule.name,
                    tags=rule.tags,
                    meta=dict(rule.meta),
                    matched_strings=tuple(sorted(matched)),
                )
            )
    return results


__all__ = [
    "YaraMatchResult",
    "YaraRule",
    "YaraString",
    "YaraSyntaxError",
    "compile_yara_source",
    "scan_bytes",
]
