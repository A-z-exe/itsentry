"""Unit tests for the dependency-free YARA subset engine (Phase 5)."""

from __future__ import annotations

import pytest

from app.engines.yara_engine import (
    MAX_CONDITION_CHARS,
    MAX_RULE_SOURCE_CHARS,
    YaraRule,
    YaraSyntaxError,
    compile_yara_source,
    scan_bytes,
)

META_RULE = r"""
// Line comment before the rule
rule Meta_Test : tag_one tag_two {
  /* block comment inside */
  meta:
    author = "Sentinel \"Team\""
    severity = 9
    active = true
    missing = false
    escaped = "line\n\ttab \x41 back\\slash"
  strings:
    $a = "Invoke-Evil" nocase
    $b = "wideonly" wide
    $c = "cat" fullword ascii
    $r = /http:\/\/[a-z0-9.-]+\/gate/ nocase
  condition:
    any of them
}
"""


def test_compile_parses_meta_strings_tags_and_conditions():
    rules = compile_yara_source(META_RULE)
    assert len(rules) == 1
    rule = rules[0]
    assert isinstance(rule, YaraRule)
    assert rule.name == "Meta_Test"
    assert rule.tags == ("tag_one", "tag_two")
    assert rule.meta["author"] == 'Sentinel "Team"'
    assert rule.meta["severity"] == 9
    assert rule.meta["active"] is True
    assert rule.meta["missing"] is False
    assert rule.meta["escaped"] == "line\n\ttab A back\\slash"
    assert rule.condition == "any of them"

    strings = {item.identifier: item for item in rule.strings}
    assert strings["$a"].kind == "text"
    assert strings["$a"].nocase is True
    assert strings["$a"].ascii is True
    assert strings["$a"].wide is False
    assert strings["$a"].fullword is False
    assert strings["$b"].wide is True
    assert strings["$b"].ascii is False
    assert strings["$c"].fullword is True
    assert strings["$r"].kind == "regex"
    assert strings["$r"].compiled_regex is not None

    assert rule.meta["severity"] == 9
    assert scan_bytes(b"nothing", rules) == []


def test_scan_matches_nocase_text_and_reports_metadata():
    rules = compile_yara_source(META_RULE)
    matches = scan_bytes(b"please run INVOKE-EVIL now", rules)
    assert len(matches) == 1
    match = matches[0]
    assert match.rule == "Meta_Test"
    assert match.tags == ("tag_one", "tag_two")
    assert match.meta == rules[0].meta
    assert match.matched_strings == ("$a",)


def test_scan_wide_string_matches_utf16le_only():
    rule_source = 'rule Wide { strings: $w = "Malware" wide condition: $w }'
    rules = compile_yara_source(rule_source)
    assert scan_bytes(b"malware", rules) == []
    assert scan_bytes(b"M\x00a\x00l\x00w\x00a\x00r\x00e\x00", rules)[0].matched_strings == ("$w",)
    # With the ascii modifier as well, plain ASCII is also matched.
    both = compile_yara_source('rule Both { strings: $w = "Malware" wide ascii condition: $w }')
    assert scan_bytes(b"Malware", both)[0].matched_strings == ("$w",)
    assert scan_bytes(b"M\x00a\x00l\x00w\x00a\x00r\x00e\x00", both)[0].matched_strings == ("$w",)
    # Wide + nocase lower-cases ASCII-range bytes in UTF-16LE.
    nocase = compile_yara_source(
        'rule WideNoCase { strings: $w = "secret" wide nocase ascii condition: $w }'
    )
    assert scan_bytes("SeCrEt".encode("utf-16-le"), nocase)[0].matched_strings == ("$w",)


def test_scan_fullword_string_requires_word_boundaries():
    rules = compile_yara_source('rule Word { strings: $c = "cat" fullword condition: $c }')
    assert scan_bytes(b"concatenate", rules) == []
    assert scan_bytes(b"cat_9", rules) == []
    assert scan_bytes(b"the cat sat", rules)[0].matched_strings == ("$c",)
    assert scan_bytes(b"a-cat!", rules)[0].matched_strings == ("$c",)


def test_scan_regex_string_nocase_and_case_sensitive():
    rules = compile_yara_source("rule Rx { strings: $r = /evil[0-9]+/ nocase condition: $r }")
    assert scan_bytes(b"EVIL123", rules)[0].matched_strings == ("$r",)
    assert scan_bytes(b"good123", rules) == []
    sensitive = compile_yara_source("rule Rx2 { strings: $r = /EVIL[0-9]+/ condition: $r }")
    assert scan_bytes(b"EVIL123", sensitive)
    assert scan_bytes(b"evil123", sensitive) == []


def test_conditions_support_boolean_logic_and_string_lists():
    source = r"""
    rule Logic {
      strings:
        $a = "alpha"
        $b = "beta"
        $c = "gamma"
      condition:
        ($a and $b) and not $c
    }
    rule AtLeastTwo {
      strings:
        $a = "alpha"
        $b = "beta"
        $c = "gamma"
      condition:
        2 of ($a, $b, $c)
    }
    rule AllOf {
      strings:
        $a = "alpha"
        $b = "beta"
      condition:
        all of them
    }
    rule AnyOf {
      strings:
        $a = "alpha"
        $b = "beta"
      condition:
        any of them
    }
    rule OrRule {
      strings:
        $a = "alpha"
        $b = "beta"
      condition:
        $a or $b
    }
    """
    rules = compile_yara_source(source)
    names = {r.name for r in rules}
    assert names == {"Logic", "AtLeastTwo", "AllOf", "AnyOf", "OrRule"}

    only_alpha = {m.rule for m in scan_bytes(b"alpha", rules)}
    assert only_alpha == {"AnyOf", "OrRule"}

    alpha_beta = {m.rule for m in scan_bytes(b"alpha beta", rules)}
    assert alpha_beta == {"Logic", "AtLeastTwo", "AllOf", "AnyOf", "OrRule"}

    alpha_beta_gamma = {m.rule for m in scan_bytes(b"alpha beta gamma", rules)}
    assert alpha_beta_gamma == {"AtLeastTwo", "AllOf", "AnyOf", "OrRule"}

    beta_gamma = {m.rule for m in scan_bytes(b"beta gamma", rules)}
    assert beta_gamma == {"AtLeastTwo", "AnyOf", "OrRule"}

    assert scan_bytes(b"delta", rules) == []


def test_conditions_support_filesize_and_boolean_literals():
    source = r"""
    rule Small {
      strings:
        $a = "MZ"
      condition:
        $a and filesize < 100
    }
    rule Large {
      condition:
        filesize >= 100
    }
    rule Never {
      strings:
        $a = "never"
      condition:
        false
    }
    rule Always {
      condition:
        true and not false
    }
    rule Exact {
      condition:
        filesize == 4
    }
    """
    rules = compile_yara_source(source)
    assert {m.rule for m in scan_bytes(b"MZ\x00\x00", rules)} == {"Small", "Always", "Exact"}
    assert {m.rule for m in scan_bytes(b"MZ" + b"x" * 120, rules)} == {"Large", "Always"}


def test_escaped_string_values_and_multiple_rules_in_one_source():
    source = r"""
    rule First {
      strings:
        $a = "line1\nline2"
        $b = "quote\"here"
      condition:
        any of them
    }
    rule Second {
      strings:
        $x = "second"
      condition:
        $x
    }
    """
    rules = compile_yara_source(source)
    assert [r.name for r in rules] == ["First", "Second"]
    assert rules[0].strings[0].pattern == "line1\nline2"
    assert rules[0].strings[1].pattern == 'quote"here'
    assert [m.rule for m in scan_bytes(b"line1\nline2", rules)] == ["First"]
    assert [m.rule for m in scan_bytes(b"second", rules)] == ["Second"]
    assert [m.rule for m in scan_bytes(b'quote"here second', rules)] == ["First", "Second"]


def test_regex_string_with_escaped_slash_is_parsed():
    source = r"rule URLs { strings: $r = /https?:\/\/bad\.example\/[a-z]+/ condition: $r }"
    rules = compile_yara_source(source)
    assert scan_bytes(b"visit http://bad.example/payload now", rules)[0].matched_strings == ("$r",)
    assert scan_bytes(b"https://good.example/", rules) == []


def test_comments_are_ignored_but_not_inside_strings():
    source = """
    // top comment
    /* multi
       line */
    rule Commented { // trailing
      strings:
        $a = "http://inside-string"
      condition:
        $a // condition comment
    }
    """
    rules = compile_yara_source(source)
    assert rules[0].strings[0].pattern == "http://inside-string"
    assert scan_bytes(b"http://inside-string", rules)[0].matched_strings == ("$a",)


@pytest.mark.parametrize(
    "source",
    [
        "",
        "   ",
        "not a rule at all",
        "rule OnlyHeader {",
        'rule NoCondition { strings: $a = "x" }',
        "rule Duplicate {",
    ],
)
def test_compile_rejects_malformed_sources(source: str):
    with pytest.raises(YaraSyntaxError):
        compile_yara_source(source)


def test_compile_enforces_size_limits():
    too_big = "rule Big { condition: true }" + " " * MAX_RULE_SOURCE_CHARS
    with pytest.raises(YaraSyntaxError, match="too large"):
        compile_yara_source(too_big)
    with pytest.raises(YaraSyntaxError, match="empty"):
        compile_yara_source(None)  # type: ignore[arg-type]


def test_compile_rejects_unterminated_block_comment():
    with pytest.raises(YaraSyntaxError, match="Unterminated block comment"):
        compile_yara_source("rule A { condition: true } /* never closed")


def test_compile_rejects_duplicate_rule_names():
    source = "rule Same { condition: true } rule Same { condition: false }"
    with pytest.raises(YaraSyntaxError, match="Duplicate rule name"):
        compile_yara_source(source)


def test_compile_rejects_duplicate_sections_and_meta_errors():
    with pytest.raises(YaraSyntaxError, match="Duplicate section"):
        compile_yara_source("rule A { meta: a = 1 meta: b = 2 condition: true }")
    with pytest.raises(YaraSyntaxError, match="Invalid meta"):
        compile_yara_source("rule A { meta: bad line condition: true }")
    with pytest.raises(YaraSyntaxError, match="Invalid meta value"):
        compile_yara_source("rule A { meta: x = notanumber condition: true }")


def test_compile_meta_accepts_comma_suffix():
    rules = compile_yara_source('rule A { meta:\n a = 1,\n b = "x",\n condition: true }')
    assert rules[0].meta == {"a": 1, "b": "x"}


def test_compile_rejects_invalid_string_definitions():
    with pytest.raises(YaraSyntaxError, match="Invalid string"):
        compile_yara_source("rule A { strings: bad condition: true }")
    with pytest.raises(YaraSyntaxError, match="Unsupported string modifier"):
        compile_yara_source('rule A { strings: $a = "x" base64 condition: $a }')
    with pytest.raises(YaraSyntaxError, match="Duplicate string identifier"):
        compile_yara_source('rule A { strings:\n $a = "x"\n $a = "y"\n condition: $a }')
    with pytest.raises(YaraSyntaxError, match="Empty text string"):
        compile_yara_source('rule A { strings: $a = "" condition: $a }')
    with pytest.raises(YaraSyntaxError, match="too long"):
        compile_yara_source(f'rule A {{ strings: $a = "{"x" * 1025}" condition: $a }}')
    with pytest.raises(YaraSyntaxError, match="regular expression"):
        compile_yara_source("rule A { strings: $a = /[/ condition: $a }")
    with pytest.raises(YaraSyntaxError, match="Expected string identifier"):
        compile_yara_source('rule A { strings: $a = "x" condition: 2 of (5) }')


def test_compile_rejects_invalid_conditions():
    with pytest.raises(YaraSyntaxError, match="no condition section"):
        compile_yara_source('rule A { strings: $a = "x" }')
    with pytest.raises(YaraSyntaxError, match="Unknown string identifier"):
        compile_yara_source('rule A { strings: $a = "x" condition: $b }')
    with pytest.raises(YaraSyntaxError, match="empty condition"):
        compile_yara_source('rule A { strings: $a = "x" condition:    }')
    with pytest.raises(YaraSyntaxError, match="Unsupported identifier"):
        compile_yara_source("rule A { condition: something }")
    with pytest.raises(YaraSyntaxError, match="trailing token"):
        compile_yara_source("rule A { condition: true false }")
    with pytest.raises(YaraSyntaxError, match="Unexpected"):
        compile_yara_source("rule A { condition: @ }")
    with pytest.raises(YaraSyntaxError, match="Expected 'them'"):
        compile_yara_source("rule A { condition: any of 5 }")
    with pytest.raises(YaraSyntaxError, match="Unexpected end"):
        compile_yara_source("rule A { condition: true and }")
    with pytest.raises(YaraSyntaxError, match="Unexpected token"):
        compile_yara_source("rule A { condition: filesize >> 1 }")
    with pytest.raises(YaraSyntaxError, match="Condition is too long"):
        compile_yara_source("rule A { condition: " + "true and " * 300 + "true }")


def test_condition_size_limit_constant_is_sane():
    assert MAX_CONDITION_CHARS == 2048


def test_scan_skips_rules_with_invalid_runtime_condition():
    valid = compile_yara_source('rule Good { strings: $a = "hit" condition: $a }')[0]
    broken = YaraRule(
        name="Broken",
        tags=(),
        meta={},
        strings=valid.strings,
        condition="???",
    )
    results = scan_bytes(b"hit", [broken, valid])
    assert [item.rule for item in results] == ["Good"]


def test_scan_handles_binary_and_utf8_content():
    rules = compile_yara_source('rule Txt { strings: $a = "café" condition: $a }')
    assert scan_bytes("le café noir".encode(), rules)[0].matched_strings == ("$a",)
    assert scan_bytes(b"\xff\xfe\x00\x01", rules) == []


def test_case_insensitive_wide_matching_with_nocase_only():
    source = 'rule WN { strings: $a = "abc" wide nocase condition: $a }'
    rules = compile_yara_source(source)
    assert scan_bytes("A B C".replace(" ", "").encode("utf-16-le"), rules)
    assert scan_bytes("xyz".encode("utf-16-le"), rules) == []
