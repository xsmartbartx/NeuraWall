"""SQL / command / template injection, path traversal and XSS in HTTP request metadata.

Evasion resistance, applied *before* any pattern:

* the path is URL-decoded and HTML-entity-decoded until it stops changing (double encoding,
  ``&#60;script&#62;``, ``javascript&colon;``); only entities closed by ``;`` are decoded, so a
  query such as ``?a=1&copy=2`` is left alone;
* Unicode is NFKC-folded (full-width ``\uff35\uff2e\uff29\uff2f\uff2e`` reads as ``union``) and lower-cased;
* MySQL versioned comments ``/*!50000UNION*/`` keep their content, other SQL comments collapse;
* nested Log4j lookups (``${${lower:j}ndi:``) are resolved;
* whitespace is collapsed.

Command-injection rules also see a *shell view* of the text, in which a newline separates
commands and quotes or backslashes inside a word are dropped (``c'a't`` reads as ``cat``),
the way a shell would read it.
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Any
from urllib.parse import unquote, unquote_plus

from neurawall.core.models import FlowRecord, ThreatLabel
from neurawall.modules.l7_classifier.detectors.base import Finding, calibrated

_SQL_VERSIONED_COMMENT = re.compile(r"/\*!\d*(.*?)\*/", re.S)
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_WS = re.compile(r"\s+")
# Only entities terminated by ";" (named, decimal or hex). html.unescape alone would also
# decode legacy forms without the semicolon, turning "?a=1&copy=2" into "?a=1\xa9=2".
_ENTITY = re.compile(r"&(?:#\d{1,7}|#x[0-9a-f]{1,6}|[a-z][a-z0-9]{1,31});", re.I)
# A Log4j lookup that evaluates to its own default or to a case-changed letter.
_LOG4J_LOOKUP = re.compile(
    r"\$\{(?:(?:lower|upper):|(?:env|sys|main|ctx|date|bundle|java|base64)?:[^:{}$]*:-|::-)"
    r"([^${}]*)\}"
)
# A quote or backslash inside a shell word, e.g. c'a't, c"a"t, c\at.
_SHELL_QUOTE = re.compile(r"(?<=[a-z0-9_])(?:''|\"\"|['\"\\])(?=[a-z0-9_'\"\\])")
_SEP = r"(?:;|\|\|?|&&|`|\$\(|\n)"

# (feature name, pattern, weight)
_SQLI = [
    ("sql_union_select", re.compile(r"\bunion\b\s*(all\s*)?\bselect\b"), 3.5),
    # OR/AND followed by a comparison that is always true or false: identical sides (x=x,
    # 'a'='a'), two numbers (1=1, 1=2) or two quoted strings. "a=b or c=d" in prose is not one.
    (
        "sql_tautology",
        re.compile(
            r"\b(or|and)\b\s*(?:(['\"]?)(\w+)\2\s*=\s*\2\3\2(?!\w)"
            r"|['\"]?\d+['\"]?\s*=\s*['\"]?\d+|['\"]\w*['\"]\s*=\s*['\"])"
        ),
        2.2,
    ),
    ("sql_quote_comment", re.compile(r"['\"]\s*(--|#|;)"), 2.5),
    ("sql_stacked_query", re.compile(r";\s*(drop|delete|insert|update|alter|create|exec)\b"), 3.5),
    ("sql_time_based", re.compile(r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\("), 3.0),
    ("sql_schema_probe", re.compile(r"\b(information_schema|sysobjects|sqlite_master)\b"), 3.0),
    ("sql_keywords", re.compile(r"\bselect\b.+\bfrom\b"), 1.5),
]
_CMDI = [
    (
        "cmd_separator_exec",
        re.compile(
            r"(;|\|\|?|&&|`|\$\()\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|python|perl|chmod|rm)\b"
        ),
        3.5,
    ),
    # A newline is a separator too, but prose in a text field has newlines, so the command
    # after one must look like a command: a fetch of a URL, a bare identity probe, or a shell
    # or interpreter given a path, a variable or a flag.
    (
        "cmd_newline_exec",
        re.compile(
            r"\n[^\S\n]*(?:(?:wget|curl)\s+(?:-\S+\s+)*(?:https?|ftp)://"
            r"|(?:whoami|uname|id)\s*(?:$|[;&|])"
            r"|(?:bash|sh|nc|ncat|python3?|perl|chmod|rm|cat)\s+"
            r"(?:(?:-\w+\s+)*[/.~$]|(?:-\w+\s*)+(?:$|[;&|])))"
        ),
        3.5,
    ),
    # /???/c?t: glob characters standing in for a command name right after a separator.
    ("cmd_glob_exec", re.compile(_SEP + r"[^\S\n]*/(?:[a-z?*]*/)*[a-z]*[?*][a-z?*]*"), 3.5),
    ("cmd_reverse_shell", re.compile(r"(\bnc\b.*-e|/bin/(ba)?sh|/dev/tcp/)"), 3.5),
    ("cmd_sensitive_file", re.compile(r"/etc/(passwd|shadow|hosts)|\bwin\.ini\b"), 2.0),
]
_TEMPLATE = [
    ("ssti_expression", re.compile(r"(\{\{.*\}\}|\$\{.*\}|<%.*%>|#\{.*\}|\{%.*%\})"), 2.0),
    # {{7*7}}, ${7*7}: the arithmetic probe that confirms template evaluation.
    (
        "ssti_arithmetic_probe",
        re.compile(r"(?:\{\{|\$\{|#\{|<%=?|\{%)\s*(?:print\s*\(?\s*)?\d+\s*[*+]\s*\d+"),
        1.5,
    ),
    # {% print ... %}, {% import %}: a Jinja/Twig statement block that executes something.
    ("ssti_statement", re.compile(r"\{%-?\s*(?:print|import|include|set|exec|macro)\b"), 1.5),
    # Reached through attribute or item access ("''.__class__", "['__globals__']"), not a
    # bare word, so a documentation search for "python __init__" is left alone.
    (
        "ssti_introspection",
        re.compile(r"[.\['\"]\s*__(class|globals|init|mro|subclasses|builtins)__"),
        3.5,
    ),
    ("jndi_lookup", re.compile(r"\$\{jndi:"), 4.5),
]
_TRAVERSAL = [
    # ../../, ..\..\ and Tomcat's ..;/..;/ (the ;-suffix is a path parameter Tomcat ignores).
    ("path_traversal", re.compile(r"(\.\.;?/|\.\.\\){2,}"), 3.0),
    # ....//....// becomes ../../ after a filter strips "../" once.
    ("traversal_nested", re.compile(r"(?:\.{4}[/\\]{1,2}){2,}"), 3.0),
    ("traversal_sensitive", re.compile(r"\.\.;?/.*(etc/|windows/|boot\.ini|\.ssh)"), 2.0),
    # A parameter whose whole value starts at a system file, e.g. ?file=/etc/passwd.
    (
        "absolute_sensitive_path",
        re.compile(r"=(?:/etc/(?:passwd|shadow|group|hosts)\b|/proc/self/|c:\\windows\\)"),
        2.2,
    ),
]
_XSS = [
    ("xss_script_tag", re.compile(r"<\s*script\b"), 3.5),
    ("xss_event_handler", re.compile(r"\bon(error|load|mouseover|focus)\s*="), 2.8),
    # Less common handlers, which need no user action or only a small one. Required to follow
    # tag or an attribute break-out (a quote), so a query parameter named "onchange" or a
    # documentation search for "button onclick=handler" is left alone.
    (
        "xss_event_handler_rare",
        re.compile(
            r"(?:<[a-z][^<>]*[\s/]|[\"'][\s/]*)on(toggle|begin|animationstart|animationend|transitionend|pointerover"
            r"|pointerenter|mouseenter|focusin|pageshow|hashchange|resize|scroll|wheel|click"
            r"|dblclick|input|keydown|keyup|blur|submit|start|finish)\s*="
        ),
        2.8,
    ),
    ("xss_js_uri", re.compile(r"javascript\s*:"), 2.5),
]
_SCANNER_UA = re.compile(
    r"(sqlmap|nikto|nmap|masscan|acunetix|nessus|wpscan|dirbuster|gobuster|"
    r"nuclei|zgrab|hydra)",
    re.I,
)

_GROUPS: list[tuple[ThreatLabel, list[tuple[str, re.Pattern[str], float]], float]] = [
    (ThreatLabel.SQL_INJECTION, _SQLI, -3.0),
    (ThreatLabel.COMMAND_INJECTION, _CMDI, -3.0),
    (ThreatLabel.TEMPLATE_INJECTION, _TEMPLATE, -3.0),
    (ThreatLabel.PATH_TRAVERSAL, _TRAVERSAL, -2.5),
    (ThreatLabel.XSS, _XSS, -3.0),
]


def _decode(path: str) -> str:
    # "+" means a space only in the query string as sent; a "+" that appears after a later
    # percent or entity decoding (%252B, &#43;) is a literal plus, as in {{7+7}}.
    s = path
    for i in range(4):
        unquoted = unquote_plus(s) if i == 0 else unquote(s)
        decoded = _ENTITY.sub(lambda m: html.unescape(m.group(0)), unquoted)
        if decoded == s:
            break
        s = decoded
    return s


def _fold(path: str) -> str:
    s = unicodedata.normalize("NFKC", _decode(path)).lower()
    s = _SQL_VERSIONED_COMMENT.sub(r" \1 ", s)
    s = _SQL_COMMENT.sub(" ", s)
    for _ in range(4):
        resolved = _LOG4J_LOOKUP.sub(r"\1", s)
        if resolved == s:
            break
        s = resolved
    return s


def normalise(path: str) -> str:
    return _WS.sub(" ", _fold(path))


def shell_view(path: str) -> str:
    """The text the way a shell would split it: newlines kept as separators, quotes dropped."""
    s = _fold(path).replace("\r", "\n")
    s = _SHELL_QUOTE.sub("", _SHELL_QUOTE.sub("", s))
    return re.sub(r"[ \t\f\v]+", " ", s)


def _pattern_hits(text: str, patterns: Any) -> list[tuple[str, float, str | float | None]]:
    hits: list[tuple[str, float, str | float | None]] = []
    for name, pattern, weight in patterns:
        m = pattern.search(text)
        if m:
            hits.append((name, weight, m.group(0)))
    return hits


def detect(flow: FlowRecord) -> list[Finding]:
    http = flow.l7.http if flow.l7 else None
    if http is None:
        return []
    text = normalise(http.path)
    shell = shell_view(http.path)
    scanner = bool(http.user_agent and _SCANNER_UA.search(http.user_agent))
    findings: list[Finding] = []
    for label, patterns, bias in _GROUPS:
        evidence = _pattern_hits(
            shell if label is ThreatLabel.COMMAND_INJECTION else text, patterns
        )
        if not evidence:
            continue
        weights = [w for _, w, _ in evidence]
        extras: list[tuple[str, float, str | float | None]] = []
        if scanner:
            extras.append(("scanner_user_agent", 1.5, http.user_agent))
        if http.status and http.status >= 500:
            extras.append(("server_error_response", 0.5, float(http.status)))
        evidence += extras
        weights += [w for _, w, _ in extras]
        conf = calibrated(weights, bias)
        if conf >= 0.3:
            findings.append(Finding(label, round(conf, 4), "injection", evidence))
    return findings
