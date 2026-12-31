#!/usr/bin/env python3
# ==============================================================================
# Title:        sshd_lint
# Description:  Zero-dependency static analyzer for OpenSSH sshd_config files.
#               Audits configs offline against CIS, Mozilla and NIST baselines.
# Author:       capitan0n
# Date:         July 2026
# ==============================================================================
"""
sshd_lint — Static analyzer for sshd_config files.

Usage:
    sshd-lint
    sshd-lint /path/to/sshd_config
    sshd-lint sshd_config --severity high
    sshd-lint sshd_config --format json
    sshd-lint sshd_config --openssh-version 8.9
    sshd-lint sshd_config --base-dir /etc/ssh

    # Without installing, from a source checkout:
    python -m sshd_lint /path/to/sshd_config

References used in rules:
    - CIS Benchmark for Linux (SSH section)
    - Mozilla OpenSSH Guidelines (https://infosec.mozilla.org/guidelines/openssh)
    - NIST SP 800-53
    - OpenSSH official documentation
"""

import argparse
import glob
import json
import os
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Optional

__version__ = "1.5.2"

# Raw string: the art contains backslashes that must not be read as escapes.
# Kept at 51 columns so it never wraps on an 80-column terminal.
BANNER = r"""
             _          _         _  _         _
 ___   ___  | |__    __| |       | |(_) _ __  | |_
/ __| / __| | '_ \  / _` |       | || || '_ \ | __|
\__ \ \__ \ | | | || (_| |       | || || | | || |_
|___/ |___/ |_| |_| \__,_| _____ |_||_||_| |_| \__|
"""

if sys.version_info < (3, 10):
    sys.exit("Error: sshd_lint requires Python 3.10 or newer.")


# ---------------------------------------------------------------------------
# Severity levels
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

# ---------------------------------------------------------------------------
# Cumulative directives
#
# In sshd_config, the FIRST occurrence of a directive wins and any later
# occurrence is silently ignored — EXCEPT for the directives listed here,
# which OpenSSH genuinely accepts multiple times and accumulates.
#
# Sources: sshd_config(5), OpenSSH source (servconf.c)
# ---------------------------------------------------------------------------

CUMULATIVE_DIRECTIVES = {
    # AcceptEnv lines accumulate the list of accepted env variables
    "acceptenv",
    # Multiple HostKey paths load different key types (ed25519, rsa, ecdsa…)
    "hostkey",
    # One HostCertificate per HostKey -- servconf.c appends unconditionally
    "hostcertificate",
    # Include may legitimately appear many times; the parser expands it and
    # never stores it as a directive, but listing it here documents intent.
    "include",
    # Multiple ListenAddress lines bind to multiple addresses/ports
    "listenaddress",
    # Multiple Port lines listen on multiple ports simultaneously
    "port",
    # One Subsystem line per subsystem name (e.g. sftp, netconf)
    "subsystem",
    # NOT setenv: servconf.c keeps only the first SetEnv line
    # ("if (!*activep || uvalue != 0) continue").
    # Match is a block header, handled separately by the parser
    "match",
    # sshd_config(5): each of these "may appear multiple times ... with
    # each instance appending to the list" -- unlike most directives,
    # they are NOT first-wins. Verify with `sshd -T` if in doubt.
    "allowusers",
    "allowgroups",
    "denyusers",
    "denygroups",
}

# Older releases assigned these on every occurrence. Keep that baseline
# unless the target is at or beyond the upstream switch to first-wins.
FIRST_WINS_SINCE = {
    "maxstartups": (10, 1),
    "ipqos": (10, 3),
    "fingerprinthash": (10, 7),
}


def _last_wins(key: str, version: Optional[tuple[int, int]]) -> bool:
    since = FIRST_WINS_SINCE.get(key)
    return since is not None and (version is None or version < since)


# Keywords allowed inside a Match block (SSHCFG_ALL in servconf.c, OpenSSH
# 9.6), by canonical name. sshd re-reads the config for every connection and
# applies these, when they follow 'Match all', on top of the global values --
# see SshdConfigParser.get_global().
MATCH_DIRECTIVES = {
    "acceptenv", "allowagentforwarding", "allowgroups",
    "allowstreamlocalforwarding", "allowtcpforwarding", "allowusers",
    "authenticationmethods", "authorizedkeyscommand",
    "authorizedkeyscommanduser", "authorizedkeysfile",
    "authorizedprincipalscommand", "authorizedprincipalscommanduser",
    "authorizedprincipalsfile", "banner", "casignaturealgorithms",
    "channeltimeout", "chrootdirectory", "clientalivecountmax",
    "clientaliveinterval", "denygroups", "denyusers", "disableforwarding",
    "exposeauthinfo", "forcecommand", "gatewayports", "gssapiauthentication",
    "hostbasedacceptedalgorithms", "hostbasedauthentication",
    "hostbasedusesnamefrompacketonly", "ignorerhosts", "ipqos",
    "kbdinteractiveauthentication", "kerberosauthentication", "loglevel",
    "logverbose", "maxauthtries", "maxsessions", "passwordauthentication",
    "permitemptypasswords", "permitlisten", "permitopen", "permitrootlogin",
    "permittty", "permittunnel", "permituserrc", "pubkeyacceptedalgorithms",
    "pubkeyauthentication", "pubkeyauthoptions", "rdomain", "rekeylimit",
    "requiredrsasize", "revokedkeys", "setenv", "streamlocalbindmask",
    "streamlocalbindunlink", "subsystem", "trustedusercakeys",
    "unusedconnectiontimeout", "x11displayoffset", "x11forwarding",
    "x11uselocalhost",
}

# ---------------------------------------------------------------------------
# Directive aliases
#
# Options renamed across OpenSSH releases. Both spellings set the SAME option
# in servconf.c, so first-wins applies across them: whichever spelling comes
# first in the file is the one sshd uses. Keys are folded to the modern name
# for lookup and duplicate detection.
# ---------------------------------------------------------------------------

DIRECTIVE_ALIASES = {
    "challengeresponseauthentication": "kbdinteractiveauthentication",
    "pubkeyacceptedkeytypes":          "pubkeyacceptedalgorithms",
    "hostbasedacceptedkeytypes":       "hostbasedacceptedalgorithms",
}


def _canonical_key(key: str) -> str:
    k = key.lower()
    return DIRECTIVE_ALIASES.get(k, k)


def _strip_comment(line: str) -> str:
    """Remove a trailing comment from a config line.

    Since OpenSSH 8.7, sshd splits lines with argv_split(..., 1), which ends
    the line at a '#' that starts a new word outside quotes. So
    'PermitRootLogin yes # temp' means 'yes'. Keeping the comment in the
    value made every value comparison fail and the directive pass silently.
    A '#' inside a word (e.g. 'Banner /etc/is#sue') is not a comment.
    """
    in_quote = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_quote = not in_quote
        elif ch == '#' and not in_quote and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line


def _sshd_lines(text: str):
    """Yield (lineno, line) the way sshd's load_server_config() reads them.

    sshd uses getline(), so only '\\n' ends a line. str.splitlines() also
    breaks on '\\r', '\\f', '\\v', U+0085, U+2028 and others, which let a
    comment such as '# note<U+2028>PermitRootLogin no' plant a directive
    only the linter saw -- shadowing the real 'PermitRootLogin yes' below
    it. sshd also copies each line with strlen(), so a NUL ends the line
    and drops its newline: what follows is appended to the next line.
    Leading ' \\t\\r' is stripped per physical line, as sshd does.
    """
    pending, start = "", 0
    for lineno, raw in enumerate(text.split("\n"), start=1):
        if not pending:
            start = lineno
        raw = raw.lstrip(" \t\r")
        nul = raw.find("\0")
        if nul != -1:
            pending += raw[:nul]
            continue
        yield start, pending + raw
        pending = ""
    if pending:
        yield start, pending


def _unquote_keyword(line: str) -> str:
    """Drop the quotes sshd's strdelim() accepts around the keyword.

    '"PermitRootLogin" yes' and 'Permit"RootLogin" yes' are both read by
    sshd as PermitRootLogin, but neither matched DIRECTIVE_RE, so the line
    was only a LOW "unparsed" finding. An unterminated quote is left alone:
    sshd ignores that line, and it stays reported as unparsed here.
    """
    i = 0
    while i < len(line) and line[i] not in ' \t"=':
        i += 1
    if i == len(line) or line[i] != '"':
        return line
    j = line.find('"', i + 1)
    if j == -1:
        return line
    return (line[:i] + line[i + 1:j] + " " + line[j + 1:]).strip()


def _argv_split(s: str) -> Optional[list[str]]:
    """Split arguments like OpenSSH's argv_split(), or None on a bad quote.

    sshd removes single and double quotes anywhere in a word and honours
    backslash escapes, so 'yes', "y"es and ye""s all mean yes to it.
    Returns None for an unterminated quote, which sshd rejects.
    """
    args: list[str] = []
    i, n = 0, len(s)
    while i < n:
        if s[i] in " \t":
            i += 1
            continue
        arg: list[str] = []
        quote = ""
        while i < n:
            c = s[i]
            if c == "\\" and i + 1 < n and (
                s[i + 1] in "'\"\\" or (not quote and s[i + 1] == " ")
            ):
                arg.append(s[i + 1])
                i += 2
                continue
            if not quote and c in " \t":
                break
            if not quote and c in "'\"":
                quote = c
            elif quote and c == quote:
                quote = ""
            else:
                arg.append(c)
            i += 1
        if quote:
            return None
        args.append("".join(arg))
    return args


_STRDELIM_RE = re.compile(r'[ \t\r\n"=]')


def _strdelim(s: str) -> tuple[Optional[str], Optional[str]]:
    """Split one word off s like OpenSSH's strdelim(), which reads Match.

    Returns (word, rest). rest is None once the line is used up; word is
    None for an unterminated quote. Only double quotes are special, and a
    single '=' separates words just like whitespace.
    """
    m = _STRDELIM_RE.search(s)
    if m is None:
        return s, None
    i = m.start()
    if s[i] == '"':
        s = s[:i] + s[i + 1:]
        j = s.find('"', i)
        if j == -1:
            return None, None
        return s[:j], s[j + 1:].lstrip(" \t\r\n")
    rest = s[i + 1:].lstrip(" \t\r\n")
    if s[i] != "=" and rest.startswith("="):
        rest = rest[1:].lstrip(" \t\r\n")
    return s[:i], rest


def _match_is_all(condition: str) -> bool:
    """True if sshd reads this Match condition as 'all'.

    match_cfg_line() takes the first word via strdelim(), so 'Match "all"'
    is 'all' too; only a comment may follow it. Comparing the raw string
    missed that, and left every later line scoped to a Match named '"all"'.
    """
    attrib, rest = _strdelim(condition)
    if attrib is None or attrib.lower() != "all":
        return False
    if rest is None:
        return True
    arg, _ = _strdelim(rest)
    return not arg or arg.startswith("#")


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """One lint finding produced by a rule."""
    severity:    Severity
    directive:   str
    value:       str
    message:     str
    detail:      str
    references:  list[str] = field(default_factory=list)
    line:        Optional[int] = None
    # File the finding originates from. With Include expansion a bare line
    # number is ambiguous, so every finding tied to a directive carries the
    # file it was read from.
    source:      Optional[Path] = None
    # None  → global scope
    # str   → the Match condition that scopes this finding (e.g. "User anoncvs")
    match_scope: Optional[str] = None


@dataclass
class ParsedDirective:
    """One key-value pair extracted from sshd_config."""
    key:             str
    value:           str
    line:            int
    # The file this directive was read from -- not necessarily the top-level
    # config, since Include pulls in additional files with their own numbering.
    source:          Optional[Path] = None
    in_match:        bool = False
    match_condition: str  = ""
    # A global directive that follows 'Match all'. sshd re-reads the config
    # for every connection and applies such lines on top of the global
    # values -- see SshdConfigParser.get_global().
    after_match_all: bool = False


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class SshdConfigParser:
    """
    Parses an sshd_config file into a list of ParsedDirective objects.

    Handles:
      - Comments (#) and blank lines
      - Key Value and Key=Value syntax
      - Match blocks (including 'Match All' which resets global context)
      - Include directives with glob expansion
      - Circular Include protection
      - Match state threaded across Include boundaries (see below)

    Does NOT:
      - Evaluate Match block conditions (only records the condition string)

    Note on Match + Include
    -----------------------
    An Include inside a Match block is processed under that Match: servconf.c
    passes its `activep` pointer down into the included file. It also saves
    that state before the Include and restores it afterwards ("Don't let
    included files clobber the containing file's Match state"), so a Match
    opened inside an included file ends with that file and does NOT scope the
    rest of the parent. A 'Match all' inside a file included from a Match
    block returns to that enclosing Match, not to global scope.

    Note on Match all
    -----------------
    sshd re-reads the whole config for every connection and applies, on top
    of the global values, the matching Match blocks and every line after a
    'Match all'. So for keywords allowed in a Match block, a line after
    'Match all' overrides an earlier global line instead of being shadowed
    by it. Verified with `sshd -T` (OpenSSH 9.6).
    """

    DIRECTIVE_RE = re.compile(
        r'^(?P<key>[A-Za-z][A-Za-z0-9]+)\s*[=\s]\s*(?P<value>.+?)\s*$'
    )
    # Keyword and argument may be separated by any whitespace (tabs
    # included) or by '=', exactly like a regular directive.
    MATCH_RE   = re.compile(r'^Match(?:\s+|\s*=\s*)(.+)$', re.IGNORECASE)
    INCLUDE_RE = re.compile(r'^Include(?:\s+|\s*=\s*)(.+)$', re.IGNORECASE)

    # A single Include line matching more files than this is refused rather
    # than expanded. Guards against a typo'd glob (e.g. an absolute pattern
    # that resolves too close to "/") or a hostile config trying to make an
    # offline audit walk a large chunk of the filesystem.
    MAX_INCLUDE_MATCHES = 500

    # sshd refuses to start past this Include nesting depth
    # (SERVCONF_MAX_DEPTH in servconf.c).
    MAX_INCLUDE_DEPTH = 16

    def __init__(self, path: Path, base_dir: Path):
        self.path        = path
        self.base_dir    = base_dir
        self.directives: list[ParsedDirective]            = []
        # (file, Match state it was parsed under) -- see _parse_file().
        self._visited:   set[tuple[Path, bool, str, bool]] = set()
        self.parse_errors: list[tuple[Path, str]]         = []
        # Include patterns that matched zero files -- see rule_00_empty_includes.
        self.empty_includes: list[tuple[str, Path, int]]  = []
        # Lines that were not blank/comment/Match/Include and didn't match
        # DIRECTIVE_RE either -- see rule_00_unparsed_lines.
        self.unparsed_lines: list[tuple[Path, int, str]]  = []
        # Include globs that matched a directory -- see rule_00_include_dirs.
        self.include_dirs: list[tuple[str, Path, Path, int]] = []
        self._by_key: dict[str, list[ParsedDirective]]    = {}
        # Active Match context. An included file starts in its parent's
        # state, which is restored when it ends -- see the class docstring.
        self._in_match        = False
        self._match_condition = ""
        self._after_match_all = False
        # Scope a 'Match all' returns to: global at the top level, the
        # enclosing Match inside a file included from a Match block.
        self._match_base: tuple[bool, str] = (False, "")

    def parse(self) -> list[ParsedDirective]:
        self._parse_file(self.path)
        for d in self.directives:
            self._by_key.setdefault(_canonical_key(d.key), []).append(d)
        return self.directives

    @staticmethod
    def _unquote(value: str) -> str:
        """Remove quoting from a single-argument value as sshd does.

        sshd accepts `Banner "/etc/issue.net"`, and also `'yes'` or `"y"es`
        (see _argv_split). Only a value that is one argument is unwrapped;
        `AllowUsers "user one" two` is left alone, since joining it would
        corrupt the argument list.
        """
        args = _argv_split(value)
        if args is not None and len(args) == 1:
            return args[0]
        return value

    def _parse_file(self, path: Path, depth: int = 0):
        # sshd reads a file again each time it is included, scoped by the
        # Match state at that Include: a file pulled in under 'Match User x'
        # and later globally applies globally too. Skipping only a repeat
        # under the same state still keeps an Include loop finite.
        key = (path, self._in_match, self._match_condition,
               self._after_match_all)
        if key in self._visited:
            return
        self._visited.add(key)

        try:
            # newline="" keeps a lone '\r' in place: sshd does not treat it
            # as a line break, so neither may the linter.
            with path.open(errors="replace", newline="") as fh:
                text = fh.read()
        except OSError as exc:
            self.parse_errors.append((path, str(exc)))
            return

        for lineno, raw in _sshd_lines(text):
            line = _unquote_keyword(_strip_comment(raw.strip()))

            if not line:
                continue

            # ---- Match block header ----------------------------------------
            m = self.MATCH_RE.match(line)
            if m:
                condition = m.group(1).strip()
                # 'Match All' is a special keyword that ends any Match block
                # and returns to global context (man sshd_config §Match)
                if _match_is_all(condition):
                    self._in_match, self._match_condition = self._match_base
                    self._after_match_all = not self._in_match
                else:
                    # The same inner Match in two drop-ins can have different
                    # effects when the Include lines have different scopes.
                    if self._match_base[0]:
                        condition = f"({self._match_base[1]}) AND ({condition})"
                    self._in_match        = True
                    self._match_condition = condition
                continue

            # ---- Include directive ------------------------------------------
            m = self.INCLUDE_RE.match(line)
            if m:
                # sshd_config(5): "Multiple pathnames may be specified" on a
                # single Include line -- each is its own glob(7) pattern.
                # Split like sshd, so a quoted path with spaces stays whole.
                include_globs = _argv_split(m.group(1))
                if include_globs is None:
                    include_globs = [self._unquote(g) for g in m.group(1).split()]
                for include_glob in include_globs:
                    if not include_glob:
                        self.parse_errors.append((
                            Path(include_glob),
                            "invalid Include pattern: empty argument",
                        ))
                        continue
                    if Path(include_glob).is_absolute():
                        pattern = include_glob
                    else:
                        pattern = os.path.join(
                            glob.escape(str(self.base_dir)), include_glob
                        )
                    try:
                        # glob.glob, not Path.glob: it follows glob(3), which
                        # sshd uses -- '**' is a plain '*' rather than a
                        # recursive walk, and '*' does not match a leading
                        # '.'. Sorted by bytes, as glob(3) sorts whole paths.
                        matched = sorted(
                            (Path(p) for p in glob.glob(pattern)),
                            key=os.fsencode,
                        )
                    except (ValueError, OSError) as exc:
                        self.parse_errors.append((
                            Path(include_glob),
                            f"invalid Include pattern: {exc}",
                        ))
                        continue

                    # A glob such as 'sshd_config.d/*' routinely matches
                    # subdirectories.  Those are not config files; record
                    # them separately instead of letting the open() fail and
                    # surface as a CRITICAL "unreadable file".
                    matched_paths = [p for p in matched if p.is_file()]
                    for p in matched:
                        if p.is_dir():
                            self.include_dirs.append(
                                (include_glob, p, path, lineno)
                            )

                    if len(matched_paths) > self.MAX_INCLUDE_MATCHES:
                        self.parse_errors.append((
                            Path(include_glob),
                            f"matched {len(matched_paths)} files "
                            f"(> {self.MAX_INCLUDE_MATCHES}); refusing to expand",
                        ))
                        continue

                    if not matched_paths:
                        self.empty_includes.append((include_glob, path, lineno))
                    elif depth >= self.MAX_INCLUDE_DEPTH:
                        # Recursing further would also overflow Python's
                        # stack, and the traceback exited 1: a verdict code.
                        self.parse_errors.append((
                            Path(include_glob),
                            f"Include nested more than "
                            f"{self.MAX_INCLUDE_DEPTH} levels deep; sshd "
                            f"refuses to start (\"Too many recursive "
                            f"configuration includes\")",
                        ))
                        continue

                    for inc_path in matched_paths:
                        # resolve() so the same physical file reached via two
                        # literal paths (e.g. a symlink) is parsed only once
                        # per Match state.
                        self._include(inc_path.resolve(), depth + 1)
                continue

            # ---- Regular directive ------------------------------------------
            m = self.DIRECTIVE_RE.match(line)
            if m:
                self.directives.append(ParsedDirective(
                    key=m.group('key'),
                    value=self._unquote(m.group('value')),
                    line=lineno,
                    source=path,
                    in_match=self._in_match,
                    match_condition=self._match_condition,
                    after_match_all=self._after_match_all,
                ))
            else:
                self.unparsed_lines.append((path, lineno, line))

    def _include(self, path: Path, depth: int):
        """Parse an included file under the current Match state.

        sshd saves the Match state before an Include and restores it after
        ("Don't let included files clobber the containing file's Match
        state", servconf.c), so a Match left open in the included file ends
        with it. Letting it leak scoped the parent's later lines -- e.g. a
        global 'PermitRootLogin yes' -- to that Match instead of globally.
        """
        saved = (self._in_match, self._match_condition,
                 self._after_match_all, self._match_base)
        self._match_base = (self._in_match, self._match_condition)
        try:
            self._parse_file(path, depth)
        finally:
            (self._in_match, self._match_condition,
             self._after_match_all, self._match_base) = saved

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------

    def get_global(
        self, key: str, version: Optional[tuple[int, int]] = None,
    ) -> Optional[ParsedDirective]:
        """Return the global (non-Match) directive sshd actually uses.

        Normally the FIRST global occurrence wins (CUMULATIVE_DIRECTIVES are
        handled separately by callers), with two exceptions sshd -T confirms:
          - some older releases keep the last occurrence (see _last_wins);
          - for a keyword allowed in a Match block, a line after 'Match all'
            is re-applied to every connection and overrides any global line,
            so the first such line wins over the ones before 'Match all'.
        """
        k = _canonical_key(key)
        found = [d for d in self._by_key.get(k, ()) if not d.in_match]
        if not found:
            return None
        if k in MATCH_DIRECTIVES:
            found = [d for d in found if d.after_match_all] or found
        return found[-1] if _last_wins(k, version) else found[0]

    def get_global_all(self, key: str) -> list[ParsedDirective]:
        """Return ALL global occurrences of a directive (for duplicate detection)."""
        return [d for d in self._by_key.get(_canonical_key(key), ())
                if not d.in_match]

    def get_all(self, key: str) -> list[ParsedDirective]:
        """Return all directives (global + Match) with the given key."""
        return list(self._by_key.get(_canonical_key(key), ()))

    def effective_assignments(self, key: str) -> list[ParsedDirective]:
        """Global value and possible Match overrides for a first-wins option."""
        active = self.get_global(key)
        result = [active] if active else []
        if _canonical_key(key) not in MATCH_DIRECTIVES:
            return result

        # On the per-connection pass, the first value for an identical
        # condition wins. A value under Match all covers every later block.
        seen: set[str] = set()
        for d in self.get_all(key):
            if d.after_match_all:
                break
            if d.in_match and d.match_condition not in seen:
                seen.add(d.match_condition)
                result.append(d)
        return result

    def get_shadowed_globals(
        self, version: Optional[tuple[int, int]] = None,
    ) -> list[tuple[ParsedDirective, ParsedDirective]]:
        """Return (winner, shadowed) pairs for duplicate global directives.

        sshd silently ignores every global occurrence of a directive except
        the one get_global() returns.  This method finds those shadowed lines
        so we can warn the operator.

        Cumulative directives (see CUMULATIVE_DIRECTIVES) are excluded because
        sshd genuinely uses all of their occurrences.
        """
        winners:  dict[str, Optional[ParsedDirective]]               = {}
        shadowed: list[tuple[ParsedDirective, ParsedDirective]]      = []

        for d in self.directives:
            if d.in_match:
                continue
            k = _canonical_key(d.key)
            if k in CUMULATIVE_DIRECTIVES:
                continue
            if k not in winners:
                winners[k] = self.get_global(k, version)
            winner = winners[k]
            if winner is not None and d is not winner:
                shadowed.append((winner, d))

        return shadowed


# ---------------------------------------------------------------------------
# OpenSSH defaults
#
# Compiled-in defaults for OpenSSH 8.x.
# Source: sshd_config(5) man page for OpenSSH 8.9p1.
# ---------------------------------------------------------------------------

OPENSSH_DEFAULTS: dict[str, str] = {
    "permitrootlogin":                 "prohibit-password",
    "passwordauthentication":          "yes",
    "permitemptypasswords":            "no",
    # Upstream default is 'yes' (the 8.7 rename to KbdInteractive kept it).
    # Debian/Ubuntu ship 'no' in their sshd_config, which is why an explicit
    # line is what usually decides this; stored under the canonical name.
    "kbdinteractiveauthentication":    "yes",
    "pubkeyauthentication":            "yes",
    "hostbasedauthentication":         "no",
    "ignorerhosts":                    "yes",
    "authorizedkeysfile":              ".ssh/authorized_keys",   # NOTE: correct spelling
    "usepam":                          "no",
    "x11forwarding":                   "no",
    "allowtcpforwarding":              "yes",
    "allowagentforwarding":            "yes",
    "permittunnel":                    "no",
    "gatewayports":                    "no",
    "logingracetime":                  "120",
    "maxauthtries":                    "6",
    "maxsessions":                     "10",
    "maxstartups":                     "10:30:100",
    "banner":                          "none",
    "loglevel":                        "INFO",
    "printlastlog":                    "yes",
    "strictmodes":                     "yes",
    "permituserenvironment":           "no",
    "tcpkeepalive":                    "yes",
    "usedns":                          "no",
    "compression":                     "delayed",
    "clientaliveinterval":             "0",
    "clientalivecountmax":             "3",
    "port":                            "22",
    # The four entries below document OpenSSH's compiled-in algorithm
    # defaults for reference only. Rules 40-45 evaluate a directive ONLY when
    # it is explicitly set in the config.
    #
    # Be aware of what that means: the compiled-in "macs" list below still
    # contains hmac-sha1 and umac-64@openssh.com, both of which appear in
    # WEAK_MACS. A config that never mentions MACs is therefore reported
    # clean by this tool while still negotiating SHA-1-based and 64-bit-tag
    # MACs. That is a deliberate scope decision -- flagging the vendor
    # default would fire on nearly every config in existence -- but it is a
    # blind spot, not an endorsement. CIS and Mozilla both recommend setting
    # an explicit algorithm list rather than relying on the defaults.
    "ciphers": (
        "chacha20-poly1305@openssh.com,"
        "aes128-ctr,aes192-ctr,aes256-ctr,"
        "aes128-gcm@openssh.com,aes256-gcm@openssh.com"
    ),
    "macs": (
        "umac-64-etm@openssh.com,umac-128-etm@openssh.com,"
        "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
        "hmac-sha1-etm@openssh.com,"
        "umac-64@openssh.com,umac-128@openssh.com,"
        "hmac-sha2-256,hmac-sha2-512,hmac-sha1"
    ),
    "kexalgorithms": (
        "curve25519-sha256,curve25519-sha256@libssh.org,"
        "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
        "diffie-hellman-group-exchange-sha256,"
        "diffie-hellman-group16-sha512,"
        "diffie-hellman-group18-sha512,"
        "diffie-hellman-group14-sha256"
    ),
    "hostkeyalgorithms": (
        "ecdsa-sha2-nistp256-cert-v01@openssh.com,"
        "ecdsa-sha2-nistp384-cert-v01@openssh.com,"
        "ecdsa-sha2-nistp521-cert-v01@openssh.com,"
        "ssh-ed25519-cert-v01@openssh.com,"
        "rsa-sha2-512-cert-v01@openssh.com,"
        "rsa-sha2-256-cert-v01@openssh.com,"
        "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,"
        "ssh-ed25519,rsa-sha2-512,rsa-sha2-256"
    ),
}

WEAK_CIPHERS = {
    "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
    "arcfour", "arcfour128", "arcfour256",
    "blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se",
}
WEAK_MACS = {
    "hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
    "hmac-ripemd160", "umac-32@openssh.com", "umac-64@openssh.com",
}
WEAK_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "gss-gex-sha1-",
    "gss-group1-sha1-",
    "gss-group14-sha1-",
}
WEAK_SIGNATURES = {"ssh-dss", "ssh-rsa"}
WEAK_HOSTKEY = WEAK_SIGNATURES | {
    "ssh-dss-cert-v01@openssh.com", "ssh-rsa-cert-v01@openssh.com",
}
# Only diagnose known classical lists. Unknown future/vendor algorithms
# could be hybrid. The removal case covers upstream defaults across versions.
CLASSICAL_KEX = WEAK_KEX | {
    "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256",
}
# First upstream server release to include each name in the default list.
HYBRID_DEFAULTS = {
    "sntrup761x25519-sha512@openssh.com": (8, 9),
    "sntrup761x25519-sha512": (9, 9),
    "mlkem768x25519-sha256": (9, 9),
}

# Ports that offer near-zero obscurity benefit for SSH: they appear in every
# off-the-shelf scanner's SSH port list, so users often pick them thinking
# they've hardened the service when they've only marginally reduced their
# bot-scan volume.
COMMONLY_SCANNED_ALT_PORTS = {2222, 22222, 2022, 22022, 222, 2200}


# sshd's convtime(3) time format: a run of <number><unit> pairs, where a
# bare number means seconds. "600", "10m" and "5m600s" are all valid and all
# accepted by sshd for LoginGraceTime / ClientAliveInterval.
_TIME_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_TIME_TOKEN_RE = re.compile(r'([0-9]+)([smhdwSMHDW]?)')


def _parse_time(value: str) -> Optional[int]:
    """Parse an sshd time specification into seconds, or None if malformed.

    Returning None rather than raising lets callers distinguish "not a time"
    from "zero seconds" -- a distinction that matters, because 0 is a
    meaningful (and dangerous) value for LoginGraceTime.
    """
    v = value.strip()
    if not v:
        return None
    total = 0
    pos   = 0
    for m in _TIME_TOKEN_RE.finditer(v):
        if m.start() != pos:      # unexpected characters between tokens
            return None
        unit = m.group(2).lower()
        # OpenSSH's convtime returns a signed int. Bound the conversion
        # before int() so oversized config values cannot raise ValueError.
        digits = m.group(1).lstrip("0")
        if len(digits) > 10:
            return None
        total += int(digits or "0") * _TIME_UNITS[unit]
        if total > 2**31 - 1:
            return None
        pos = m.end()
    if pos != len(v):             # trailing junk
        return None
    return total


def _version_tuple(value: str) -> Optional[tuple[int, int]]:
    """Parse an OpenSSH version like '8.9' or '9.6p1' into (major, minor).

    Deliberately NOT float(): float('8.10') < float('8.9') is True, which
    would silently invert every version comparison from OpenSSH 8.10 onward.
    """
    m = re.fullmatch(r'([0-9]{1,3})(?:\.([0-9]{1,3})(?:p[0-9]+)?)?', value.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0))


def _parse_algorithm_directive(value: str) -> tuple[str, set[str]]:
    """Split a Ciphers/MACs/KexAlgorithms/HostKeyAlgorithms/
    PubkeyAcceptedAlgorithms value into (mode, algorithms).

    Since OpenSSH 7.x these directives accept, in addition to a plain
    comma-separated list that replaces the compiled-in default outright:
      "+list"  -- append list to the default set
      "-list"  -- remove list (wildcards allowed) from the default set
      "^list"  -- move list to the front of the default set

    A weak algorithm named in a "+"/"^" list still ends up in the effective
    set and must be checked; one named in a "-" list is being removed, so
    it is not a risk.
    """
    v = value.strip()
    prefix_modes = {"+": "append", "-": "remove", "^": "prepend"}
    if v and v[0] in prefix_modes:
        mode, rest = prefix_modes[v[0]], v[1:]
    else:
        mode, rest = "replace", v
    algorithms = {a.strip() for a in rest.split(',') if a.strip()}
    return mode, algorithms


def _algorithm_matches(name: str, pattern: str) -> bool:
    # OpenSSH supports * and ? only. Keep '[' literal and preserve case.
    return fnmatchcase(name, pattern.replace("[", "[[]"))


def _removes_hybrids(patterns: set[str], version: Optional[tuple[int, int]]) -> bool:
    defaults = [name for name, since in HYBRID_DEFAULTS.items()
                if version is None or version >= since]
    # A negated pattern exempts matching names from the removal list.
    for name in defaults:
        if any(_algorithm_matches(name, p[1:]) for p in patterns if p.startswith("!")):
            return False
        if not any(_algorithm_matches(name, p) for p in patterns):
            return False
    return bool(defaults)


# ---------------------------------------------------------------------------
# Rule engine
# ---------------------------------------------------------------------------

class RuleEngine:
    """
    Runs all lint rules against a parsed config.

    Each rule is a method named rule_NN_*.  The run() method discovers
    them automatically via dir(), so adding a new rule requires only a
    new method — no registration step needed.
    """

    CIS_REF  = "CIS Benchmark for Linux"
    MOZ_REF  = "Mozilla OpenSSH Guidelines"
    NIST_REF = "NIST SP 800-53 AC-17"
    MAN_REF  = "sshd_config(5)"

    def __init__(self, parser: SshdConfigParser,
                 openssh_version: Optional[str] = None):
        self.parser          = parser
        self.openssh_version = openssh_version
        self.findings:       list[Finding] = []
        self.defaults        = dict(OPENSSH_DEFAULTS)
        self._version = _version_tuple(openssh_version) if openssh_version else None
        self._apply_version_defaults()

    def _apply_version_defaults(self):
        """Adjust baseline defaults for the target OpenSSH version."""
        # Before 7.0, PermitRootLogin defaulted to 'yes'
        if self._version is not None and self._version < (7, 0):
            self.defaults["permitrootlogin"] = "yes"

    def _get_directive(self, key: str) -> Optional[ParsedDirective]:
        return self.parser.get_global(key, self._version)

    def _get_directive_any(self, *keys: str) -> tuple[str, Optional[ParsedDirective]]:
        """Return (matched_key, directive) for the first key that is set.

        Several sshd options were renamed across releases and both spellings
        remain accepted. Checking only the modern name silently misses a
        config written for an older server, so rules that care look up every
        alias and report under whichever one the operator actually used.
        """
        # The parser folds aliases together, so this returns whichever
        # spelling appears FIRST in the file -- the one sshd actually uses --
        # rather than whichever name happens to be listed first here.
        for k in keys:
            d = self._get_directive(k)
            if d is not None:
                return d.key, d
        return keys[0], None

    def _effective_value(self, key: str) -> str:
        """Return the configured value, or the OpenSSH compiled-in default."""
        d = self._get_directive(key)
        if d:
            return d.value
        return self.defaults.get(_canonical_key(key), "<unknown>")

    def _add(self, severity, directive, value, message, detail, refs,
             match_scope=None, at=None):
        """Record a finding.

        `at` is the ParsedDirective the finding is about; it supplies both the
        line number and the source file. When omitted it is looked up from the
        directive name, which keeps the common one-directive rule terse.
        """
        d = at if at is not None else self._get_directive(directive)
        self.findings.append(Finding(
            severity=severity,
            directive=directive,
            value=value,
            message=message,
            detail=detail,
            references=refs,
            line=d.line if d else None,
            source=d.source if d else None,
            match_scope=match_scope,
        ))

    def _unparseable(self, directive: str, d: ParsedDirective, expected: str):
        """Report a directive whose value the tool could not interpret.

        Rules used to `return` silently here. For a security linter that is
        the worst possible failure mode: the operator sees a clean report and
        concludes the setting was checked, when in fact it was skipped.
        """
        self._add(
            Severity.LOW,
            directive, d.value,
            f"Could not interpret the value of {directive} — it was NOT checked.",
            (
                f"Expected {expected}. Either the value is malformed (in which "
                f"case sshd will refuse to start — verify with 'sshd -t'), or "
                f"it uses a syntax this linter does not yet understand. Every "
                f"rule for {directive} was skipped for this config."
            ),
            [self.MAN_REF],
            at=d,
        )

    def _int_value(self, key: str) -> Optional[int]:
        """Effective integer value of a directive, or None if uninterpretable.

        An explicitly-set value that will not parse produces a LOW finding.
        A missing directive falls back to the compiled-in default, which
        always parses, so no finding is raised for that case.
        """
        d   = self._get_directive(key)
        raw = d.value if d else self.defaults.get(_canonical_key(key))
        if raw is None:
            return None
        try:
            return int(raw)
        except ValueError:
            if d is not None:
                self._unparseable(key, d, "a plain integer")
            return None

    def _time_value(self, key: str) -> Optional[int]:
        """Effective time value of a directive in seconds, or None.

        Handles sshd's suffixed time format (30s, 10m, 1h). Previously these
        rules did a bare int() and swallowed the ValueError, so a perfectly
        valid 'LoginGraceTime 10m' was never evaluated at all.
        """
        d   = self._get_directive(key)
        raw = d.value if d else self.defaults.get(_canonical_key(key))
        if raw is None:
            return None
        seconds = _parse_time(raw)
        if seconds is None and d is not None:
            self._unparseable(key, d, "a time value such as 30, 30s, 10m or 1h")
        return seconds

    def run(self) -> list[Finding]:
        self.findings = []
        for rule_name in sorted(m for m in dir(self) if m.startswith('rule_')):
            getattr(self, rule_name)()
        return self.findings

    # ------------------------------------------------------------------
    # Rule 00 — Parse errors
    # ------------------------------------------------------------------

    def rule_00_parse_errors(self):
        """Escalate Include-resolution failures to CRITICAL findings.

        Covers a file sshd couldn't read (its directives would be silently
        skipped) and an Include glob that expanded to a suspiciously large
        number of files (typo'd pattern, or a hostile config trying to make
        an offline audit walk a large filesystem tree).
        """
        for path, err in self.parser.parse_errors:
            is_root = (path == self.parser.path)
            self._add(
                Severity.CRITICAL,
                "(config file)" if is_root else "Include", str(path),
                (f"Could not read the config file: {err}" if is_root
                 else f"Include problem: {err}"),
                (
                    "If sshd cannot read an included file, the directives it "
                    "contains are silently ignored -- this can cause critical "
                    "security settings to be bypassed at startup. An oversized "
                    "match is refused outright rather than expanded, since "
                    "that is unlikely to be intentional."
                ),
                ["File System / IO Error", self.MAN_REF],
            )

    def rule_00_include_dirs(self):
        """Flag Include globs that matched a directory.

        A pattern like 'sshd_config.d/*' routinely picks up subdirectories.
        Those are skipped rather than opened, because letting the open() fail
        would surface as a CRITICAL 'unreadable file' -- a false alarm on a
        very common layout.
        """
        for pattern, dir_path, src, lineno in self.parser.include_dirs:
            self.findings.append(Finding(
                severity=Severity.LOW,
                directive="Include",
                value=str(dir_path),
                message=(
                    f"Include pattern '{pattern}' matched a directory "
                    f"({dir_path.name}); it was skipped."
                ),
                detail=(
                    "sshd_lint does not descend into directories matched by an "
                    "Include glob, and sshd will not read one as a config file "
                    "either. If configuration is meant to live in there, widen "
                    "the pattern (e.g. 'sshd_config.d/*.conf' plus an explicit "
                    "entry for the subdirectory). Verify with 'sshd -t'."
                ),
                references=[self.MAN_REF],
                line=lineno,
                source=src,
            ))

    def rule_00_empty_includes(self):
        """Flag Include patterns that matched zero files.

        Often benign (e.g. an empty sshd_config.d/ on a fresh install), but
        it can also mean --base-dir doesn't point where you think, or the
        pattern has a typo -- either way, whatever directives were meant to
        live in those files are silently absent from this report.
        """
        for pattern, src, lineno in self.parser.empty_includes:
            self.findings.append(Finding(
                severity=Severity.INFO,
                directive="Include",
                value=pattern,
                message=f"Include pattern '{pattern}' matched 0 files.",
                detail=(
                    "This may be expected, but if you intended to pull in "
                    "additional configuration here, check --base-dir and the "
                    "pattern itself. Directives in the files you meant to "
                    "include are NOT reflected anywhere else in this report."
                ),
                references=[self.MAN_REF],
                line=lineno,
                source=src,
            ))

    def rule_00_unparsed_lines(self):
        """Flag lines that are neither blank/comment, Match, Include, nor a
        recognisable 'Key Value' directive.

        Usually a typo. A directive that silently fails to parse is a
        directive that silently does not apply.
        """
        for path, lineno, raw in self.parser.unparsed_lines:
            self.findings.append(Finding(
                severity=Severity.LOW,
                directive="(unparsed line)",
                value=raw,
                message=f"Line {lineno} in {path.name} could not be parsed.",
                detail=(
                    "Not a comment, a Match/Include directive, or a "
                    "recognisable 'Key Value' pair, so sshd's behaviour for "
                    "it should not be assumed. Check for a typo or stray "
                    "characters."
                ),
                references=[self.MAN_REF],
                line=lineno,
                source=path,
            ))

    # ------------------------------------------------------------------
    # Rules 01-06 — Authentication
    # ------------------------------------------------------------------

    def rule_01_permit_root_login(self):
        val = self._effective_value("PermitRootLogin").lower()
        if val == "yes":
            self._add(
                Severity.CRITICAL,
                "PermitRootLogin", val,
                "Root login over SSH is permitted.",
                (
                    "Allowing direct root login means a successful brute-force or "
                    "stolen credential grants the attacker immediate root access. "
                    "Use an unprivileged account and escalate with sudo. "
                    "At minimum set 'prohibit-password' to require a key."
                ),
                [self.CIS_REF, self.MOZ_REF, self.NIST_REF],
            )
        elif val in ("without-password", "prohibit-password"):
            self._add(
                Severity.MEDIUM,
                "PermitRootLogin", val,
                "Root login is allowed with a public key (no password required).",
                (
                    "While better than 'yes', direct root key-based login still "
                    "skips least-privilege and audit trails. Prefer 'no' and "
                    "use a regular user with sudo for privileged operations."
                ),
                [self.CIS_REF, self.MOZ_REF],
            )

    def rule_02_password_authentication(self):
        val = self._effective_value("PasswordAuthentication").lower()
        if val == "yes":
            self._add(
                Severity.HIGH,
                "PasswordAuthentication", val,
                "Password authentication is enabled.",
                (
                    "Password authentication is vulnerable to brute-force and "
                    "credential-stuffing attacks. Disable it and use public-key "
                    "authentication exclusively: 'PasswordAuthentication no'."
                ),
                [self.CIS_REF, self.MOZ_REF],
            )

    def rule_03_permit_empty_passwords(self):
        val = self._effective_value("PermitEmptyPasswords").lower()
        if val == "yes":
            self._add(
                Severity.CRITICAL,
                "PermitEmptyPasswords", val,
                "Accounts with empty passwords can authenticate via SSH.",
                (
                    "Any local account without a password becomes trivially "
                    "accessible over the network. This must always be 'no'."
                ),
                [self.CIS_REF, self.MOZ_REF],
            )

    def rule_04_challenge_response(self):
        # OpenSSH 8.7 renamed ChallengeResponseAuthentication to
        # KbdInteractiveAuthentication; both spellings still work and set the
        # same option. Checking only the old name meant every config written
        # against a modern server slipped past this rule entirely.
        key, d = self._get_directive_any(
            "KbdInteractiveAuthentication",
            "ChallengeResponseAuthentication",
        )
        val = (d.value if d else
               self.defaults["kbdinteractiveauthentication"]).lower()
        # The compiled-in default is 'yes', but without PAM (or BSD auth)
        # there are no keyboard-interactive devices on Linux, so an implicit
        # 'yes' only matters when UsePAM is on. An explicit 'yes' is always
        # reported: it states intent, and UsePAM may be set elsewhere.
        if d is None and self._effective_value("UsePAM").lower() != "yes":
            return
        if val == "yes":
            self._add(
                Severity.MEDIUM,
                key, val if d else f"{val} (compiled-in default)",
                "Challenge-response authentication is enabled.",
                (
                    "Unless you specifically need TOTP or PAM challenge-response, "
                    "disable this. When combined with PAM it can inadvertently "
                    "allow password-based logins even when PasswordAuthentication "
                    "is 'no'."
                ),
                [self.CIS_REF, self.MAN_REF],
                at=d,
            )

    def rule_05_pubkey_authentication(self):
        val = self._effective_value("PubkeyAuthentication").lower()
        if val == "no":
            self._add(
                Severity.HIGH,
                "PubkeyAuthentication", val,
                "Public key authentication is disabled.",
                (
                    "Public key auth is the recommended secure method. "
                    "Disabling it forces users to fall back to weaker methods "
                    "such as password authentication."
                ),
                [self.MOZ_REF, self.NIST_REF],
            )

    def rule_06_hostbased_authentication(self):
        val = self._effective_value("HostbasedAuthentication").lower()
        if val == "yes":
            self._add(
                Severity.HIGH,
                "HostbasedAuthentication", val,
                "Host-based authentication is enabled.",
                (
                    "Trusts a client based on its IP/hostname and a host key "
                    "rather than verifying the actual user, which makes it "
                    "vulnerable to IP spoofing and DNS manipulation. "
                    "Considered legacy; disable unless you have a specific, "
                    "well-understood need: 'HostbasedAuthentication no'."
                ),
                [self.CIS_REF, self.MOZ_REF],
            )

        ignore_rhosts = self._effective_value("IgnoreRhosts").lower()
        if val == "yes" and ignore_rhosts == "no":
            self._add(
                Severity.HIGH,
                "IgnoreRhosts", ignore_rhosts,
                "Host-based auth honours per-user ~/.rhosts and ~/.shosts files.",
                (
                    "With IgnoreRhosts no, any user can grant host-based "
                    "trust to another host simply by writing their own "
                    "~/.rhosts file, entirely outside admin control. Set "
                    "'IgnoreRhosts yes' (the compiled-in default) unless you "
                    "specifically rely on per-user rhosts files."
                ),
                [self.CIS_REF, self.MAN_REF],
            )

    # ------------------------------------------------------------------
    # Rules 10-14 — Access control
    # ------------------------------------------------------------------

    def rule_10_login_grace_time(self):
        raw     = self._effective_value("LoginGraceTime")
        seconds = self._time_value("LoginGraceTime")
        if seconds is None:
            return

        if seconds == 0:
            # sshd_config(5): "If the value is 0, there is no time limit."
            # This is strictly worse than any large positive value, yet the
            # previous '> 60' test let it through without a word.
            self._add(
                Severity.MEDIUM,
                "LoginGraceTime", raw,
                "LoginGraceTime is 0 — unauthenticated connections never time out.",
                (
                    "A value of 0 disables the grace timeout entirely, so a "
                    "connection that never authenticates is held open forever. "
                    "Combined with MaxStartups this makes it trivial to exhaust "
                    "every unauthenticated connection slot and lock legitimate "
                    "users out of the server. Set 30 or 60 seconds."
                ),
                [self.CIS_REF, self.MAN_REF],
            )
        elif seconds > 60:
            self._add(
                Severity.LOW,
                "LoginGraceTime", raw,
                f"LoginGraceTime is {seconds}s — recommended ≤ 60s.",
                (
                    "A long grace time keeps unauthenticated connections alive "
                    "longer, making resource-exhaustion DoS attacks easier. "
                    "Set to 30 or 60 seconds."
                ),
                [self.CIS_REF],
            )

    def rule_11_max_auth_tries(self):
        raw = self._effective_value("MaxAuthTries")
        n   = self._int_value("MaxAuthTries")
        if n is None:
            return
        if n > 4:
            self._add(
                Severity.MEDIUM,
                "MaxAuthTries", raw,
                f"MaxAuthTries is {n} — recommended ≤ 4.",
                (
                    "A higher value gives an attacker more credential attempts "
                    "per TCP connection before being disconnected, easing "
                    "brute-force. Set to 3 or 4."
                ),
                [self.CIS_REF],
            )

    def rule_12_max_sessions(self):
        raw = self._effective_value("MaxSessions")
        n   = self._int_value("MaxSessions")
        if n is None:
            return
        if n > 10:
            self._add(
                Severity.LOW,
                "MaxSessions", raw,
                f"MaxSessions is {n} — consider limiting to ≤ 10.",
                (
                    "An excessively high session count per connection can be "
                    "abused for resource exhaustion. The default of 10 is "
                    "reasonable for most servers."
                ),
                [self.MAN_REF],
            )

    def rule_13_max_startups(self):
        raw   = self._effective_value("MaxStartups")
        parts = raw.split(':')
        d     = self._get_directive("MaxStartups")
        # sshd_config(5) accepts either 'number' or 'start:rate:full'.
        # Anything else is malformed and sshd will reject it at startup.
        if len(parts) not in (1, 3):
            if d is not None:
                self._unparseable(
                    "MaxStartups", d, "either 'number' or 'start:rate:full'"
                )
            return
        try:
            full = int(parts[-1])
        except ValueError:
            if d is not None:
                self._unparseable(
                    "MaxStartups", d, "either 'number' or 'start:rate:full'"
                )
            return
        if full > 100:
            self._add(
                Severity.LOW,
                "MaxStartups", raw,
                "MaxStartups 'full' threshold is very high — consider reducing.",
                (
                    "MaxStartups limits the number of concurrent unauthenticated "
                    "connections. A very high 'full' value reduces protection "
                    "against connection-flooding DoS. Recommended: '10:30:60'."
                ),
                [self.MAN_REF, self.CIS_REF],
            )

    def rule_14_allow_users_or_groups(self):
        has_allow = (
            self._get_directive("AllowUsers")  is not None or
            self._get_directive("AllowGroups") is not None
        )
        if not has_allow:
            self._add(
                Severity.MEDIUM,
                "AllowUsers / AllowGroups", "<not set>",
                "No user or group allowlist is defined.",
                (
                    "Without AllowUsers or AllowGroups, any local user with "
                    "valid credentials can authenticate via SSH. Explicitly "
                    "whitelisting permitted users reduces the attack surface. "
                    "Example: 'AllowGroups sshusers'."
                ),
                [self.CIS_REF, self.MOZ_REF],
            )

    # ------------------------------------------------------------------
    # Rules 20-24 — Forwarding & tunneling
    # ------------------------------------------------------------------

    def rule_20_x11_forwarding(self):
        val = self._effective_value("X11Forwarding").lower()
        if val == "yes":
            self._add(
                Severity.MEDIUM,
                "X11Forwarding", val,
                "X11 forwarding is enabled.",
                (
                    "X11 forwarding can be exploited to hijack the user's X "
                    "display (keylogging, screen capture). Disable unless "
                    "explicitly required: 'X11Forwarding no'."
                ),
                [self.CIS_REF, self.MOZ_REF],
            )

    def rule_21_tcp_forwarding(self):
        val = self._effective_value("AllowTcpForwarding").lower()
        # sshd_config(5): 'all' is a synonym for 'yes'.
        if val in ("yes", "all"):
            self._add(
                Severity.LOW,
                "AllowTcpForwarding", val,
                "TCP port forwarding is allowed.",
                (
                    "TCP forwarding lets users tunnel arbitrary traffic through "
                    "the SSH connection, potentially bypassing firewall rules. "
                    "Set 'AllowTcpForwarding no' unless you intentionally use "
                    "SSH tunnels (e.g. jump hosts, SOCKS proxying)."
                ),
                [self.CIS_REF, self.MOZ_REF],
            )

    def rule_22_agent_forwarding(self):
        val = self._effective_value("AllowAgentForwarding").lower()
        if val == "yes":
            self._add(
                Severity.LOW,
                "AllowAgentForwarding", val,
                "SSH agent forwarding is allowed.",
                (
                    "Agent forwarding exposes your local SSH key agent to the "
                    "remote server. A compromised server or its root user could "
                    "use the forwarded agent to authenticate to other hosts. "
                    "Use 'ProxyJump' instead of agent forwarding for jump hosts."
                ),
                [self.MOZ_REF, self.MAN_REF],
            )

    def rule_23_gateway_ports(self):
        val = self._effective_value("GatewayPorts").lower()
        if val == "yes":
            self._add(
                Severity.MEDIUM,
                "GatewayPorts", val,
                "GatewayPorts is enabled — remote-forwarded ports bind to all interfaces.",
                (
                    "With GatewayPorts yes, SSH -R tunnels listen on all network "
                    "interfaces instead of just localhost. This can unintentionally "
                    "expose internal services to external networks."
                ),
                [self.MAN_REF],
            )
        elif val == "clientspecified":
            # Rule 55 already treats this as exposing inside a Match block;
            # as a global setting it is the same risk.
            self._add(
                Severity.MEDIUM,
                "GatewayPorts", val,
                "GatewayPorts clientspecified — clients may bind "
                "remote-forwarded ports to all interfaces.",
                (
                    "With GatewayPorts clientspecified, the client chooses the "
                    "bind address of an SSH -R tunnel, including the wildcard "
                    "address. This can unintentionally expose internal "
                    "services to external networks."
                ),
                [self.MAN_REF],
            )

    def rule_24_permit_tunnel(self):
        val = self._effective_value("PermitTunnel").lower()
        if val not in ("no", "<unknown>"):
            self._add(
                Severity.MEDIUM,
                "PermitTunnel", val,
                "Layer-3 tun device tunneling is permitted.",
                (
                    "PermitTunnel allows VPN-like tun device tunnels through SSH. "
                    "Unless you specifically run an SSH-based VPN, set this to 'no'."
                ),
                [self.MAN_REF, self.MOZ_REF],
            )

    # ------------------------------------------------------------------
    # Rules 30-31 — Logging
    # ------------------------------------------------------------------

    def rule_30_log_level(self):
        val = self._effective_value("LogLevel").upper()
        if val in ("QUIET", "FATAL", "ERROR"):
            self._add(
                Severity.MEDIUM,
                "LogLevel", val,
                f"LogLevel '{val}' suppresses important security events.",
                (
                    "Suppressed log levels hide authentication failures, "
                    "connection events, and key fingerprints — all of which "
                    "are essential for incident detection and forensics. "
                    "Use INFO or VERBOSE."
                ),
                [self.CIS_REF],
            )

    def rule_31_print_last_log(self):
        val = self._effective_value("PrintLastLog").lower()
        if val == "no":
            self._add(
                Severity.LOW,
                "PrintLastLog", val,
                "Last login information is not shown to users at login.",
                (
                    "Displaying the last login time and source IP lets users "
                    "notice unexpected logins. Set 'PrintLastLog yes'."
                ),
                [self.CIS_REF],
            )

    # ------------------------------------------------------------------
    # Rules 40-45 — Cryptography
    # ------------------------------------------------------------------

    def rule_40_weak_ciphers(self):
        d = self._get_directive("Ciphers")
        if d is None:
            return   # Using safe compiled-in defaults — skip
        mode, configured = _parse_algorithm_directive(d.value)
        if mode == "remove":
            return   # "-list" removes entries from the default set — not a risk
        found_weak = configured & WEAK_CIPHERS
        if found_weak:
            self._add(
                Severity.HIGH,
                "Ciphers", d.value,
                f"Weak/deprecated cipher(s) configured: {', '.join(sorted(found_weak))}.",
                (
                    "Avoid legacy CBC and RC4 ciphers. Prefer modern OpenSSH "
                    "defaults such as chacha20-poly1305@openssh.com and "
                    "aes256-gcm@openssh.com."
                ),
                [self.MOZ_REF, self.CIS_REF],
            )

    def rule_41_weak_macs(self):
        d = self._get_directive("MACs")
        if d is None:
            return
        mode, configured = _parse_algorithm_directive(d.value)
        if mode == "remove":
            return
        found_weak = configured & WEAK_MACS
        if found_weak:
            self._add(
                Severity.HIGH,
                "MACs", d.value,
                f"Weak/deprecated MAC(s) configured: {', '.join(sorted(found_weak))}.",
                (
                    "Avoid legacy MACs and short authentication tags. Prefer "
                    "encrypt-then-MAC options such as hmac-sha2-256-etm@openssh.com "
                    "or hmac-sha2-512-etm@openssh.com."
                ),
                [self.MOZ_REF, self.CIS_REF],
            )

    def rule_42_weak_kex(self):
        d = self._get_directive("KexAlgorithms")
        if d is None:
            return
        mode, configured = _parse_algorithm_directive(d.value)
        if mode == "remove":
            return
        found_weak = {
            k for k in configured
            if any(k.startswith(w) for w in WEAK_KEX)
        }
        if found_weak:
            self._add(
                Severity.HIGH,
                "KexAlgorithms", d.value,
                f"Weak key-exchange algorithm(s): {', '.join(sorted(found_weak))}.",
                (
                    "Group1 uses a 1024-bit DH group. Avoid SHA-1 key exchange. "
                    "Prefer modern OpenSSH defaults with hybrid key exchange."
                ),
                [self.MOZ_REF, self.CIS_REF],
            )

    def _check_signatures(self, key: str, label: str, weak: set[str]):
        for d in self.parser.effective_assignments(key):
            mode, configured = _parse_algorithm_directive(d.value)
            if mode == "remove":
                continue
            found = {p for p in configured if any(_algorithm_matches(w, p) for w in weak)}
            if found:
                self._add(
                    Severity.HIGH, d.key, d.value,
                    f"Deprecated {label} algorithm(s): {', '.join(sorted(found))}.",
                    "OpenSSH 8.8 disabled ssh-rsa signatures (RSA/SHA-1) by "
                    "default. Existing RSA keys can use rsa-sha2-256 or "
                    "rsa-sha2-512 with compatible peers. Avoid legacy DSA "
                    "(ssh-dss) as well.",
                    [self.MAN_REF, "https://www.openssh.org/releasenotes.html#8.8"],
                    match_scope=d.match_condition if d.in_match else None, at=d,
                )

    def rule_43_weak_host_key_algos(self):
        self._check_signatures("HostKeyAlgorithms", "host key", WEAK_HOSTKEY)

    def rule_44_weak_pubkey_accepted_algorithms(self):
        # The parser folds legacy *KeyTypes aliases into the modern names.
        self._check_signatures("PubkeyAcceptedAlgorithms", "public-key signature", WEAK_HOSTKEY)
        self._check_signatures("HostbasedAcceptedAlgorithms", "host-based signature", WEAK_HOSTKEY)
        self._check_signatures("CASignatureAlgorithms", "CA signature", WEAK_SIGNATURES)

    def rule_45_post_quantum_kex(self):
        d = self._get_directive("KexAlgorithms")
        if d is None:
            return
        mode, algorithms = _parse_algorithm_directive(d.value)
        if mode == "replace" and algorithms and algorithms <= CLASSICAL_KEX:
            message = "KexAlgorithms lists only classical key exchanges."
        elif mode == "remove" and _removes_hybrids(algorithms, self._version):
            message = "KexAlgorithms removes all known hybrid OpenSSH defaults."
        else:
            return
        self._add(
            Severity.MEDIUM, "KexAlgorithms", d.value, message,
            "Review the override and check sshd -T on the target. OpenSSH "
            "has included hybrid key exchange in its defaults since 8.9 "
            "and preferred it since 9.0. Both peers need a common hybrid "
            "algorithm to protect recorded traffic against future quantum attacks.",
            ["https://www.openssh.org/pq.html", self.MAN_REF], at=d,
        )

    # ------------------------------------------------------------------
    # Rules 50-54 — Miscellaneous
    # ------------------------------------------------------------------

    def rule_50_banner(self):
        val = self._effective_value("Banner").lower()
        if val in ("none", "<unknown>"):
            self._add(
                Severity.INFO,
                "Banner", val,
                "No login banner is configured.",
                (
                    "A pre-login banner can serve as a legal notice that "
                    "unauthorized access is prohibited, which may be required "
                    "by organizational policy or law. "
                    "Example: 'Banner /etc/issue.net'."
                ),
                [self.CIS_REF, self.NIST_REF],
            )

    def rule_51_strict_modes(self):
        val = self._effective_value("StrictModes").lower()
        if val == "no":
            self._add(
                Severity.MEDIUM,
                "StrictModes", val,
                "StrictModes is disabled — sshd will not check file permissions.",
                (
                    "StrictModes yes causes sshd to verify that ~/.ssh and "
                    "authorized_keys have safe ownership and permissions. "
                    "Disabling it allows insecure permissions to go undetected, "
                    "potentially permitting unauthorized key injection."
                ),
                [self.CIS_REF, self.MAN_REF],
            )

    def rule_52_port(self):
        # Port is cumulative: sshd listens on EVERY Port line, so the
        # first-wins helper is the wrong tool here. 'Port 2222' followed by
        # 'Port 22' used to report only the 2222 line while sshd happily
        # served 22 as well.
        ports = self.parser.get_global_all("Port")
        if not ports:
            self._check_port(self.defaults["port"], None)
            return
        for d in ports:
            self._check_port(d.value, d)

    def _check_port(self, raw: str, d: Optional[ParsedDirective]):
        try:
            port = int(raw)
        except ValueError:
            if d is not None:
                self._unparseable("Port", d, "a TCP port number")
            return

        if port == 22:
            self._add(
                Severity.INFO,
                "Port", raw,
                "SSH is listening on the default port 22.",
                (
                    "The default port receives constant automated scan traffic "
                    "which floods auth logs and can hide targeted attacks in "
                    "the noise. Moving to a non-default port is log hygiene, "
                    "not a security control -- strong authentication is what "
                    "actually matters. If you do change it, avoid predictable "
                    "alternates like 2222 or 2022 and pick a less obvious "
                    "high-numbered port instead."
                ),
                ["Security best practice (low priority)"],
                at=d,
            )
        elif port in COMMONLY_SCANNED_ALT_PORTS:
            self._add(
                Severity.INFO,
                "Port", raw,
                f"SSH is listening on port {port}, a commonly-scanned SSH alternate.",
                (
                    "Non-default ports like 2222, 22222, 2022, 22022, 222 and "
                    "2200 are hard-coded into most bot scanner port lists, so "
                    "they offer very little obscurity benefit over port 22. "
                    "If you moved off 22 specifically to reduce scan noise, "
                    "pick a less predictable high-numbered port (e.g. somewhere "
                    "above 10000 that isn't a well-known service port). "
                    "Regardless, port choice is not a substitute for strong "
                    "authentication."
                ),
                ["Security best practice (informational)"],
                at=d,
            )

    def rule_53_client_alive(self):
        interval = self._effective_value("ClientAliveInterval")
        i        = self._time_value("ClientAliveInterval")
        if i is None:
            return

        if i == 0:
            self._add(
                Severity.LOW,
                "ClientAliveInterval", interval,
                "Client keepalive probes are disabled.",
                (
                    "Set ClientAliveInterval and a positive ClientAliveCountMax "
                    "to disconnect unresponsive clients. An idle client can "
                    "still answer probes. For inactive channels, consider "
                    "ChannelTimeout on OpenSSH 9.2 or newer."
                ),
                [self.MAN_REF],
            )
            return

        count_max = self._int_value("ClientAliveCountMax")
        if count_max == 0:
            self._add(
                Severity.LOW,
                "ClientAliveCountMax", self._effective_value("ClientAliveCountMax"),
                "Unanswered keepalive probes do not disconnect clients.",
                (
                    f"ClientAliveInterval is {interval}, but a zero "
                    "ClientAliveCountMax disables termination after missed "
                    "replies. Set a positive count to drop unresponsive clients."
                ),
                [self.MAN_REF],
            )

    def rule_54_use_dns(self):
        val = self._effective_value("UseDNS").lower()
        if val == "yes":
            self._add(
                Severity.INFO,
                "UseDNS", val,
                "UseDNS is enabled — sshd performs reverse DNS lookups on connect.",
                (
                    "Reverse DNS lookups add latency to every connection and "
                    "can fail silently in environments with poor DNS resolution. "
                    "They provide minimal security value. Set 'UseDNS no'."
                ),
                [self.MAN_REF],
            )

    # ------------------------------------------------------------------
    # Rule 55 — Match block overrides
    # ------------------------------------------------------------------

    def rule_55_match_block_overrides(self):
        """Check Match blocks for insecure directive overrides.

        A Match block can re-enable a dangerous setting for a subset of
        connections even when the global config is secure.  Each finding
        is tagged with the match_scope so the operator knows the risk is
        scoped — not server-wide.
        """
        # directive → (insecure values, severity, short reason)
        MATCH_CHECKS: dict[str, tuple[set, Severity, str]] = {
            "PermitRootLogin": (
                {"yes"},
                Severity.HIGH,
                "allows root login for matched connections",
            ),
            "PasswordAuthentication": (
                {"yes"},
                Severity.HIGH,
                "allows password login for matched connections",
            ),
            "PermitEmptyPasswords": (
                {"yes"},
                Severity.CRITICAL,
                "permits empty-password accounts for matched connections",
            ),
            "X11Forwarding": (
                {"yes"},
                Severity.MEDIUM,
                "enables X11 forwarding for matched connections",
            ),
            "AllowTcpForwarding": (
                {"yes", "all", "local", "remote"},
                Severity.LOW,
                "enables TCP forwarding for matched connections",
            ),
            "GatewayPorts": (
                {"yes", "clientspecified"},
                Severity.MEDIUM,
                "exposes forwarded ports on all interfaces for matched connections",
            ),
        }

        for key, (bad_values, sev, reason) in MATCH_CHECKS.items():
            for d in self.parser.effective_assignments(key):
                if not d.in_match:
                    continue
                if d.value.lower() in bad_values:
                    self.findings.append(Finding(
                        severity=sev,
                        directive=key,
                        value=d.value,
                        message=(
                            f"Match block [{d.match_condition}] sets "
                            f"{key} {d.value} — {reason}."
                        ),
                        detail=(
                            f"The global setting may be secure, but this Match block "
                            f"overrides it for connections matching: "
                            f"'{d.match_condition}'. "
                            f"This is a scoped risk — not a server-wide issue — "
                            f"but it can still be exploited by an attacker who "
                            f"meets the match condition."
                        ),
                        references=[self.CIS_REF, self.MAN_REF],
                        line=d.line,
                        source=d.source,
                        match_scope=d.match_condition,
                    ))

    # ------------------------------------------------------------------
    # Rule 56 — Duplicate directives
    # ------------------------------------------------------------------

    def rule_56_duplicate_directives(self):
        """Warn about shadowed global directives.

        Identify the ignored line using the same precedence as the rule
        that checks the effective value.
        """
        for winner, shadowed in self.parser.get_shadowed_globals(self._version):
            # The winner may live in a different file than the duplicate once
            # Include is in play, so name the file whenever they differ --
            # "the effective value is on line 3" is useless advice if line 3
            # is in a snippet the operator is not currently looking at.
            if winner.source != shadowed.source and winner.source is not None:
                winner_loc = f"{winner.source} line {winner.line}"
            else:
                winner_loc = f"line {winner.line}"
            k = _canonical_key(winner.key)
            if _last_wins(k, self._version):
                rule = f"sshd uses the LAST occurrence of {winner.key}."
            elif (k in MATCH_DIRECTIVES and winner.after_match_all
                  and not shadowed.after_match_all):
                rule = (
                    "Lines after 'Match all' are re-applied to every "
                    "connection and override the global value."
                )
            else:
                rule = "sshd uses the FIRST occurrence of each directive."
            self.findings.append(Finding(
                severity=Severity.MEDIUM,
                directive=shadowed.key,
                value=shadowed.value,
                message=(
                    f"Duplicate directive — '{shadowed.key} {shadowed.value}' "
                    f"(line {shadowed.line}) is IGNORED by sshd."
                ),
                detail=(
                    f"{rule} "
                    f"The effective value is '{winner.value}' "
                    f"from {winner_loc}. "
                    f"The duplicate on line {shadowed.line} "
                    f"('{shadowed.value}') is silently discarded. "
                    f"Remove the duplicate or the original to make the "
                    f"intent unambiguous."
                ),
                references=[self.MAN_REF],
                line=shadowed.line,
                source=shadowed.source,
                match_scope=None,
            ))

    # ------------------------------------------------------------------
    # Rule 57 — Session / environment hardening
    # ------------------------------------------------------------------

    def rule_57_permit_user_environment(self):
        val = self._effective_value("PermitUserEnvironment").lower()
        if val == "yes":
            self._add(
                Severity.MEDIUM,
                "PermitUserEnvironment", val,
                "Users can set environment variables via ~/.ssh/environment.",
                (
                    "Lets any user influence their own session's environment "
                    "without administrator involvement. Combined with "
                    "LD_PRELOAD-sensitive setups or loosely sandboxed "
                    "services, this widens the attack surface. Default and "
                    "recommended: 'PermitUserEnvironment no'."
                ),
                [self.CIS_REF, self.MAN_REF],
            )


# ---------------------------------------------------------------------------
# Reporter
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    Severity.CRITICAL: "\033[1;31m",   # bold red
    Severity.HIGH:     "\033[0;31m",   # red
    Severity.MEDIUM:   "\033[0;33m",   # yellow
    Severity.LOW:      "\033[0;34m",   # blue
    Severity.INFO:     "\033[0;37m",   # grey
}
RESET = "\033[0m"


def _colorize(text: str, severity: Severity, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{SEVERITY_COLOR[severity]}{text}{RESET}"


# C0/C1 control characters except tab. Newline is escaped too: no finding
# field contains one, but an included file's name can, and printed raw it
# forged whole report lines.
_CONTROL_RE = re.compile(r'[\x00-\x08\x0a-\x1f\x7f-\x9f]')


def _printable(text) -> str:
    """Escape control characters that came from the audited files.

    A config audited offline may come from an untrusted machine, and sshd
    accepts escape sequences in values such as a Match condition. Printed
    raw, '\\x1b[2J' clears the terminal and hides the findings above it.
    """
    return _CONTROL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", str(text))


def _location(f: Finding, main_config: Optional[Path]) -> str:
    """Render a finding's location.

    A bare line number is only unambiguous while everything lives in one
    file. As soon as Include is involved, "(line 3)" could point at any of a
    dozen snippets, so findings from anywhere other than the main config are
    qualified with their filename.
    """
    if not f.line:
        return ""
    if f.source is not None and f.source != main_config:
        return f" ({f.source}:{f.line})"
    return f" (line {f.line})"


def report_text(findings: list[Finding],
                use_color:   bool = True,
                compact:     bool = False,
                main_config: Optional[Path] = None) -> str:
    if not findings:
        return "✓ No issues found.\n"

    lines = []
    for f in findings:
        sev = _colorize(f"[{f.severity.value}]", f.severity, use_color)
        loc = _printable(_location(f, main_config))
        scope_tag = (
            _colorize(f" [Match: {_printable(f.match_scope)}]", Severity.INFO, use_color)
            if f.match_scope else ""
        )

        lines.append(f"{sev} {_printable(f.directive)}{loc}{scope_tag}")
        lines.append(f"  Current value : {_printable(f.value)}")
        lines.append(f"  Issue         : {_printable(f.message)}")
        if not compact:
            lines.append(f"  Why it matters: {_printable(f.detail)}")
            if f.references:
                lines.append(f"  References    : {' | '.join(f.references)}")
        lines.append("")

    return "\n".join(lines)


def report_json(findings: list[Finding], exit_code: int) -> str:
    """Produce a self-contained JSON report.

    The top-level object includes:
      exit_code — same value the process will exit with (0/1/2), so
                  consumers don't need to capture $? separately.
      summary   — per-severity counts for quick dashboard integration.
      findings  — the full list of findings.

    JSON only requires U+0000-U+001F to be escaped, so with ensure_ascii off
    a C1 control such as U+009B (CSI) from an audited file reached the
    terminal raw. Those can only occur inside strings, where \\u escapes are
    equivalent, so the output stays the same JSON document.
    """
    return json.dumps(
        {
            "exit_code": exit_code,
            "summary": {
                s.value: sum(1 for f in findings if f.severity == s)
                for s in SEVERITY_ORDER
            },
            "findings": [
                {
                    "severity":   f.severity.value,
                    "directive":  f.directive,
                    "value":      f.value,
                    # 'file' is additive as of 1.5.0: with Include expansion a
                    # line number on its own does not identify a location.
                    "file":       str(f.source) if f.source else None,
                    "line":       f.line,
                    "scope":      f.match_scope if f.match_scope else "global",
                    "message":    f.message,
                    "detail":     f.detail,
                    "references": f.references,
                }
                for f in findings
            ],
        },
        indent=2,
        ensure_ascii=False,
    ).translate(_JSON_C1_ESCAPES)


# DEL and the C1 controls, as JSON \u escapes -- see report_json().
_JSON_C1_ESCAPES = {c: f"\\u{c:04x}" for c in range(0x7f, 0xa0)}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

# Exit codes.
#   0/1/2 carry the findings verdict and are part of the public contract.
#   64/66 follow sysexits.h and cover operational failures, so a typo in a
#   flag or a missing file can never be mistaken by CI for a security verdict.
EXIT_OK       = 0
EXIT_FINDINGS = 1
EXIT_CRITICAL = 2
EXIT_USAGE    = 64   # EX_USAGE   — malformed command line
EXIT_NOINPUT  = 66   # EX_NOINPUT — config file missing or unreadable
# Shell convention, 128 + signal number. Chosen over anything in the 0-2
# range so an interrupted or truncated run can never be read as a verdict.
EXIT_SIGINT   = 130  # 128 + SIGINT  — Ctrl-C
EXIT_SIGPIPE  = 141  # 128 + SIGPIPE — output closed early, e.g. `| head`


class LintParser(argparse.ArgumentParser):
    """ArgumentParser with GNU-style minimal error output.

    argparse's default error() dumps the full usage block before the
    message, which for this tool is five wrapped lines of flags. coreutils
    instead prints one line and points at --help; that is both shorter and
    the more familiar convention. Overriding error() also lets us exit with
    EXIT_USAGE instead of argparse's hardcoded 2, which would otherwise
    collide with "CRITICAL findings found".
    """

    def error(self, message: str):
        self.exit(
            EXIT_USAGE,
            f"{self.prog}: error: {message}\n"
            f"Try '{self.prog} --help' for more information.\n",
        )


def _openssh_version_arg(value: str) -> str:
    """Validate --openssh-version at the CLI boundary.

    Previously an unparseable version was swallowed and the run continued
    with unadjusted defaults, so '--openssh-version six' produced a report
    that quietly did not mean what the operator asked for. A bad flag is a
    usage error and belongs in the 64 bucket, not in the verdict.
    """
    if _version_tuple(value) is None:
        raise argparse.ArgumentTypeError(
            f"invalid OpenSSH version {value!r}: expected something like 8.9 or 9.6p1"
        )
    return value


def parse_args():
    p = LintParser(
        description="Static linter / security analyzer for sshd_config files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        # -V, not -v: by convention -v means verbose, and reserving it now
        # keeps that option open for a future verbosity flag.
        "--version", "-V",
        action="version",
        # Multi-line version text survives intact only because the parser
        # uses RawDescriptionHelpFormatter, whose _fill_text() skips the
        # usual text wrapping that would otherwise mangle the art.
        version=f"{BANNER}\nsshd_lint {__version__}\n"
                f"MIT License — https://github.com/capitan0n/sshd-lint",
    )
    p.add_argument(
        "config",
        type=Path,
        nargs="?",
        default=Path("/etc/ssh/sshd_config"),
        help="Path to sshd_config (default: /etc/ssh/sshd_config).",
    )
    p.add_argument(
        "--severity", "-s",
        choices=["critical", "high", "medium", "low", "info"],
        default="info",
        help="Minimum severity to report (default: info = all).",
    )
    p.add_argument(
        "--format", "-f",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )
    p.add_argument(
        "--compact", "-c",
        action="store_true",
        help="Hide 'Why it matters' and 'References' for cleaner output.",
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output (the NO_COLOR env var also works).",
    )
    p.add_argument(
        "--openssh-version",
        metavar="VERSION",
        type=_openssh_version_arg,
        default=None,
        help="OpenSSH version of the target (e.g. 8.9) for version-aware rules.",
    )
    p.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help=(
            "Base directory for resolving relative Include paths. "
            "Default: the directory containing the config file. "
            "Override with /etc/ssh when auditing a copy of a live system config."
        ),
    )
    return p.parse_args()


def severity_gte(sev: Severity, minimum: Severity) -> bool:
    return SEVERITY_ORDER.index(sev) <= SEVERITY_ORDER.index(minimum)


def _run():
    args = parse_args()

    config_path = args.config.expanduser().resolve()

    # Validate the top-level config up front. Without this check an
    # unreadable or non-regular file fell through to the parser, which
    # recorded it as an Include failure and reported it as a CRITICAL
    # finding -- exit 2. That is precisely the confusion the 64/66 split
    # exists to prevent: "I cannot audit this" is not "this config is
    # dangerous", and a CI gate must not treat them alike.
    if not config_path.exists():
        print(f"Error: file not found: {config_path}", file=sys.stderr)
        sys.exit(EXIT_NOINPUT)
    if not config_path.is_file():
        print(f"Error: not a regular file: {config_path}", file=sys.stderr)
        sys.exit(EXIT_NOINPUT)
    try:
        # Actually open it rather than consulting the permission bits:
        # os.access() gets ACLs, capabilities and read-only mounts wrong.
        with config_path.open("rb"):
            pass
    except OSError as exc:
        print(f"Error: cannot read {config_path}: {exc}", file=sys.stderr)
        sys.exit(EXIT_NOINPUT)

    # Resolve base_dir: explicit flag > directory of the config file.
    # Using the config file's own directory as default means Include paths
    # are resolved relative to wherever the config lives — which is correct
    # both for /etc/ssh/sshd_config and for offline copies under /tmp/audit/.
    base_dir = (
        args.base_dir.expanduser().resolve()
        if args.base_dir
        else config_path.parent
    )

    # Parse
    parser = SshdConfigParser(config_path, base_dir)
    parser.parse()

    # Run rules
    engine      = RuleEngine(parser, args.openssh_version)
    all_findings = engine.run()

    # Filter by minimum severity
    min_sev  = Severity(args.severity.upper())
    findings = [f for f in all_findings if severity_gte(f.severity, min_sev)]

    # Sort: CRITICAL first, INFO last
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))

    # Compute exit code first — needed by both the JSON reporter and sys.exit().
    #   0  — no findings at or above the requested severity threshold
    #   1  — findings exist, but none are HIGH or CRITICAL
    #   2  — at least one HIGH or CRITICAL finding (pipeline should fail)
    if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings):
        exit_code = EXIT_CRITICAL
    elif findings:
        exit_code = EXIT_FINDINGS
    else:
        exit_code = EXIT_OK

    # NO_COLOR (https://no-color.org): honoured when set to any non-empty
    # value, regardless of content. Widely respected by modern CLI tools.
    use_color = (
        not args.no_color
        and not os.environ.get("NO_COLOR")
        and sys.stdout.isatty()
    )

    if args.format == "text":
        by_sev = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
        print(f"\nsshd_lint {__version__} — {_printable(config_path)}")
        print(f"{'─' * 60}")
        print(
            f"Findings: {len(findings)}  "
            + "  ".join(
                _colorize(f"{s.value}: {by_sev[s]}", s, use_color)
                for s in SEVERITY_ORDER
                if by_sev[s] > 0
            )
        )
        print(f"{'─' * 60}\n")
        print(report_text(
            findings,
            use_color=use_color,
            compact=args.compact,
            main_config=config_path,
        ))
    else:
        # Pass exit_code into the JSON report so it is self-contained:
        # consumers can read exit_code from the JSON instead of capturing $?.
        print(report_json(findings, exit_code))

    sys.exit(exit_code)


def main():
    """Entry point wrapper for signal-shaped terminations.

    `sshd-lint | head` closes the pipe mid-write, and `sshd-lint` on a slow
    filesystem invites a Ctrl-C. Both used to dump a traceback. Neither is an
    error in the tool, so both get a shell-conventional 128+signal status
    that stays clear of the 0/1/2 verdict range.
    """
    try:
        _run()
    except KeyboardInterrupt:
        sys.exit(EXIT_SIGINT)
    except BrokenPipeError:
        # Python flushes stdout during interpreter shutdown; if it is still
        # pointed at the dead pipe that flush raises a second BrokenPipeError
        # and prints "Exception ignored in: ...". Redirecting the fd to
        # /dev/null first makes the final flush a no-op.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        sys.exit(EXIT_SIGPIPE)


if __name__ == "__main__":
    main()
