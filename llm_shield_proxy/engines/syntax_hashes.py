"""Hashes whose own syntax says they are hashes, and UUIDs that hold digit runs.

Coding agents send git output, lock files and image digests as tool results. The entropy
check reads a hex or base64 digest as a secret, and the digit-run checks read a run of
digits in an id as a phone or card number. This module finds the spans where the text
itself says what the value is, and pii_engine leaves the characters inside them alone for
those detectors only.

A bare digest (32, 40 or 64 hex characters with nothing around it) is not here: many keys
and tokens are bare hex. pii_engine leaves one alone only when the request has it in its own syntax
before that place (`hashes_in`), so the provider has it already. A shape next to a key-like word ("api_key", "token=", "Bearer",
"?secret=") is not left alone either, even when it carries a hash prefix.
"""

from __future__ import annotations

import bisect
import re
from typing import Callable, Iterable, List, Optional, Tuple

_Span = Tuple[int, int, str, str]

# Each shape: (name, cheap substring every match holds, pattern, whole line). The pattern
# matches the prefix that says "hash" and a digest of the exact length its algorithm gives.
SYNTAX_HASH_SHAPES: Tuple[Tuple[str, str, "re.Pattern[str]", bool], ...] = (
    (
        # "sha256:<64 hex>", "sha1:<40 hex>", "sha512:<128 hex>", "md5:<32 hex>"; an OCI or
        # Docker image digest ("python@sha256:<64 hex>") and uv.lock, poetry.lock and
        # pip --hash values are this shape.
        "digest with its algorithm prefix",
        ":",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:sha256:[0-9a-f]{64}|sha1:[0-9a-f]{40}|sha512:[0-9a-f]{128}|md5:[0-9a-f]{32})"
            r"(?![A-Za-z0-9_+/=-])"
        ),
        False,
    ),
    (
        # Subresource and lock-file integrity: "sha512-" and the base64 of 64 bytes.
        "integrity string",
        "sha",
        re.compile(
            r"(?<![A-Za-z0-9_+/=-])sha(?:256-[A-Za-z0-9+/]{43}=|384-[A-Za-z0-9+/]{64}|512-[A-Za-z0-9+/]{86}==)"
            r"(?![A-Za-z0-9_+/=-])"
        ),
        False,
    ),
    ("git log commit line", "commit ", re.compile(r"(?m)^commit [0-9a-f]{40}(?![A-Za-z0-9_])"), True),
    (
        "git diff index line",
        "index ",
        re.compile(r"(?m)^index [0-9a-f]{7,40}\.\.[0-9a-f]{7,40}(?: [0-7]{6})?(?=\r?$)"),
        True,
    ),
    # Up to 16 parents: an octopus merge rarely has more.
    ("git log Merge line", "Merge: ", re.compile(r"(?m)^Merge: [0-9a-f]{7,40}(?: [0-9a-f]{7,40}){1,16}(?=\r?$)"), True),
    # "Merged commit <40 hex> into main", "Commit <40 hex> fixed the race": the word commit
    # right before a full git object name, anywhere in a line.
    ("commit in prose", "ommit ", re.compile(r"(?<![A-Za-z0-9_])(?P<label>[Cc]ommit) [0-9a-f]{40}(?![A-Za-z0-9_+/=-])"), False),
    # "sha256 of the release tarball: <64 hex>": the algorithm's name, a few words, a colon
    # or "=", and a digest of that algorithm's length. A key-like word in those few words
    # ("sha256 of the api key: ...") makes it no shape.
    *(
        (
            f"{algorithm} digest named in prose",
            "",
            re.compile(
                rf"(?<![A-Za-z0-9_])(?P<label>(?i:{algorithm})[ \t][^\n:=]{{0,40}})[:=][ \t]*"
                rf"[0-9a-f]{{{length}}}(?![A-Za-z0-9_+/=-])"
            ),
            False,
        )
        for algorithm, length in (("sha-?256", 64), ("sha-?1", 40), ("sha-?512", 128), ("md5", 32))
    ),
)

# A shape next to one of these words is a credential, whatever its syntax says. Matched
# inside longer words too: "pass" covers password, passwd and passphrase, "cred" credential.
_KEY_WORDS: Tuple[str, ...] = (
    "key", "token", "secret", "pass", "pwd", "psk", "auth", "bearer", "cred", "api", "private",
    "session", "cookie", "jwt", "salt", "hmac", "sig",
)
# A hash right after "<label>:" or "<label>=" ("alice:sha256:...", "DB_PASS=md5:...") is a
# credential too, unless the label is one lock files and image manifests use for a hash:
# uv.lock and poetry.lock "hash =", pip "--hash=", npm and pnpm "integrity", OCI and Docker
# "digest", "image" and "Id", Cargo "checksum", npm "resolved".
_LABEL_CHARACTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_HASH_LABELS: frozenset[str] = frozenset({"hash", "integrity", "digest", "image", "id", "checksum", "resolved"})
# Key and token formats found anywhere inside a shape make it no shape: the entropy check is
# what replaced a key glued inside a digest, since the key's own pattern needs a boundary.
_NAMED_INSIDE = re.compile(r"A[KS]IA[0-9A-Z]{16}|gh[pousr]_|github_pat_|xox[baprse]-|xapp-|sk-|-----BEGIN")
# An algorithm's name followed by at least one more word.
_PROSE_LABEL = re.compile(r"[ \t][A-Za-z]")
_BEFORE = 64
_AFTER = 32
_VALUE_PADDING = " \t\r\n\"'"

_DIGEST = re.compile(r"(?<![0-9a-f])[0-9a-f]{32,128}(?![0-9a-f])")

# Detectors that read a digest as something it is not. Named formats (keys with a known
# prefix, emails, private keys, custom patterns) are still found inside these spans.
HASH_EXEMPT_TYPES: frozenset[str] = frozenset({"SECRET_KEY", "PHONE", "CREDIT_CARD", "LONG_DIGIT_RUN"})
# Digit-run detectors, which read the digits of a UUID as a number.
ID_EXEMPT_TYPES: frozenset[str] = frozenset({"PHONE", "CREDIT_CARD", "LONG_DIGIT_RUN"})

# A canonical UUID, 8-4-4-4-12 hex digits. Nothing joined to it by a dash is part of it: a
# UUID with a dash on either side is not one here, and is read as 1.8.0 read it.
_UUID = re.compile(
    r"(?<![A-Za-z0-9_-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![A-Za-z0-9_-])"
)


def _next_to_key_word(text: str, start: int, end: int, whole_line: bool) -> bool:
    """A key-like word in the _BEFORE characters before the match on its line, or in the
    _AFTER characters after it. Reads no further, so a long line costs no more."""
    window_start = max(0, start - _BEFORE)
    before = text[max(text.rfind("\n", window_start, start) + 1, window_start) : start]
    if not whole_line and not before.strip(" \t\"'-[,"):
        # The value starts its line, or a list item: its key may end the line above
        # ("api_key:\n  sha256:...").
        before = text[window_start:start]
    line_end = text.find("\n", end, end + _AFTER)
    after = text[end : line_end if line_end >= 0 else end + _AFTER]
    near = f"{before}\n{after}".lower()
    if any(word in near for word in _KEY_WORDS):
        return True
    label = None if whole_line else _label_before(before)
    return label is not None and label.strip("-_.").lower() not in _HASH_LABELS


def _skip_back(text: str, index: int, characters: str) -> int:
    while index and text[index - 1] in characters:
        index -= 1
    return index


def _label_before(before: str) -> Optional[str]:
    """The label that `before` ends with, as in `<label>:` or `<label> = "`, or None.

    A scan back from the end, each character read at most once: a pattern for the same
    shape, searched from every start, costs time quadratic in a run of dashes or tabs.
    """
    index = _skip_back(before, len(before), " \t")
    if index and before[index - 1] in "\"'{([":
        index = _skip_back(before, index - 1, " \t")
    if not index or before[index - 1] not in ":=":
        return None
    index = _skip_back(before, index - 1, " \t")
    if index and before[index - 1] in "\"'":
        index -= 1
    end = index
    while index and before[index - 1] in _LABEL_CHARACTERS:
        index -= 1
    return before[index:end] or None


def _whole_value(text: str, start: int, end: int) -> bool:
    """The match is all the text holds, but for spaces and quotes: a JSON or form value whose
    key the check cannot see ({"api_key": "sha256:..."}). Such a value is read as in 1.8.0."""
    return not text[:start].strip(_VALUE_PADDING) and not text[end:].strip(_VALUE_PADDING)


def syntax_hash_regions(text: str) -> List[Tuple[int, int]]:
    """The spans of `text` that SYNTAX_HASH_SHAPES match inside larger text, with no key-like
    word or credential label next to them and no key format inside them."""
    regions: List[Tuple[int, int]] = []
    for _name, needs, pattern, whole_line in SYNTAX_HASH_SHAPES:
        if needs not in text:
            continue
        labeled = "label" in pattern.groupindex
        for match in pattern.finditer(text):
            start, end = match.span()
            # A digest after "sha256 of the tarball:" is prose even as all the text holds,
            # so it is not read as a bare JSON value whose key the check cannot see.
            prose = labeled and _PROSE_LABEL.search(match.group("label")) is not None
            if not (
                (_whole_value(text, start, end) and not prose)
                or _NAMED_INSIDE.search(match.group(0))
                or (labeled and any(word in match.group("label").lower() for word in _KEY_WORDS))
                or _next_to_key_word(text, start, end, whole_line)
            ):
                regions.append((start, end))
    merged: List[Tuple[int, int]] = []
    for start, end in sorted(regions):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def hashes_in(text: str) -> List[str]:
    """The whole digests (32 hex digits and more) in what `syntax_hash_regions` finds."""
    return [digest for start, end in syntax_hash_regions(text) for digest in _DIGEST.findall(text, start, end)]


def beside_key_word(text: str, start: int, end: int) -> bool:
    """Whether a key-like word stands near the value on its line."""
    return _next_to_key_word(text, start, end, True)


def uuid_regions(text: str, is_card: Optional[Callable[[str], bool]] = None) -> List[Tuple[int, int]]:
    """Canonical UUIDs inside larger text. The digits in one are no phone and no card. That holds next to a key-like
    word too: a part of a UUID that is a key is no secret, and the whole key is found by its label. One of digits only
    ("00000000-0000-...", "12345678-1234-...") is no UUID when it starts with a card, as `is_card` says: a card has the
    same first groups.

    Without `is_card`, as 1.8.0 read them: with a hex letter, and with no key-like word next to them."""
    regions: List[Tuple[int, int]] = []
    if "-" not in text:
        return regions
    for match in _UUID.finditer(text):
        start, end = match.span()
        digits = match.group(0).replace("-", "")
        if is_card is not None:
            kept = not digits.isdigit() or not any(is_card(digits[:length]) for length in range(13, 20))
        else:
            kept = not (digits.isdigit() or _whole_value(text, start, end) or _next_to_key_word(text, start, end, False))
        if kept:
            regions.append((start, end))
    return regions


def without_regions(spans: Iterable[_Span], regions: List[Tuple[int, int]], types: frozenset[str]) -> List[_Span]:
    """`spans` without the spans of `types` that lie wholly inside one of `regions`.

    A span that reaches past a region's edge is kept whole: it holds characters the region
    does not vouch for, and cutting it would leave a stand-in glued to the region's text.
    `regions` are sorted and do not overlap.
    """
    spans = list(spans)
    # A region that overlaps a detection of another type (an email, a key format) is no region.
    others = [(start, end) for start, end, entity_type, _matched in spans if entity_type not in types]
    regions = [(rs, re_) for rs, re_ in regions if not any(s0 < re_ and rs < s1 for s0, s1 in others)]
    if not regions:
        return spans
    starts = [region[0] for region in regions]
    kept: List[_Span] = []
    for span in spans:
        start, end, entity_type, _matched = span
        index = bisect.bisect_right(starts, start) - 1
        if entity_type in types and index >= 0 and regions[index][0] <= start and end <= regions[index][1]:
            continue
        kept.append(span)
    return kept
