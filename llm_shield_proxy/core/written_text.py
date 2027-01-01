"""The characters of a text that the detectors read in another form.

The detectors read a text in Unicode NFKC. There "10⁶" is "106", a full-width comma is ",", a no-break space
is a plain one. Only a value that is found is replaced. All else goes out as the client wrote it, so this
module says which part of the read text stands for which characters of the client's.
"""

from __future__ import annotations

import functools
import re
import unicodedata
from typing import Callable, Iterable, List, Tuple

# (start and end in the text as it is read, the characters it was written with), in order.
Change = Tuple[int, int, str]

# ASCII never joins with what stands before it, so a run of other characters and the one before them can
# be read on their own.
_RUN = re.compile(r"[\x00-\x7f]?[^\x00-\x7f]+")

# A joiner that is part of the writing: in an emoji of several, and in a word of Arabic, Persian, an Indian
# language, Burmese or Khmer. One between two such characters hides no text, as a run of them could.
_EMOJI = "\u2190-\u2bff\ufe0f\U0001f000-\U0001faff"
_LETTERS = "\u0620-\u065f\u066e-\u06ef\u06fa-\u06ff\u0750-\u077f\u08a0-\u08ff\u0900-\u0dff\u1000-\u109f\u1780-\u17d3"
WRITTEN_JOINER = re.compile(
    f"(?<=[{_EMOJI}])\u200d(?=[{_EMOJI}])|(?<=[{_LETTERS}])[\u200c\u200d](?=[{_LETTERS}])"
)


@functools.lru_cache(maxsize=4096)
def _joins(char: str) -> bool:
    """Whether NFKC can join `char` with what stands before it: an accent, or a later part of a Korean syllable."""
    first = unicodedata.normalize("NFKD", char)[:1]
    return unicodedata.category(first)[0] == "M" or "\u1160" <= first <= "\u11ff"


def changes(text: str, read: str, as_read: Callable[[str], str]) -> List[Change]:
    """Where `read`, which is as_read(text), is not what `text` holds. Empty when the parts of `text`
    do not add up to `read`: then the text goes out as it was read."""
    found: List[Change] = []
    cursor = length = 0  # in `text`, and of what was read so far
    for match in _RUN.finditer(text):
        run = match[0]
        length += match.start() - cursor
        cursor = match.end()
        if as_read(run) == run:
            length += len(run)
            continue
        cuts = [at for at, char in enumerate(run) if not at or not _joins(char)]
        for start, end in zip(cuts, [*cuts[1:], len(run)]):
            written = run[start:end]
            part = as_read(written)
            if read[length : length + len(part)] != part:
                return []
            if part != written:
                found.append((length, length + len(part), written))
            length += len(part)
    if length + len(text) - cursor != len(read):
        return []
    at = 0
    pieces: List[str] = []
    for start, end, written in found:
        pieces += [read[at:start], written]
        at = end
    return found if "".join([*pieces, read[at:]]) == text else []


def between(read: str, gaps: Iterable[Tuple[int, int]], changed: List[Change]) -> List[str]:
    """Each part read[start:end] of `gaps`, which are in order, as it was written. A character of which
    only a part is in the gap stays as it was read: the other part is in a value."""
    parts: List[str] = []
    index = 0
    for start, end in gaps:
        pieces: List[str] = []
        cursor = start
        while index < len(changed) and changed[index][1] <= end:
            first, last, written = changed[index]
            if first >= start:
                pieces += [read[cursor:first], written]
                cursor = last
            index += 1
        parts.append("".join([*pieces, read[cursor:end]]))
    return parts
