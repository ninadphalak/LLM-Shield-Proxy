"""Tier 3 name detection with the local ONNX model: a text in, the positions of its names out.

The model labels tokens (word pieces). Label 0 means "not a name"; every other label counts
as part of a name. A name is an unbroken run of labelled tokens, widened to whole words.

The model reads a fixed number of tokens at a time (512 for the BERT family). A longer text is
read in windows of that size. Each window repeats the last OVERLAP_TOKENS tokens of the one
before, so a name cut by the edge of one window is whole in its neighbour. The labels are
merged token by token before names are read from them, so a name seen by two windows is one
name and never half of one.

The work is bounded by the caller's `max_windows`. A text that needs more is read up to there,
and the answer says that it was not read to its end.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, List, Optional, Sequence, Tuple

Offsets = Tuple[int, int]

# The most tokens a BERT-family model reads at once, the tokenizer's own tokens included.
MODEL_TOKENS = 512
# Longer than a person's name in any script the tokenizers split finely.
OVERLAP_TOKENS = 64
# A tokenizer holds the interpreter lock while it works (about 1.6 s per million characters),
# so a long text is given to it in parts of this many characters.
_PART_CHARS = 16_384

_APOSTROPHES = "'\u2019"
_WORD_JOINERS = _APOSTROPHES + "-\u2010\u2011"
# Thai, Lao, Myanmar, Khmer, kana and Han: written without a space between words.
_NO_SPACES = re.compile("[\u0e00-\u0eff\u1000-\u109f\u1780-\u17ff\u3005\u3040-\u30ff\u3400-\u9fff\uf900-\ufaff]|[\U00020000-\U0003ffff]")


def window_size(session: Any, tokenizer: Any) -> int:
    """The most tokens one window may hold. Turns off the tokenizer's own truncation, which
    would drop the rest of a long text without a word.

    MODEL_TOKENS, or less when the tokenizer file or the model's input says so.
    """
    sizes = [MODEL_TOKENS]
    truncation = tokenizer.truncation
    if truncation:
        sizes.append(int(truncation["max_length"]))
        tokenizer.no_truncation()
    shape = session.get_inputs()[0].shape
    if len(shape) == 2 and isinstance(shape[1], int):
        sizes.append(shape[1])
    return min(sizes)


def names_in(labels: Sequence[Any], offsets: Sequence[Offsets], special: Optional[Sequence[int]] = None) -> List[Offsets]:
    """(start, end) in the text of each run of tokens whose label is not 0.

    `special` marks with 1 the tokens the tokenizer added ([CLS], [SEP], padding). They stand
    for no text, so they end a run and are never part of one, whatever label the model gave
    them. The end of the text ends a run too: the tokenizer need not add a closing token.
    """
    names: List[Offsets] = []
    count = min(len(labels), len(offsets))
    first = last = -1
    for index in range(count + 1):
        if index < count and labels[index] > 0 and not (special and special[index]):
            first = index if first < 0 else first
            last = index
        elif first >= 0:
            start, end = offsets[first][0], offsets[last][1]
            if start < end:
                names.append((start, end))
            first = -1
    return names


def _in_word(text: str, index: int) -> bool:
    """Whether the character at `index` belongs to a word that a name can be a part of."""
    character = text[index]
    if character in _WORD_JOINERS:
        # "O'Neil" and "Smith-Jones" are one word; a quote or a dash beside a name is not in it.
        joined = 0 < index < len(text) - 1 and text[index - 1].isalnum() and text[index + 1].isalnum()
        possessive = text[index + 1 : index + 2] in ("s", "S") and not text[index + 2 : index + 3].isalnum()
        return joined and not (character in _APOSTROPHES and possessive)
    if _NO_SPACES.match(character):
        return False
    return character.isalnum() or unicodedata.category(character)[0] == "M"


def whole_words(text: str, names: Sequence[Offsets]) -> List[Offsets]:
    """Each name widened to the whole word it starts and ends inside; `names` are in text order.

    The model labels word pieces and can label only some of a word. Two names in one word
    ("Ravi-Kumar") become one. "Kumar's" stays "Kumar", so it gets the stand-in "Kumar" has.
    Scripts written without spaces are not widened: the next character is often another word.
    """
    widened: List[Offsets] = []
    for start, end in names:
        done = widened[-1][1] if widened else 0  # nothing before it is read again
        if end <= done:
            continue
        start = max(start, done)
        while start > done and _in_word(text, start - 1) and _in_word(text, start):
            start -= 1
        while end < len(text) and _in_word(text, end) and _in_word(text, end - 1):
            end += 1
        widened.append((start, end))
    return widened


def find_names(
    session: Any, tokenizer: Any, text: str, max_windows: int, window: int = MODEL_TOKENS
) -> Tuple[List[Offsets], bool]:
    """(the names in `text`, whether the text was read to its end).

    With `max_windows` 0, a text that does not fit the model is not read at all.
    """
    cut = _part_end(text, 0)
    encoded = tokenizer.encode(text[:cut])
    if cut == len(text) and len(encoded.ids) <= window:
        labels = _labels(session, encoded.ids, encoded.attention_mask)
        names = names_in(labels, encoded.offsets, getattr(encoded, "special_tokens_mask", None))
        return whole_words(text, names), True

    if max_windows < 1:
        return [], False
    before, after = _added_around(tokenizer.encode("a"))
    room = max(window - len(before) - len(after), 1)
    step = max(room - OVERLAP_TOKENS, room // 2, 1)
    most = room + (max_windows - 1) * step

    ids: List[int] = []
    offsets: List[Offsets] = []
    start = 0
    while True:
        # `ids` and `offsets` of an encoding are copied on every read: once each, not per token.
        part_ids, part_offsets = encoded.ids, encoded.offsets
        content = _content(encoded)
        ids.extend(part_ids[index] for index in content)
        offsets.extend((part_offsets[index][0] + start, part_offsets[index][1] + start) for index in content)
        start = cut
        if start == len(text) or len(ids) > most:
            break
        cut = _part_end(text, start)
        encoded = tokenizer.encode(text[start:cut])
    read_to_the_end = start == len(text) and len(ids) <= most
    del ids[most:], offsets[most:]

    named = [False] * len(ids)
    first = 0
    while ids:
        # The last window ends at the last token, so every window but a lone one is full.
        first = min(first, max(len(ids) - room, 0))
        part = before + ids[first : first + room] + after
        labels = _labels(session, part, [1] * len(part))[len(before) :]
        for index in range(first, min(first + room, len(ids))):
            named[index] = named[index] or bool(labels[index - first] > 0)
        if first + room >= len(ids):
            break
        first += step
    return whole_words(text, names_in(named, offsets)), read_to_the_end


def _content(encoded: Any) -> List[int]:
    """The positions of the tokens that stand for text."""
    special = getattr(encoded, "special_tokens_mask", None) or [0] * len(encoded.ids)
    return [index for index, added in enumerate(special) if not added]


def _added_around(encoded: Any) -> Tuple[List[int], List[int]]:
    """What the tokenizer puts before and after a text ([CLS] and [SEP]), padding left out."""
    content = _content(encoded)
    used = [index for index, mask in enumerate(encoded.attention_mask) if mask]
    return (
        [encoded.ids[index] for index in used if index < content[0]],
        [encoded.ids[index] for index in used if index > content[-1]],
    )


def _part_end(text: str, start: int) -> int:
    """Where the part that starts at `start` ends: after a whole word, or anywhere in text without
    word breaks. A tokenizer reads the words on both sides of the cut as it would in one piece."""
    end = start + _PART_CHARS
    if end >= len(text):
        return len(text)
    for index in range(end, start + _PART_CHARS // 2, -1):
        if not text[index].isalnum():
            return index
    return end


def _labels(session: Any, ids: Sequence[int], attention_mask: Sequence[int]) -> Any:
    """The model's label for each token of one window."""
    import numpy as np  # type: ignore

    inputs = session.get_inputs()
    logits = session.run(
        None,
        {
            inputs[0].name: np.array([ids], dtype=np.int64),
            inputs[1].name: np.array([attention_mask], dtype=np.int64),
        },
    )[0]
    return np.argmax(logits, axis=2)[0]
