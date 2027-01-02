"""Tier 3 name detection with the local ONNX model: a text in, the positions of its names out.

The model labels tokens (word pieces). Label 0 means "not a name"; every other label counts
as part of a name. A name is an unbroken run of labelled tokens.

The model reads a fixed number of tokens at a time (512 for the BERT family). A longer text is
read in windows of that size. Each window repeats the last OVERLAP_TOKENS tokens of the one
before, so a name cut by the edge of one window is whole in its neighbour. The labels are
merged token by token before names are read from them, so a name seen by two windows is one
name and never half of one.

The work is bounded by the caller's `max_windows`. A text that needs more is read up to there,
and the answer says that it was not read to its end.
"""

from __future__ import annotations

import logging
import os
import re
import unicodedata
from typing import Any, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

Offsets = Tuple[int, int]

# The most tokens a BERT-family model reads at once, the tokenizer's own tokens included.
MODEL_TOKENS = 512
# Longer than a person's name in any script the tokenizers split finely.
OVERLAP_TOKENS = 64
# A tokenizer holds the interpreter lock while it works (about 1.6 s per million characters),
# so a long text is given to it in parts of this many characters.
_PART_CHARS = 16_384
# Shared by two parts that meet inside a word. Longer than any name.
_SHARED_CHARS = 512


# ONNX Runtime 1.29 and later reports usage data over the network unless this is set.
_TELEMETRY_OFF = "ORT_DISABLE_TELEMETRY"


def import_runtime() -> Any:
    """The onnxruntime module, with its usage reporting off. The proxy imports it only here.

    The library reads the variable once, while it is imported, so it is set before the import.
    The call after the import covers a process that had already imported the library, and the
    Windows builds that do not read the variable.
    """
    asked = os.environ.get(_TELEMETRY_OFF, "").strip()
    if asked and asked.lower() not in ("1", "true", "yes", "on", "y"):  # the values the library takes as "off"
        logger.warning("%s asks for ONNX Runtime usage reporting. The proxy keeps it off.", _TELEMETRY_OFF)
    os.environ[_TELEMETRY_OFF] = "1"

    import onnxruntime  # type: ignore

    disable = getattr(onnxruntime, "disable_telemetry_events", None)
    if disable is not None:
        disable()
    return onnxruntime


def open_session(ort: Any, path: str, allow_spinning: Optional[bool] = None) -> Any:
    """The model at `path`, ready to run.

    Left to itself, the runtime lets idle threads spin for a short time after each text, waiting for the
    next one, before they sleep. That takes processor time from other requests and other workers, so the
    threads sleep at once unless `allow_spinning` (ONNX_ALLOW_SPINNING) is true.
    """
    if allow_spinning:
        return ort.InferenceSession(path, providers=["CPUExecutionProvider"])
    options = ort.SessionOptions()
    options.add_session_config_entry("session.intra_op.allow_spinning", "0")
    return ort.InferenceSession(path, options, providers=["CPUExecutionProvider"])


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


def tokens_in(windows: int) -> int:
    """How many tokens of text `windows` windows hold, with one [CLS] and one [SEP] in each."""
    room = MODEL_TOKENS - 2
    return room + (windows - 1) * (room - OVERLAP_TOKENS)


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


# A letter of a script that writes spaces between words (Latin, Greek, Cyrillic), with an accent or not.
_LETTERS = r"[A-Za-z\u00c0-\u052f\u1e00-\u1fff]"
_REST_OF_A_WORD = re.compile(_LETTERS + "{1,40}")
_START_OF_A_WORD = re.compile(_LETTERS + r"{1,40}\Z")


def whole_words(text: str, names: List[Offsets]) -> List[Offsets]:
    """`names`, each with the whole of its first and its last word.

    The model reads a word in pieces and can leave one out: of "Brandst\u00e4tter" it can take all but the "r".
    The stand-in then stood against that letter, and the reply was not restored.
    """
    words: List[Offsets] = []
    for start, end in names:
        if _REST_OF_A_WORD.match(text[start : start + 1]) and (before := _START_OF_A_WORD.search(text[max(0, start - 41) : start])):
            first = start - len(before[0])
            # "\\nAnna" in JSON text: the "n" is no letter of the name.
            escaped = text[max(0, first - 1) : first] == "\\" and before[0][0] in "bfnrt"
            start = first + escaped
        if _REST_OF_A_WORD.match(text[end - 1 : end]) and (after := _REST_OF_A_WORD.match(text, end)):
            end = after.end()
        if words and start < words[-1][1]:
            words[-1] = (words[-1][0], max(end, words[-1][1]))
        else:
            words.append((start, end))
    return words


def find_names(
    session: Any,
    tokenizer: Any,
    text: str,
    max_windows: int,
    window: int = MODEL_TOKENS,
    *,
    skip: Sequence[Offsets] = (),
    whole: bool = False,
) -> Tuple[List[Offsets], bool]:
    """(the names in `text`, whether the text was read to its end).

    `skip` holds the parts of the text not to read, in order: the inside of a long base64-like
    run, which the engine's entropy tier does not read either. A name never crosses one.
    A text that does not fit `max_windows` is not read at all with `whole`, or with
    `max_windows` 0; that is known from the token count, before the model runs.
    """
    first_part = _part_end(text, 0)
    if first_part == len(text) and not skip:
        encoded = tokenizer.encode(text)
        if len(encoded.ids) <= window:
            labels = _labels(session, encoded.ids, encoded.attention_mask)
            return names_in(labels, encoded.offsets, getattr(encoded, "special_tokens_mask", None)), True

    if max_windows < 1:
        return [], False
    before, after = _added_around(tokenizer.encode("a"))
    room = max(window - len(before) - len(after), 1)
    step = max(room - OVERLAP_TOKENS, room // 2, 1)
    most = room + (max_windows - 1) * step

    ids: List[int] = []
    offsets: List[Offsets] = []
    pieces: List[Tuple[int, int]] = []  # the tokens of each stretch of text between two skipped parts
    for start, end in zip([0, *(gap[1] for gap in skip)], [*(gap[0] for gap in skip), len(text)]):
        already = len(ids)
        _tokenize(tokenizer, text, start, end, most, ids, offsets)
        pieces.append((already, len(ids)))
    read_to_the_end = len(ids) <= most
    if whole and not read_to_the_end:
        return [], False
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
    names = [name for left, right in pieces for name in names_in(named[left:right], offsets[left:right])]
    return names, read_to_the_end


def _tokenize(
    tokenizer: Any, text: str, start: int, stop: int, most: int, ids: List[int], offsets: List[Offsets]
) -> None:
    """Adds the tokens of text[start:stop], read in parts, until there are more than `most`.

    A part ends before white space. In text without any, two parts share _SHARED_CHARS
    characters, and each gives the half of them that is away from its own cut.
    """
    covered = start  # tokens that end here or before are in the lists already
    while start < stop and len(ids) <= most:
        cut = _part_end(text, start, stop)
        shared = 0 if cut == stop or text[cut].isspace() else min(_SHARED_CHARS, _PART_CHARS // 4)
        encoded = tokenizer.encode(text[start:cut])
        # `ids` and `offsets` of an encoding are copied on every read: once each, not per token.
        part_ids, part_offsets = encoded.ids, encoded.offsets
        for index in _content(encoded):
            left, right = part_offsets[index][0] + start, part_offsets[index][1] + start
            if right > covered and left < cut - shared // 2:
                ids.append(part_ids[index])
                offsets.append((left, right))
        covered = offsets[-1][1] if offsets else start
        start = cut - shared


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


def _part_end(text: str, start: int, stop: Optional[int] = None) -> int:
    """Where the part that starts at `start` ends: before white space, or, in text without any,
    before a character that is not a combining mark (a vowel sign belongs to its letter)."""
    stop = len(text) if stop is None else stop
    end = start + _PART_CHARS
    if end >= stop:
        return stop
    earliest = start + _PART_CHARS // 2
    for index in range(end, earliest, -1):
        if text[index].isspace():
            return index
    for index in range(end, earliest, -1):
        if not unicodedata.category(text[index]).startswith("M"):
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
