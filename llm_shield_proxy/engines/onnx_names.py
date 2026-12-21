"""Tier 3 name detection with the local ONNX model: from the model's labels to name positions.

The model labels tokens (word pieces). Label 0 means "not a name"; every other label counts
as part of a name. A name is an unbroken run of labelled tokens.
"""

from __future__ import annotations

from typing import Any, List, Optional, Sequence, Tuple

Offsets = Tuple[int, int]


def names_in(labels: Sequence[Any], offsets: Sequence[Offsets], special: Optional[Sequence[int]] = None) -> List[Offsets]:
    """(start, end) in the text of each run of tokens whose label is not 0.

    `special` marks with 1 the tokens the tokenizer added ([CLS], [SEP], padding). They stand
    for no text, so they end a run and are never part of one, whatever label the model gave
    them. The end of the text ends a run too: the tokenizer need not add a closing token.
    """
    names: List[Offsets] = []
    first = last = -1
    for index in range(min(len(labels), len(offsets)) + 1):
        inside = index < min(len(labels), len(offsets)) and labels[index] > 0 and not (special and special[index])
        if inside:
            first = index if first < 0 else first
            last = index
        elif first >= 0:
            start, end = offsets[first][0], offsets[last][1]
            if start < end:
                names.append((start, end))
            first = -1
    return names
