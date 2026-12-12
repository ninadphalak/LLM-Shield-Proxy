"""Keep HTTP/2 header values out of the logs.

The ``hpack`` library, used by httpx through h2, logs every header it encodes or decodes at
DEBUG. It masks only ``authorization``. The ``:path`` with a ``?key=`` query and the
``x-goog-api-key`` value would reach the log in plain text when an operator turns on DEBUG
for the root logger or for the library.

A level would not hold: ``logging.basicConfig`` and ``logging.config.dictConfig`` run later
by the operator can lower it again. A filter on the logger that emits the records is not
touched by either, so it drops every record whatever the level and the handlers are.
"""

from __future__ import annotations

import logging

_GUARDED_LOGGERS = ("hpack", "hpack.hpack", "hpack.table", "hpack.huffman_table")


class _DropAll(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        return False


_FILTER = _DropAll()


def silence_hpack_logs() -> None:
    """Drop all records of the hpack loggers. Safe to call more than once."""
    for name in _GUARDED_LOGGERS:
        lg = logging.getLogger(name)
        if _FILTER not in lg.filters:
            lg.addFilter(_FILTER)
