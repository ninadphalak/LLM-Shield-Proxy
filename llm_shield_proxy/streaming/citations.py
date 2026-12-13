"""Restores the caller's values in the citations of an Anthropic Messages reply.

A citation quotes the documents and search results the request sent, as the provider saw
them: with stand-ins where the proxy replaced a value. These string fields are restored:

- `cited_text`, in every citation type: the quoted passage.
- `document_title` (char, page and content block locations): the document's `title`.
- `title`: a search result's title, or a web page's title.
- `source` of a `search_result_location`: the `source` the client gave its search result.

Everything else goes back exactly as the provider sent it: `url` and `encrypted_index` of a
web search result, `file_id`, `type`, the indices, and any field this list does not name.

The character offsets (`start_char_index`, `end_char_index`) count characters of the document
as the provider saw it. Where a stand-in is not as long as the value it replaced, they do not
match the client's own text.
"""

from __future__ import annotations

from typing import Any, Callable

# Text fields of any citation type that can quote a value the proxy replaced.
_TEXT_FIELDS = ("cited_text", "document_title", "title")
# Citation types whose `source` echoes text from the request (not an address the provider chose).
_SOURCE_ECHO_TYPES = frozenset({"search_result_location"})


def restore_citation(citation: Any, restore: Callable[[str], str]) -> bool:
    """Restores one citation object in place. True when a field changed."""
    if not isinstance(citation, dict):
        return False
    fields = _TEXT_FIELDS + (("source",) if citation.get("type") in _SOURCE_ECHO_TYPES else ())
    changed = False
    for field in fields:
        value = citation.get(field)
        if isinstance(value, str):
            restored = restore(value)
            if restored != value:
                citation[field] = restored
                changed = True
    return changed


def restore_block_citations(block: Any, restore: Callable[[str], str]) -> bool:
    """Restores, in place, every citation of one content block. True when one changed."""
    citations = block.get("citations") if isinstance(block, dict) else None
    if not isinstance(citations, list):
        return False
    changed = False
    for citation in citations:
        changed = restore_citation(citation, restore) or changed
    return changed
