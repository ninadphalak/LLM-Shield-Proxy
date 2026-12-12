"""HTTP/2 header values must not reach the logs, whatever the operator's log setup."""

import logging
import logging.config

import h2.config
import h2.connection
import pytest

import llm_shield_proxy.api.main  # noqa: F401  (installs the guard at import)

QUERY_KEY = "AIzaQUERYKEY123"
HEADER_KEY = "AIzaHEADERKEY456"


class _Collect(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def _send_request():
    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    conn.send_headers(
        1,
        [
            (b":method", b"POST"),
            (b":authority", b"generativelanguage.googleapis.com"),
            (b":scheme", b"https"),
            (b":path", f"/v1beta/models/x:generateContent?alt=sse&key={QUERY_KEY}".encode()),
            (b"x-goog-api-key", HEADER_KEY.encode()),
        ],
    )
    # Decode our own block, as the receiving side of the library does.
    server = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
    server.initiate_connection()
    server.receive_data(conn.data_to_send())


@pytest.fixture
def root_debug():
    root = logging.getLogger()
    handler = _Collect()
    old_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    yield handler
    root.removeHandler(handler)
    root.setLevel(old_level)


def _assert_clean(handler):
    joined = "\n".join(handler.lines)
    assert QUERY_KEY not in joined
    assert HEADER_KEY not in joined


def test_no_header_values_logged_at_root_debug(root_debug):
    _send_request()
    _assert_clean(root_debug)


def test_hpack_logger_set_to_debug_by_operator(root_debug):
    logging.getLogger("hpack").setLevel(logging.DEBUG)
    logging.getLogger("hpack.hpack").setLevel(logging.DEBUG)
    _send_request()
    _assert_clean(root_debug)


def test_survives_later_dictconfig_and_basicconfig(root_debug):
    logging.config.dictConfig(
        {
            "version": 1,
            "disable_existing_loggers": False,
            "loggers": {
                "hpack": {"level": "DEBUG"},
                "hpack.hpack": {"level": "DEBUG", "propagate": True},
            },
            "root": {"level": "DEBUG"},
        }
    )
    logging.basicConfig(level=logging.DEBUG, force=False)
    root_debug2 = _Collect()
    logging.getLogger().addHandler(root_debug2)
    try:
        _send_request()
    finally:
        logging.getLogger().removeHandler(root_debug2)
    _assert_clean(root_debug)
    _assert_clean(root_debug2)


def test_other_loggers_unchanged(root_debug):
    logging.getLogger("llm_shield_proxy.something").debug("hello")
    assert "hello" in root_debug.lines
    assert logging.getLogger("hpack").propagate is True
