"""Open the benchmark capture on a port the kernel picks, once, and keep it open.

A test used to ask for a free port by binding port 0 and closing the socket, then
start the capture on that number. Between the close and the second bind another
process (a second test run, the OS handing out the number again) could take the port,
and the capture failed with "address already in use". Here the capture binds port 0
itself and the test reads the port from the open server, so no port is ever released
and bound again.
"""

import contextlib

from pii_leak_benchmark.http_profile import capture_session, run_http_conformance

# Open sessions by port number. The port handed to tests is a plain int: socket.getaddrinfo
# on Linux rejects an int subclass ("Int or String expected"), and tests pass the port to
# raw sockets and URLs.
_OPEN = {}


@contextlib.contextmanager
def bound_capture():
    with capture_session(capture_port=0) as session:
        port = int(session.port)
        assert type(port) is int
        _OPEN[port] = session
        try:
            yield port
        finally:
            _OPEN.pop(port, None)


def run_on(port, target, **kwargs):
    """run_http_conformance on the capture ``port`` came from.

    A session is measured once, so a test that measures twice must open a second
    ``bound_capture()`` for the second run. A port not opened by bound_capture() still means "bind this port".
    """
    if port in _OPEN:
        return run_http_conformance(target, session=_OPEN[port], **kwargs)
    return run_http_conformance(target, capture_port=port, **kwargs)
