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


class BoundCapture(int):
    """The capture's port number, carrying the open session that owns the socket."""

    session = None


@contextlib.contextmanager
def bound_capture():
    with capture_session(capture_port=0) as session:
        port = BoundCapture(session.port)
        port.session = session
        yield port


def run_on(port, target, **kwargs):
    """run_http_conformance on the capture ``port`` came from.

    A session is measured once, so a test that measures twice must open a second
    ``bound_capture()`` for the second run. A plain int still means "bind this port".
    """
    if isinstance(port, BoundCapture):
        return run_http_conformance(target, session=port.session, **kwargs)
    return run_http_conformance(target, capture_port=port, **kwargs)
