"""A port number for code that has to be told a number and binds it itself.

Binding port 0, reading the number and closing the socket gives the number back to the
kernel. Before the code under test binds it, another process can be given the same one,
and the start fails with "address already in use". Here the socket stays bound, and
never listens, until the test run ends. On Linux the kernel then gives that number to
no other bind to port 0 and to no outgoing connection, while a server that sets
SO_REUSEADDR, as Python's HTTP servers do, can still bind it by number and listen.

Where the test starts the server itself, bind port 0 on the server and read the port
from it instead. tests/bound_capture.py does that for a capture session.

Only Linux keeps the socket. macOS would refuse the second bind, and on Windows the
v2 harness turns SO_REUSEADDR off for its servers, which would then be refused too.
"""

import socket
import sys

_HELD: list = []


def held_port() -> int:
    holder = socket.socket()
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", 0))
    port = int(holder.getsockname()[1])
    if sys.platform == "linux":
        _HELD.append(holder)
    else:
        holder.close()
    return port
