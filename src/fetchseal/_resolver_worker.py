"""Isolated system resolver process used by :mod:`fetchseal.resolver`."""

from __future__ import annotations

import json
import socket
import sys

_MAX_REQUEST_BYTES = 16 * 1024
_MAX_RESPONSE_BYTES = 64 * 1024
_MAX_ADDRESSES = 1_024


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(_MAX_REQUEST_BYTES + 1)
        if len(raw) > _MAX_REQUEST_BYTES:
            return 3
        request = json.loads(raw)
        if not isinstance(request, dict) or set(request) != {"host", "port"}:
            return 3
        host = request["host"]
        port = request["port"]
        if (
            not isinstance(host, str)
            or not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65_535
        ):
            return 3
        records = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(str(record[4][0]) for record in records))
        if not addresses or len(addresses) > _MAX_ADDRESSES:
            return 3
        response = json.dumps(
            {"addresses": addresses},
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("ascii")
        if len(response) > _MAX_RESPONSE_BYTES:
            return 3
        sys.stdout.buffer.write(response)
        return 0
    except socket.gaierror:
        return 2
    except (IndexError, OSError, TypeError, UnicodeError, ValueError):
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
