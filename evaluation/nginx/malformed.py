#!/usr/bin/env python3
"""Send raw, malformed HTTP/1.1 requests to each target and print the
status of each as a Markdown table. See docs/nginx-comparison.md.

    python3 evaluation/nginx/malformed.py nginx=127.0.0.1:8094 PrismWAF=127.0.0.1:8080
    python3 evaluation/nginx/malformed.py 127.0.0.1:8080    # named by its address
    python3 evaluation/nginx/malformed.py -k traversal 127.0.0.1:8080    # only the requests whose name contains "traversal"
    python3 evaluation/nginx/malformed.py -l    # list the requests without sending them (with -k, those that match)
    python3 evaluation/nginx/malformed.py -d nginx=127.0.0.1:8094 PrismWAF=127.0.0.1:8080    # only the requests answered differently

A target that forwards a request to an application answering 200 shows
200; "closed" means that it closed the connection without a response,
and "invalid response" that its answer did not start with a status line.
"no connection" means that the target could not be reached.
"""
import argparse
import socket
import sys

CASES = [
    ("Path traversal above the root", b"GET /../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n"),
    ("Encoded path traversal", b"GET /static/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n"),
    ("Path traversal with encoded slashes", b"GET /static/..%2f..%2fetc%2fpasswd HTTP/1.1\r\nHost: x\r\n\r\n"),
    ("Content-Length and Transfer-Encoding", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    ("Two different Content-Length", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"),
    ("Transfer-Encoding not chunked", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n"),
    ("Space before the colon", b"GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"),
    ("Obsolete line folding", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\r\n b\r\n\r\n"),
    ("No Host header", b"GET / HTTP/1.1\r\n\r\n"),
    ("Two Host headers", b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
    ("Invalid method", b"G(T / HTTP/1.1\r\nHost: x\r\n\r\n"),
    ("NUL in a header value", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x00b\r\n\r\n"),
    ("16 KB Cookie header", b"GET / HTTP/1.1\r\nHost: x\r\nCookie: a=" + b"x" * 16384 + b"\r\n\r\n"),
    ("10 KB URL", b"GET /?q=" + b"x" * 10240 + b" HTTP/1.1\r\nHost: x\r\n\r\n"),
    ("200 headers", b"GET / HTTP/1.1\r\nHost: x\r\n" + b"".join(b"X-H%d: v\r\n" % i for i in range(200)) + b"\r\n"),
    ("2 MB body", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nContent-Length: 2097152\r\n\r\n" + b"x" * 2097152),
]


def status(addr, raw, timeout=5):
    host, port = addr.rsplit(":", 1)
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
    except OSError as e:
        return "no connection (%s)" % (e.strerror or e)
    try:
        s.sendall(raw)
        data = b""
        while b"\r\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except (ConnectionResetError, BrokenPipeError):
        return "reset"
    except socket.timeout:
        return "timeout"
    finally:
        s.close()
    if not data:
        return "closed"
    parts = data.split(b"\r\n", 1)[0].split(b" ")
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
        return "invalid response"
    return parts[1].decode()


def main():
    p = argparse.ArgumentParser(description="Send raw, malformed HTTP/1.1 requests and print the status of each target as a Markdown table.")
    p.add_argument("-l", action="store_true", help="list the requests without sending them")
    p.add_argument("-k", metavar="text", default="", help="only the requests whose name contains text (case ignored)")
    p.add_argument("-d", action="store_true", help="only the requests that the targets answer differently (needs at least two targets)")
    p.add_argument("-t", metavar="seconds", type=float, default=5, help="time to wait for each connection and response (default 5)")
    p.add_argument("targets", nargs="*", metavar="[name=]host:port", help="where to send; a bare host:port is its own name")
    a = p.parse_args()
    cases = [c for c in CASES if a.k.lower() in c[0].lower()]
    if a.l:
        for name, _ in cases:
            print(name)
        return
    if not a.targets:
        p.error("no target given")
    if a.d and len(a.targets) < 2:
        p.error("-d compares targets: give at least two")
    if not cases:
        sys.exit("no request matches %r" % a.k)
    targets = [t.split("=", 1) if "=" in t else (t, t) for t in a.targets]
    print("| Request | " + " | ".join(n for n, _ in targets) + " |")
    print("|---|" + "---|" * len(targets))
    shown = 0
    for name, raw in cases:
        row = [status(addr, raw, a.t) for _, addr in targets]
        if a.d and len(set(row)) == 1:
            continue
        print("| %s | %s |" % (name, " | ".join(row)))
        shown += 1
    if not shown:
        print("no differences in %d request(s)" % len(cases), file=sys.stderr)


if __name__ == "__main__":
    main()
