#!/usr/bin/env python3
"""Raw TCP RTT + bandwidth probe (no deps; runs on Windows, Ubuntu, WSL).

server:  python3 tcp_probe.py server --port 7799
client:  python tcp_probe.py client --host 172.x.x.x --port 7799 --streams 1,4,8 --secs 4

Protocol per connection: 1-byte mode ('P' ping-pong RTT, 'U' upload client->server, 'D' download).
"""
import argparse
import socket
import statistics
import struct
import sys
import threading
import time

BUF = 1 << 20


def tune(s):
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, 8 << 20)
        except OSError:
            pass


def recv_exact(s, n):
    b = bytearray()
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise ConnectionError("eof")
        b += c
    return bytes(b)


def handle(c):
    tune(c)
    try:
        mode = recv_exact(c, 1)
        if mode == b"P":
            while True:
                d = c.recv(64)
                if not d:
                    return
                c.sendall(d)
        elif mode == b"U":
            buf = bytearray(BUF)
            mv = memoryview(buf)
            total = 0
            while True:
                n = c.recv_into(mv)
                if n == 0:
                    break
                total += n
            c.sendall(struct.pack("<Q", total))
        elif mode == b"D":
            secs = struct.unpack("<d", recv_exact(c, 8))[0]
            data = b"\xA5" * BUF
            end = time.perf_counter() + secs
            while time.perf_counter() < end:
                c.sendall(data)
            c.shutdown(socket.SHUT_WR)
    except (ConnectionError, OSError):
        pass
    finally:
        c.close()


def server(port):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen(64)
    print(f"tcp_probe server on :{port}", flush=True)
    while True:
        c, _ = ls.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def conn(host, port, mode):
    s = socket.create_connection((host, port))
    tune(s)
    s.sendall(mode)
    return s


def rtt(host, port, n=2000):
    s = conn(host, port, b"P")
    lat = []
    for i in range(n + 100):
        t0 = time.perf_counter()
        s.sendall(b"x")
        recv_exact(s, 1)
        if i >= 100:
            lat.append((time.perf_counter() - t0) * 1e3)
    s.close()
    lat.sort()
    return {"n": n, "p50_ms": round(lat[n // 2], 4), "p99_ms": round(lat[int(n * .99)], 4),
            "min_ms": round(lat[0], 4), "mean_ms": round(statistics.mean(lat), 4)}


def upload(host, port, streams, secs):
    res = [0] * streams
    data = memoryview(b"\x5A" * BUF)

    def w(i):
        s = conn(host, port, b"U")
        end = time.perf_counter() + secs
        while time.perf_counter() < end:
            s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        res[i] = struct.unpack("<Q", recv_exact(s, 8))[0]
        s.close()
    t0 = time.perf_counter()
    ths = [threading.Thread(target=w, args=(i,)) for i in range(streams)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    el = time.perf_counter() - t0
    return round(sum(res) * 8 / el / 1e9, 3)


def download(host, port, streams, secs):
    res = [0] * streams

    def w(i):
        s = conn(host, port, b"D")
        s.sendall(struct.pack("<d", secs))
        buf = bytearray(BUF)
        mv = memoryview(buf)
        total = 0
        while True:
            n = s.recv_into(mv)
            if n == 0:
                break
            total += n
        res[i] = total
        s.close()
    t0 = time.perf_counter()
    ths = [threading.Thread(target=w, args=(i,)) for i in range(streams)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    el = time.perf_counter() - t0
    return round(sum(res) * 8 / el / 1e9, 3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["server", "client"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7799)
    ap.add_argument("--streams", default="1,4,8")
    ap.add_argument("--secs", type=float, default=4)
    a = ap.parse_args()
    if a.mode == "server":
        server(a.port)
        return
    out = {"rtt": rtt(a.host, a.port)}
    for n in [int(x) for x in a.streams.split(",")]:
        out[f"download_gbps_{n}s"] = download(a.host, a.port, n, a.secs)
        out[f"upload_gbps_{n}s"] = upload(a.host, a.port, n, a.secs)
    import json
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
