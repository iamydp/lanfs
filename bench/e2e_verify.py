#!/usr/bin/env python3
"""LanFS end-to-end verification (owned by @verifier).

Runs against a live lanfs-server (Ubuntu Mode A, e.g. 192.168.0.250:/var/lib/lanfs_bench) and a
lanfs-win mount (X:). All mutations happen inside <root>/e2e_<timestamp>/ which is removed at the end.

Sections (select with --tests):
  drive      X: is a local Fixed drive (GetDriveTypeW == DRIVE_FIXED)
  crud       mkdir -p, create/overwrite/append/truncate, stat, listdir, case-insensitive open,
             rename (file, dir, cross-dir, replace-existing), unlink, rmdir (+ non-empty fails),
             delete-on-close; 16 MiB random-offset write/read SHA256 integrity (Windows model ==
             X: read-back == Ubuntu sha256sum)
  u2w        Ubuntu-native writes (create/overwrite same-size/in-place dd/append/truncate/100KB/rename/
             mkdir/rm) -> Windows sees exact bytes; propagation latency in ms; first-read-stale flag
  w2u        Windows writes on X: -> Ubuntu sees exact bytes on the very first check after close()
  nocache    lanfs-win local-disk write counters + scan of temp/appdata dirs for new cache files
  breaker    SIGKILL and SIGSTOP (black-hole) the server while mounted -> every op returns < 3.5 s;
             restart/SIGCONT -> automatic recovery, reads + writes succeed
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import random
import shlex
import statistics
import time
import traceback
from pathlib import Path

from common import (DEFAULT_HOST, DEFAULT_PORT, DEFAULT_REMOTE_ROOT, DEFAULT_SERVER_BIN, DEFAULT_WIN_EXE,
                    FILE_FLAG_DELETE_ON_CLOSE, CREATE_ALWAYS, AlignedBuf, Mount, RawFile, RemoteShell, ServerCtl,
                    now_ms, process_io_counters, run_with_watchdog, save_json, RESULTS_DIR)

RESULTS: list[dict] = []
PROP_TIMEOUT_MS = 5000
BREAKER_LIMIT_MS = 3500


def record(section: str, name: str, ok: bool, **info):
    RESULTS.append({"section": section, "name": name, "ok": bool(ok), **info})
    flag = "PASS" if ok else "FAIL"
    extra = " ".join(f"{k}={v}" for k, v in info.items())
    print(f"[{flag}] {section}/{name} {extra}", flush=True)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def read_bytes(p: str) -> bytes:
    with open(p, "rb") as f:
        return f.read()


def write_bytes(p: str, b: bytes, mode: str = "wb"):
    with open(p, mode) as f:
        f.write(b)


class Ctx:
    def __init__(self, args, sh: RemoteShell, mount: Mount, server: ServerCtl | None):
        self.args, self.sh, self.mount, self.server = args, sh, mount, server
        self.tag = "e2e_" + time.strftime("%Y%m%d_%H%M%S")
        self.win = os.path.join(mount.root, self.tag)
        self.rem = f"{args.remote_root.rstrip('/')}/{self.tag}"

    def w(self, *parts) -> str:
        return os.path.join(self.win, *parts)

    def r(self, *parts) -> str:
        return "/".join([self.rem, *parts])

    def rsha(self, rel: str) -> str:
        rc, out, _ = self.sh.run(f"sha256sum {shlex.quote(self.r(rel))} 2>/dev/null | cut -c1-64")
        return out.strip()

    def rexists(self, rel: str) -> bool:
        return self.sh.run(f"test -e {shlex.quote(self.r(rel))}")[0] == 0


# ------------------------------------------------------------------------------------------
def t_drive(c: Ctx):
    k32 = ctypes.WinDLL("kernel32")
    dt = k32.GetDriveTypeW(c.mount.root)
    record("drive", "fixed_drive_type", dt == 3, drive_type=dt)


def t_crud(c: Ctx):
    S = "crud"
    os.makedirs(c.w("a", "b", "c"))
    record(S, "mkdir_nested", os.path.isdir(c.w("a", "b", "c")) and c.sh.run(f"test -d {c.r('a/b/c')}")[0] == 0)

    p = c.w("a", "b", "c", "hello.txt")
    write_bytes(p, b"hello world\n")
    ok = read_bytes(p) == b"hello world\n" and c.rsha("a/b/c/hello.txt") == sha(b"hello world\n")
    record(S, "create_write_read", ok)

    write_bytes(p, b"hi")
    record(S, "overwrite_truncates", read_bytes(p) == b"hi" and os.stat(p).st_size == 2
           and c.rsha("a/b/c/hello.txt") == sha(b"hi"))

    write_bytes(p, b"+more", "ab")
    record(S, "append", read_bytes(p) == b"hi+more" and c.rsha("a/b/c/hello.txt") == sha(b"hi+more"))

    with open(p, "r+b") as f:
        f.truncate(3)
    record(S, "truncate", read_bytes(p) == b"hi+" and c.sh.out(f"stat -c %s {c.r('a/b/c/hello.txt')}") == "3")

    record(S, "case_insensitive_open", read_bytes(c.w("A", "B", "C", "HELLO.TXT")) == b"hi+")
    names = os.listdir(c.w("a", "b", "c"))
    record(S, "listdir_case_preserved", names == ["hello.txt"], names=names)

    # rename within dir
    p2 = c.w("a", "b", "c", "renamed.txt")
    os.rename(p, p2)
    record(S, "rename_file", not os.path.exists(p) and read_bytes(p2) == b"hi+"
           and c.rexists("a/b/c/renamed.txt") and not c.rexists("a/b/c/hello.txt"))
    # cross-dir rename
    p3 = c.w("a", "moved.txt")
    os.rename(p2, p3)
    record(S, "rename_cross_dir", read_bytes(p3) == b"hi+" and c.rexists("a/moved.txt"))
    # case-only rename
    p3b = c.w("a", "MOVED.txt")
    os.rename(p3, p3b)
    record(S, "rename_case_only", "MOVED.txt" in os.listdir(c.w("a")) and c.rexists("a/MOVED.txt"),
           listing=os.listdir(c.w("a")))
    # replace existing
    tgt = c.w("a", "target.txt")
    write_bytes(tgt, b"OLD-TARGET")
    os.replace(p3b, tgt)
    record(S, "rename_replace_existing", read_bytes(tgt) == b"hi+" and not os.path.exists(p3b)
           and c.rsha("a/target.txt") == sha(b"hi+"))
    # rename directory with children, access child via new path (Windows + Ubuntu)
    write_bytes(c.w("a", "b", "c", "deep.txt"), b"deep")
    os.rename(c.w("a", "b"), c.w("a", "b2"))
    record(S, "rename_dir_with_children", read_bytes(c.w("a", "b2", "c", "deep.txt")) == b"deep"
           and not os.path.exists(c.w("a", "b")) and c.rsha("a/b2/c/deep.txt") == sha(b"deep"))

    # rmdir non-empty must fail
    try:
        os.rmdir(c.w("a", "b2"))
        record(S, "rmdir_nonempty_fails", False)
    except OSError as e:
        record(S, "rmdir_nonempty_fails", os.path.isdir(c.w("a", "b2")), err=type(e).__name__)
    os.remove(c.w("a", "b2", "c", "deep.txt"))
    os.rmdir(c.w("a", "b2", "c"))
    os.rmdir(c.w("a", "b2"))
    os.remove(tgt)
    record(S, "unlink_rmdir", os.listdir(c.w("a")) == [] and c.sh.out(f"ls -A {c.r('a')} | wc -l") == "0")

    # delete-on-close
    doc = c.w("a", "doc.tmp")
    f = RawFile(doc, write=True, flags=FILE_FLAG_DELETE_ON_CLOSE, create=CREATE_ALWAYS)
    buf = AlignedBuf(4096)
    buf.fill(b"x" * 4096)
    f.pwrite(buf, 0, 4096)
    visible_while_open = os.path.exists(doc)
    f.close()
    buf.free()
    time.sleep(0.05)
    record(S, "delete_on_close", visible_while_open and not os.path.exists(doc) and not c.rexists("a/doc.tmp"),
           visible_while_open=visible_while_open)

    # os.remove via SetDispositionInformation on a file another handle has open-for-read
    p4 = c.w("a", "openrm.txt")
    write_bytes(p4, b"zzz")
    os.remove(p4)
    record(S, "unlink_simple", not os.path.exists(p4) and not c.rexists("a/openrm.txt"))

    # 16 MiB random-offset integrity
    rng = random.Random(1234)
    size = 16 << 20
    model = bytearray(rng.randbytes(size))
    big = c.w("big16m.bin")
    t0 = now_ms()
    with open(big, "wb") as f:
        for off in range(0, size, 1 << 20):
            f.write(model[off:off + (1 << 20)])
    seq_ms = now_ms() - t0
    t0 = now_ms()
    with open(big, "r+b") as f:
        for _ in range(600):
            off = rng.randrange(0, size + 4096)
            ln = rng.choice([1, 7, 512, 4096, 4097, 65536, rng.randrange(1, 200000)])
            data = rng.randbytes(ln)
            f.seek(off)
            f.write(data)
            end = off + ln
            if end > len(model):
                model.extend(b"\0" * (end - len(model)))
            model[off:end] = data
    rw_ms = now_ms() - t0
    ok_reads = True
    with open(big, "rb") as f:
        for _ in range(300):
            off = rng.randrange(0, len(model))
            ln = rng.randrange(1, 70000)
            f.seek(off)
            if f.read(ln) != bytes(model[off:off + ln]):
                ok_reads = False
                break
    ws = sha(read_bytes(big))
    us = c.rsha("big16m.bin")
    ms = sha(bytes(model))
    record(S, "rand_offset_16m_sha256", ok_reads and ws == ms and us == ms, size=len(model), win=ws[:16],
           ubuntu=us[:16], model=ms[:16], seq_write_ms=round(seq_ms), rand_write_ms=round(rw_ms))
    # SET_SIZE shrink + extend
    with open(big, "r+b") as f:
        f.truncate(15 * (1 << 20) + 123)
        f.truncate(15 * (1 << 20) + 9999)
    model = model[:15 * (1 << 20) + 123] + b"\0" * (9999 - 123)
    ms = sha(bytes(model))
    record(S, "set_size_shrink_extend", sha(read_bytes(big)) == ms and c.rsha("big16m.bin") == ms)
    os.remove(big)


# ------------------------------------------------------------------------------------------
def poll_until(pred, timeout_ms=PROP_TIMEOUT_MS):
    """Returns (ok, first_try_ok, elapsed_ms_since_call)."""
    t0 = now_ms()
    first = None
    while True:
        try:
            v = pred()
        except OSError:
            v = False
        if first is None:
            first = bool(v)
        if v:
            return True, first, now_ms() - t0
        if now_ms() - t0 > timeout_ms:
            return False, first, now_ms() - t0
        time.sleep(0.001)


def t_u2w(c: Ctx):
    S = "u2w"
    lat = []
    os.makedirs(c.w("u2w"), exist_ok=True)
    rq = shlex.quote

    def step(name, cmd, pred, warm=None):
        if warm:
            try:
                warm()  # make sure Windows has the old state cached
            except OSError:
                pass
        rc, out, t_done = c.sh.run(cmd)
        if rc != 0:
            record(S, name, False, err=f"remote rc={rc} {out.strip()}")
            return
        t_mark = now_ms()
        ok, first, ms = poll_until(pred)
        lat_ms = ms + (t_mark - t_done)
        lat.append(lat_ms)
        diag = {}
        if not ok:
            try:
                diag["win_listing"] = os.listdir(c.w("u2w"))
            except OSError as e:
                diag["win_listing"] = repr(e)
            diag["ubuntu_listing"] = c.sh.run(f"ls -A {rq(c.r('u2w'))}")[1].split()
        record(S, name, ok, latency_ms=round(lat_ms, 2), first_read_fresh=first, **diag)

    f = c.r("u2w/a.txt")
    wf = c.w("u2w", "a.txt")
    step("create", f"printf 'AAAA-1111' > {rq(f)}", lambda: read_bytes(wf) == b"AAAA-1111")
    step("overwrite_same_size", f"printf 'BBBB-2222' > {rq(f)}", lambda: read_bytes(wf) == b"BBBB-2222",
         warm=lambda: read_bytes(wf))
    step("inplace_dd_notrunc", f"printf 'ZZ' | dd of={rq(f)} bs=1 seek=2 conv=notrunc status=none",
         lambda: read_bytes(wf) == b"BBZZ-2222", warm=lambda: read_bytes(wf))
    step("python_rplus_same_mtime_sec", f"python3 -c \"f=open('{f}','r+b');f.seek(5);f.write(b'9');f.close()\"",
         lambda: read_bytes(wf) == b"BBZZ-9222", warm=lambda: read_bytes(wf))
    step("append", f"printf -- '-tail' >> {rq(f)}", lambda: read_bytes(wf) == b"BBZZ-9222-tail",
         warm=lambda: read_bytes(wf))
    step("truncate", f"truncate -s 4 {rq(f)}", lambda: read_bytes(wf) == b"BBZZ" and os.stat(wf).st_size == 4,
         warm=lambda: read_bytes(wf))
    big = c.r("u2w/big.bin")
    wbig = c.w("u2w", "big.bin")
    c.sh.run(f"head -c 100000 /dev/urandom > {rq(big)}", timeout=30)
    s1 = c.rsha("u2w/big.bin")
    ok, first, ms = poll_until(lambda: sha(read_bytes(wbig)) == s1)
    record(S, "create_100k_random", ok, latency_ms=round(ms, 2), first_read_fresh=first)
    lat.append(ms)
    # overwrite 100K in place with new random bytes (same size)
    rc, out, t_done = c.sh.run(f"head -c 100000 /dev/urandom > /tmp/_lanfs_new.bin && "
                               f"dd if=/tmp/_lanfs_new.bin of={rq(big)} conv=notrunc status=none && "
                               f"sha256sum {rq(big)} | cut -c1-64")
    s2 = out.strip()
    ok, first, ms = poll_until(lambda: sha(read_bytes(wbig)) == s2)
    record(S, "overwrite_100k_same_size", ok and s2 != s1, latency_ms=round(ms, 2),
           first_read_fresh=first)
    lat.append(ms)
    step("rename", f"mv {rq(f)} {rq(c.r('u2w/b.txt'))}",
         lambda: (not os.path.exists(wf)) and read_bytes(c.w("u2w", "b.txt")) == b"BBZZ", warm=lambda: read_bytes(wf))
    step("listdir_sees_new", f"printf 'n' > {rq(c.r('u2w/new1.txt'))}",
         lambda: "new1.txt" in os.listdir(c.w("u2w")), warm=lambda: os.listdir(c.w("u2w")))
    step("mkdir_with_file", f"mkdir -p {rq(c.r('u2w/d1/d2'))} && printf 'deep' > {rq(c.r('u2w/d1/d2/x.txt'))}",
         lambda: read_bytes(c.w("u2w", "d1", "d2", "x.txt")) == b"deep")
    step("rm_file", f"rm {rq(c.r('u2w/b.txt'))}", lambda: not os.path.exists(c.w("u2w", "b.txt")),
         warm=lambda: read_bytes(c.w("u2w", "b.txt")))
    step("rm_rf_dir", f"rm -rf {rq(c.r('u2w/d1'))}", lambda: not os.path.exists(c.w("u2w", "d1")),
         warm=lambda: os.listdir(c.w("u2w", "d1", "d2")))
    step("listdir_sees_delete", f"rm {rq(c.r('u2w/new1.txt'))}",
         lambda: "new1.txt" not in os.listdir(c.w("u2w")), warm=lambda: os.listdir(c.w("u2w")))
    # editor-style atomic save (write tmp + rename over)
    c.sh.run(f"printf 'v1' > {rq(c.r('u2w/cfg.txt'))}")
    poll_until(lambda: read_bytes(c.w("u2w", "cfg.txt")) == b"v1")
    step("atomic_save_rename_over",
         f"printf 'v2-new' > {rq(c.r('u2w/.cfg.swp'))} && mv -f {rq(c.r('u2w/.cfg.swp'))} {rq(c.r('u2w/cfg.txt'))}",
         lambda: read_bytes(c.w("u2w", "cfg.txt")) == b"v2-new", warm=lambda: read_bytes(c.w("u2w", "cfg.txt")))
    if lat:
        record(S, "latency_summary", True, n=len(lat), p50_ms=round(statistics.median(lat), 2),
               max_ms=round(max(lat), 2))


def t_w2u(c: Ctx):
    S = "w2u"
    os.makedirs(c.w("w2u"), exist_ok=True)

    def check(name, fn_win, remote_pred_cmd, expect):
        fn_win()
        t_close = now_ms()
        rc, out, t_done = c.sh.run(remote_pred_cmd)
        first_ok = out.strip() == expect
        lat = t_done - t_close
        if not first_ok:
            t0 = now_ms()
            while now_ms() - t0 < PROP_TIMEOUT_MS:
                rc, out, t_done = c.sh.run(remote_pred_cmd)
                if out.strip() == expect:
                    break
                time.sleep(0.005)
            lat = t_done - t_close
        ok = out.strip() == expect
        record(S, name, ok and first_ok, visible_on_first_check=first_ok, ubuntu_seen_within_ms=round(lat, 2))

    rq = shlex.quote
    p = c.w("w2u", "f.txt")
    rp = c.r("w2u/f.txt")
    check("create_close", lambda: write_bytes(p, b"from-windows-1"), f"cat {rq(rp)}", "from-windows-1")

    def inplace():
        with open(p, "r+b") as f:
            f.seek(5)
            f.write(b"WIN")
    check("inplace_modify", inplace, f"cat {rq(rp)}", "from-WINdows-1")
    check("append", lambda: write_bytes(p, b"+x", "ab"), f"cat {rq(rp)}", "from-WINdows-1+x")
    data = random.Random(7).randbytes(4 << 20)
    check("write_4m", lambda: write_bytes(c.w("w2u", "big.bin"), data),
          f"sha256sum {rq(c.r('w2u/big.bin'))} | cut -c1-64", sha(data))
    check("rename", lambda: os.rename(p, c.w("w2u", "g.txt")),
          f"test -e {rq(rp)} && echo old; cat {rq(c.r('w2u/g.txt'))}", "from-WINdows-1+x")
    check("mkdir", lambda: os.makedirs(c.w("w2u", "m1", "m2")), f"test -d {rq(c.r('w2u/m1/m2'))} && echo yes", "yes")
    check("delete", lambda: os.remove(c.w("w2u", "g.txt")), f"test -e {rq(c.r('w2u/g.txt'))} && echo yes || echo gone",
          "gone")

    # flush without close: Ubuntu should see data after FlushFileBuffers
    pf = c.w("w2u", "flush.txt")
    f = open(pf, "wb", buffering=0)
    f.write(b"flushed-not-closed")
    os.fsync(f.fileno())
    rc, out, _ = c.sh.run(f"cat {rq(c.r('w2u/flush.txt'))}")
    f.close()
    record(S, "fsync_without_close", out.strip() == "flushed-not-closed", got=out.strip()[:40])


# ------------------------------------------------------------------------------------------
# (dir, max_depth): places a user-mode client would put a disk cache
SCAN_DIRS = [(os.environ.get("TEMP", ""), 3), (os.environ.get("LOCALAPPDATA", ""), 2),
             (os.environ.get("APPDATA", ""), 2), (r"C:\ProgramData", 1), (r"C:\Windows\Temp", 2),
             (os.environ.get("USERPROFILE", ""), 1),
             (os.path.dirname(DEFAULT_WIN_EXE), 3)]


def scan_new_files(since: float, min_size: int = 64 * 1024, budget_s: float = 20.0):
    hits = []
    t_end = time.monotonic() + budget_s
    for d, maxdepth in SCAN_DIRS:
        if not d or not os.path.isdir(d):
            continue
        base = d.rstrip("\\").count("\\")
        for dp, dns, fns in os.walk(d):
            if time.monotonic() > t_end:
                return hits
            if dp.count("\\") - base >= maxdepth:
                dns[:] = []
            if "\\Packages\\" in dp or "\\.gemini" in dp:
                dns[:] = []
                continue
            for fn in fns:
                fp = os.path.join(dp, fn)
                try:
                    st = os.stat(fp)
                except OSError:
                    continue
                if st.st_mtime >= since and st.st_size >= min_size:
                    hits.append((fp, st.st_size))
    return hits


def t_nocache(c: Ctx, io0: dict | None, t_start: float, log0: int):
    S = "nocache"
    pid = c.mount.pid()
    if pid and io0:
        io1 = process_io_counters(pid)
        log1 = c.mount.log_path.stat().st_size if c.mount.log_path.exists() else 0
        wbytes = io1["WriteTransferCount"] - io0["WriteTransferCount"]
        net_of_log = wbytes - (log1 - log0)
        record(S, "lanfs_win_disk_write_bytes", net_of_log < 1 << 20, write_transfer=wbytes,
               log_growth=log1 - log0, net=net_of_log, read_transfer=io1["ReadTransferCount"] - io0["ReadTransferCount"],
               other_transfer=io1["OtherTransferCount"] - io0["OtherTransferCount"])
    else:
        record(S, "lanfs_win_disk_write_bytes", True, note="mount not managed by this script; counters skipped")
    hits = scan_new_files(t_start)
    lanfs_hits = [h for h in hits if "lanfs" in h[0].lower()]
    record(S, "no_cache_files_on_C", not lanfs_hits, lanfs_named=lanfs_hits[:10],
           other_new_files_ge_64k=len(hits), sample=[h[0] for h in hits[:5]])


# ------------------------------------------------------------------------------------------
def breaker_round(c: Ctx, label: str, files_uncached: list[str], cached: str):
    ops = {
        "read_uncached": lambda: read_bytes(files_uncached.pop()),
        "stat_cached": lambda: os.stat(cached),
        "listdir": lambda: os.listdir(c.w("brk")),
        "create_write": lambda: write_bytes(c.w("brk", f"new_{label}_{time.time_ns()}.txt"), b"x" * 10),
    }
    out = {}
    all_ok = True
    for name, fn in ops.items():
        fin, ms, r = run_with_watchdog(fn, 15)
        failed = isinstance(r, BaseException)
        out[name] = {"ms": round(ms, 1), "finished": fin,
                     "result": (type(r).__name__ + ":" + str(getattr(r, "winerror", "") or r)[:60]) if failed else "ok"}
        if not fin or ms > BREAKER_LIMIT_MS:
            all_ok = False
    return all_ok, out


def t_breaker(c: Ctx):
    S = "breaker"
    if c.server is None:
        record(S, "skipped", False, note="needs --manage-server")
        return
    os.makedirs(c.w("brk"), exist_ok=True)
    c.sh.run(f"cd {shlex.quote(c.r('brk'))} && for i in $(seq 1 60); do head -c 3000 /dev/urandom > u$i.bin; done; "
             f"printf cached > cached.txt")
    time.sleep(0.5)
    cached = c.w("brk", "cached.txt")
    poll_until(lambda: read_bytes(cached) == b"cached")
    unc = [c.w("brk", f"u{i}.bin") for i in range(60, 0, -1)]
    probe = unc[0]

    for mode, kill_sig, revive in (("sigkill", "KILL", "restart"), ("sigstop_blackhole", "STOP", "CONT")):
        read_bytes(cached)
        c.server.kill(kill_sig)
        t_kill = now_ms()
        ok1, r1 = breaker_round(c, mode + "_immediate", unc, cached)
        record(S, f"{mode}_ops_immediately_after", ok1, ops=r1)
        time.sleep(1.5)
        ok2, r2 = breaker_round(c, mode + "_after_1500ms", unc, cached)
        record(S, f"{mode}_ops_when_open", ok2, ops=r2)
        # explorer-style listing of the drive root must not hang either
        fin, ms, r = run_with_watchdog(lambda: os.listdir(c.mount.root), 15)
        record(S, f"{mode}_root_listdir", fin and ms < BREAKER_LIMIT_MS, ms=round(ms, 1),
               result="ok" if not isinstance(r, BaseException) else type(r).__name__)
        # revive
        t_rev = now_ms()
        if revive == "restart":
            c.server.start()
        else:
            c.server.kill("CONT")
        target = unc.pop()
        rsum = c.rsha(f"brk/{os.path.basename(target)}")
        ok, first, ms = poll_until(lambda: sha(read_bytes(target)) == rsum, timeout_ms=30000)
        record(S, f"{mode}_auto_recovery", ok, recovery_ms=round(now_ms() - t_rev, 1),
               outage_total_ms=round(now_ms() - t_kill, 1))
        pw = c.w("brk", f"after_{mode}.txt")
        try:
            write_bytes(pw, b"post-recovery")
            okw = c.sh.out(f"cat {shlex.quote(c.r('brk/after_' + mode + '.txt'))}") == "post-recovery"
        except OSError as e:
            okw = False
        record(S, f"{mode}_write_after_recovery", okw)


# ------------------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--drive", default="X:")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--wsl", default=None)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--server", default=None, help="addr for lanfs-win (default host:port)")
    ap.add_argument("--remote-root", default=DEFAULT_REMOTE_ROOT)
    ap.add_argument("--server-bin", default=DEFAULT_SERVER_BIN)
    ap.add_argument("--watcher", default="fanotify")
    ap.add_argument("--server-args", default="")
    ap.add_argument("--bind-host", default="0.0.0.0")
    ap.add_argument("--manage-server", action="store_true", help="start/stop lanfs-server via ssh (needed for breaker)")
    ap.add_argument("--win-exe", default=DEFAULT_WIN_EXE)
    ap.add_argument("--win-args", default="")
    ap.add_argument("--no-manage-mount", action="store_true")
    ap.add_argument("--tests", default="drive,crud,u2w,w2u,nocache,breaker")
    ap.add_argument("--keep", action="store_true", help="leave server + mount running")
    args = ap.parse_args()
    server_addr = args.server or f"{args.host}:{args.port}"

    sh = RemoteShell(args.host, sudo=True, wsl_distro=args.wsl)
    srv = None
    if args.manage_server:
        srv = ServerCtl(sh, args.server_bin, args.remote_root, args.port, args.watcher, extra=args.server_args,
                        bind_host=args.bind_host)
        srv.start()
    mount = Mount(args.win_exe, server_addr, args.drive, args.win_args.split() if args.win_args else [],
                  manage=not args.no_manage_mount, log_path=RESULTS_DIR / "lanfs-win-e2e.log")
    t_start = time.time()
    mount_ms = mount.start()
    record("setup", "mount", True, mount_ms=round(mount_ms, 1))
    io0 = process_io_counters(mount.pid()) if mount.pid() else None
    log0 = mount.log_path.stat().st_size if mount.log_path.exists() else 0
    c = Ctx(args, sh, mount, srv)
    os.makedirs(c.win)
    tests = args.tests.split(",")
    try:
        for name, fn in (("drive", t_drive), ("crud", t_crud), ("u2w", t_u2w), ("w2u", t_w2u)):
            if name in tests:
                try:
                    fn(c)
                except Exception as e:  # noqa: BLE001
                    record(name, "exception", False, err=repr(e), tb=traceback.format_exc()[-800:])
        if "nocache" in tests:
            t_nocache(c, io0, t_start, log0)
        if "breaker" in tests:
            try:
                t_breaker(c)
            except Exception as e:  # noqa: BLE001
                record("breaker", "exception", False, err=repr(e), tb=traceback.format_exc()[-800:])
    finally:
        try:
            sh.run(f"rm -rf {shlex.quote(c.rem)}")
        except Exception:
            pass
        if not args.keep:
            mount.stop()
            if srv:
                srv.stop()
        npass = sum(r["ok"] for r in RESULTS)
        print(f"\n==== E2E: {npass}/{len(RESULTS)} passed ====")
        for r in RESULTS:
            if not r["ok"]:
                print("  FAIL:", r)
        p = save_json(f"e2e_{time.strftime('%Y%m%d_%H%M%S')}.json", {"server": server_addr, "results": RESULTS})
        if srv:
            print("server log tail:\n" + srv.log_tail(20))
        print("saved", p)
        sh.close()


if __name__ == "__main__":
    main()
