#!/usr/bin/env python3
"""LanFS benchmark suite - apples-to-apples with smb_rclone_benchmark_report.md.

Targets are given as KIND=PATH, e.g.
    --target lanfs=X:\\  --target smb=Y:\\SMB\\bench_set  --target iscsi=I:\\
Every target root must contain the identical dataset (ag_files/ + io_tiers/ + manifest.json,
733 files, 27,740,460 bytes; reference hashes in dataset_manifest.json).

Tests (same tiers / concurrency as the report):
  walk      : os.walk + os.stat over the 733 dataset files (cold & warm)
  tiers     : tier_s_2k w1/w20, tier_py_4k w1/w20, tier_m_32k w1/w16, tier_l_256k w8, tier_xl_1m w4
              file list comes from the manifest (NO directory listing before the timer);
              every byte read is SHA256-verified after the timer.
  rand4k    : unbuffered (FILE_FLAG_NO_BUFFERING) random 4 KiB reads, QD1 & QD16 (64 MiB file)
  seqwrite  : 32 MiB sequential write + fsync
  randwrite : random 4 KiB writes, FILE_FLAG_WRITE_THROUGH|NO_BUFFERING QD1 & QD16, and write+Flush QD1

COLD = fresh lanfs-win mount (empty RAM cache) + `echo 3 > drop_caches` on the server.
        SMB cold = server drop_caches + settle (SMB client cache lifetimes) .
        Every timed phase records the server NIC tx_bytes delta to prove reads really hit the wire.
WARM = immediate re-run (median of --warm-reps).

Nothing in the dataset is ever modified. Temp files live in <root>\\_lanfs_bench_tmp and are removed.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import random
import shutil
import statistics
import sys
import threading
import time
from pathlib import Path

from common import (AlignedBuf, FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, CREATE_ALWAYS, OPEN_EXISTING,
                    DEFAULT_HOST, DEFAULT_NIC, DEFAULT_PORT, DEFAULT_WIN_EXE, Mount, RawFile, RemoteShell,
                    block_pattern, load_manifest, now_ms, remote_drop_caches, remote_tx_bytes, save_json, RESULTS_DIR,
                    ServerCtl, DEFAULT_SERVER_BIN, DEFAULT_REMOTE_ROOT)

TIERS = [  # (label, dir, workers) - identical rows to report section 4.2
    ("2 KB .txt w=1", "io_tiers/tier_s_2k", 1),
    ("2 KB .txt w=20", "io_tiers/tier_s_2k", 20),
    ("4 KB .py w=1", "io_tiers/tier_py_4k", 1),
    ("4 KB .py w=20", "io_tiers/tier_py_4k", 20),
    ("32 KB .txt w=1", "io_tiers/tier_m_32k", 1),
    ("32 KB .txt w=16", "io_tiers/tier_m_32k", 16),
    ("256 KB .txt w=8", "io_tiers/tier_l_256k", 8),
    ("1 MB .txt w=4", "io_tiers/tier_xl_1m", 4),
]
TMPDIR = "_lanfs_bench_tmp"
_FILLER_CACHE: dict[int, bytes] = {}


def fast_block(idx: int, salt: int = 0) -> bytes:
    """4 KiB block: 8-byte LE header (idx | salt<<48) + one of 256 seeded RANDOM fillers. Consecutive blocks use
    distinct fillers (31 is coprime to 256), so the data is incompressible within any LZ4 64 KiB window."""
    key = (idx * 31 + salt) & 0xFF
    f = _FILLER_CACHE.get(key)
    if f is None:
        f = random.Random(0xF111 + key).randbytes(4088)
        _FILLER_CACHE[key] = f
    return (idx | (salt << 48)).to_bytes(8, "little") + f


class Target:
    def __init__(self, kind: str, root: str, args, sh: RemoteShell | None):
        self.kind, self.root, self.args, self.sh = kind, root.rstrip("\\") + "\\", args, sh
        self.base_root = self.root
        self.cold_copies: list[str] = []
        self.mount: Mount | None = None
        self.mount_ms: list[float] = []
        if kind == "lanfs":
            extra = args.win_args.split() if args.win_args else []
            self.mount = Mount(exe=args.win_exe, server=args.server, drive=self.root[:2], extra=extra,
                               manage=not args.no_manage_mount)

    def p(self, rel: str) -> str:
        return os.path.join(self.root, rel.replace("/", "\\"))

    # ---- cold preparation -------------------------------------------------------------
    def make_cold(self) -> str:
        if self.kind == "lanfs":
            if self.mount and self.mount.manage:
                self.mount.stop()
                if self.sh and not self.args.no_drop_caches:
                    remote_drop_caches(self.sh)
                self.mount_ms.append(self.mount.start())
                return "fresh mount + server drop_caches" if not self.args.no_drop_caches else "fresh mount (server page cache kept)"
            if self.sh:
                remote_drop_caches(self.sh)
            return "server drop_caches only (mount not managed!)"
        if self.kind == "smb":
            if self.sh and self.args.smb_remote_root:
                # Windows SMB client caches data under leases that local Linux edits don't break, so the only
                # non-disruptive way to get a genuinely cold client is a path Windows has never opened:
                # a fresh Btrfs reflink copy of the dataset (same extents, then drop_caches => SSD reads).
                n = len(self.cold_copies)
                src = self.args.smb_remote_root.rstrip("/")
                dst = f"{src}_cold{n}_{os.getpid()}"
                self.sh.run(f"rm -rf {dst} && cp -a --reflink=auto {src} {dst}", check=True, timeout=120)
                self.cold_copies.append(dst)
                self.root = self.base_root.rstrip("\\") + f"_cold{n}_{os.getpid()}\\"
                remote_drop_caches(self.sh)
                time.sleep(1.0)
                return "fresh never-opened reflink copy + server drop_caches"
            if self.sh:
                remote_drop_caches(self.sh)
            time.sleep(self.args.smb_settle)
            return f"server drop_caches + {self.args.smb_settle}s settle"
        if self.kind == "iscsi" and self.sh:
            # cannot purge the Windows NTFS cache without offlining I: (forbidden); server-side drop_caches is
            # harmless and makes unbuffered rand4k apples-to-apples (LIO fileio reads hit the SSD, not page cache)
            remote_drop_caches(self.sh)
            return "server drop_caches only (Windows cache NOT purged; unbuffered tests are still cold)"
        return "none (cannot purge without offlining volume)"

    def cleanup(self):
        for d in self.cold_copies:
            try:
                self.sh.run(f"rm -rf {d}", timeout=120)
            except Exception:
                pass
        self.cold_copies = []
        self.root = self.base_root

    def tx(self) -> int | None:
        if self.sh is None or self.kind not in ("lanfs", "smb", "iscsi"):
            return None
        try:
            return remote_tx_bytes(self.sh, self.args.nic)
        except Exception:
            return None


def timed(t: Target, fn):
    tx0 = t.tx()
    t0 = now_ms()
    r = fn()
    ms = now_ms() - t0
    tx1 = t.tx()
    return ms, (tx1 - tx0) if (tx0 is not None and tx1 is not None) else None, r


# ---- workloads ---------------------------------------------------------------------------
def walk_stat(root: str) -> int:
    n = 0
    for top in ("ag_files", "io_tiers"):
        for dp, dns, fns in os.walk(os.path.join(root, top)):
            for fn in fns:
                os.stat(os.path.join(dp, fn))
                n += 1
    os.stat(os.path.join(root, "manifest.json"))
    return n + 1


def read_files(paths: list[str], workers: int) -> list[bytes]:
    out: list[bytes | None] = [None] * len(paths)
    if workers <= 1:
        for i, p in enumerate(paths):
            with open(p, "rb", buffering=0) as f:
                out[i] = f.read()
        return out  # type: ignore[return-value]
    lock = threading.Lock()
    nxt = [0]
    errs: list[BaseException] = []

    def worker():
        while True:
            with lock:
                i = nxt[0]
                nxt[0] += 1
            if i >= len(paths):
                return
            try:
                with open(paths[i], "rb", buffering=0) as f:
                    out[i] = f.read()
            except BaseException as e:  # noqa: BLE001
                errs.append(e)
                return
    ths = [threading.Thread(target=worker) for _ in range(workers)]
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    if errs:
        raise errs[0]
    return out  # type: ignore[return-value]


def verify(datas: list[bytes], ents: list[dict]) -> int:
    bad = 0
    for d, e in zip(datas, ents):
        if d is None or len(d) != e["size"] or hashlib.sha256(d).hexdigest() != e["sha256"]:
            bad += 1
    return bad


def fmt_rate(ms: float, n: int, nbytes: int) -> dict:
    s = ms / 1000.0
    return {"ms": round(ms, 2), "ms_per_file": round(ms / n, 3), "files_per_s": round(n / s, 1),
            "mbps": round(nbytes * 8 / s / 1e6, 1), "MBps": round(nbytes / s / 1e6, 2)}


# ---- raw I/O workloads -----------------------------------------------------------------
RAND_FILE_MB = 64


def ensure_tmp(t: Target) -> str:
    d = t.p(TMPDIR)
    os.makedirs(d, exist_ok=True)
    return d


def create_pattern_file(path: str, mb: int):
    nblk = mb * 256
    with open(path, "wb") as f:
        chunk = []
        for i in range(nblk):
            chunk.append(fast_block(i))
            if len(chunk) == 256:
                f.write(b"".join(chunk))
                chunk = []
        if chunk:
            f.write(b"".join(chunk))
        f.flush()
        os.fsync(f.fileno())


def rand_read(path: str, qd: int, ops_per_thread: int, nblk: int, seed: int = 1) -> dict:
    errs, lat_all = [], []
    bad = [0]

    def worker(k):
        rng = random.Random(seed * 1000 + k)
        buf = AlignedBuf(4096)
        lats = []
        try:
            with RawFile(path, flags=FILE_FLAG_NO_BUFFERING) as f:
                for _ in range(ops_per_thread):
                    b = rng.randrange(nblk)
                    t0 = time.perf_counter()
                    n = f.pread(buf, b * 4096, 4096)
                    lats.append(time.perf_counter() - t0)
                    hdr = buf.bytes(8)
                    if n != 4096 or int.from_bytes(hdr, "little") & ((1 << 48) - 1) != b:
                        bad[0] += 1
        except BaseException as e:  # noqa: BLE001
            errs.append(e)
        finally:
            buf.free()
        lat_all.extend(lats)
    ths = [threading.Thread(target=worker, args=(k,)) for k in range(qd)]
    t0 = now_ms()
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    ms = now_ms() - t0
    if errs:
        raise errs[0]
    ops = qd * ops_per_thread
    lat_all.sort()
    return {"qd": qd, "ops": ops, "ms": round(ms, 1), "iops": round(ops / (ms / 1000), 0),
            "ms_per_op": round(ms / ops, 4), "lat_p50_ms": round(lat_all[len(lat_all) // 2] * 1000, 3),
            "lat_p99_ms": round(lat_all[int(len(lat_all) * 0.99)] * 1000, 3), "bad_blocks": bad[0]}


def rand_write(path: str, qd: int, ops_per_thread: int, nblk: int, mode: str, salt: int) -> dict:
    errs = []
    written: dict[int, int] = {}
    wl = threading.Lock()

    def worker(k):
        rng = random.Random(salt * 7919 + k)
        buf = AlignedBuf(4096)
        try:
            flags = (FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING) if mode == "writethrough" else 0
            with RawFile(path, write=True, flags=flags) as f:
                for _ in range(ops_per_thread):
                    # partition blocks by thread so verification is deterministic
                    b = rng.randrange(nblk // qd) * qd + k
                    buf.fill(fast_block(b, salt))
                    if f.pwrite(buf, b * 4096, 4096) != 4096:
                        raise IOError("short write")
                    if mode == "flush":
                        f.flush()
                    with wl:
                        written[b] = salt
        except BaseException as e:  # noqa: BLE001
            errs.append(e)
        finally:
            buf.free()
    ths = [threading.Thread(target=worker, args=(k,)) for k in range(qd)]
    t0 = now_ms()
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    ms = now_ms() - t0
    if errs:
        raise errs[0]
    ops = qd * ops_per_thread
    # verify a sample of written blocks via an unbuffered read
    bad = 0
    buf = AlignedBuf(4096)
    try:
        with RawFile(path, flags=FILE_FLAG_NO_BUFFERING) as f:
            for b in list(written)[:256]:
                f.pread(buf, b * 4096, 4096)
                if buf.bytes() != fast_block(b, salt):
                    bad += 1
    finally:
        buf.free()
    return {"mode": mode, "qd": qd, "ops": ops, "ms": round(ms, 1), "iops": round(ops / (ms / 1000), 0),
            "ms_per_op": round(ms / ops, 4), "verify_bad": bad}


def rand_write_multi(tmpdir: str, qd: int, ops_per_thread: int, salt: int, file_mb: int = 4) -> dict:
    """QD threads, each WRITE_THROUGH|NO_BUFFERING 4K random writes into ITS OWN file (WinFsp serializes
    non-cached writes per file in the kernel, so this shows the multi-file scaling ceiling)."""
    nblk = file_mb * 256
    paths = [os.path.join(tmpdir, f"mw_{k}.bin") for k in range(qd)]
    for p in paths:
        create_pattern_file(p, file_mb)
    errs = []

    def worker(k):
        rng = random.Random(salt * 31 + k)
        buf = AlignedBuf(4096)
        try:
            with RawFile(paths[k], write=True, flags=FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING) as f:
                for _ in range(ops_per_thread):
                    b = rng.randrange(nblk)
                    buf.fill(fast_block(b, salt))
                    if f.pwrite(buf, b * 4096, 4096) != 4096:
                        raise IOError("short write")
        except BaseException as e:  # noqa: BLE001
            errs.append(e)
        finally:
            buf.free()
    ths = [threading.Thread(target=worker, args=(k,)) for k in range(qd)]
    t0 = now_ms()
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    ms = now_ms() - t0
    for p in paths:
        os.remove(p)
    if errs:
        raise errs[0]
    ops = qd * ops_per_thread
    return {"mode": "writethrough_multifile", "qd": qd, "ops": ops, "ms": round(ms, 1),
            "iops": round(ops / (ms / 1000), 0), "ms_per_op": round(ms / ops, 4), "verify_bad": 0}


def seq_write(path: str, mb: int = 32) -> dict:
    chunk = os.urandom(1 << 20)
    t0 = now_ms()
    with open(path, "wb", buffering=0) as f:
        for _ in range(mb):
            f.write(chunk)
        os.fsync(f.fileno())
    ms = now_ms() - t0
    return {"mb": mb, "ms": round(ms, 1), "MBps": round(mb * 1.048576 / (ms / 1000), 2),
            "mbps": round(mb * 1.048576 * 8 / (ms / 1000), 1)}


# ---- main --------------------------------------------------------------------------------
def bench_target(t: Target, args, manifest: list[dict]) -> dict:
    res: dict = {"kind": t.kind, "root": t.root, "tests": {}}
    tests = set(args.tests.split(","))
    if t.mount and t.mount.manage and not t.mount.mounted():
        t.mount_ms.append(t.mount.start())

    payload_all = sum(e["size"] for e in manifest)
    if "walk" in tests:
        cold_how = t.make_cold() if not args.warm_only else "skipped"
        out = {"cold_prep": cold_how}
        if not args.warm_only:
            ms, tx, n = timed(t, lambda: walk_stat(t.root))
            out["cold"] = {"ms": round(ms, 2), "files": n, "ms_per_file": round(ms / n, 4), "tx_bytes": tx}
        warms = []
        for _ in range(args.warm_reps):
            ms, tx, n = timed(t, lambda: walk_stat(t.root))
            warms.append((ms, tx, n))
        ms, tx, n = sorted(warms)[len(warms) // 2]
        out["warm"] = {"ms": round(ms, 2), "files": n, "ms_per_file": round(ms / n, 4), "tx_bytes": tx}
        res["tests"]["walk"] = out
        print(f"  [{t.kind}] walk: {out}", flush=True)

    if "tiers" in tests:
        res["tests"]["tiers"] = {}
        for ds in args.dataset.split(","):
          for label0, d0, w in TIERS:
            d = d0 if ds == "orig" else d0.replace("io_tiers/", "io_tiers_rnd/")
            label = label0 if ds == "orig" else label0 + " [rnd]"
            if not os.path.isdir(t.p(d)):
                print(f"  [{t.kind}] {label}: skipped ({d} not present on this target)", flush=True)
                continue
            ents = [e for e in manifest if e["rel"].startswith(d + "/")]
            paths = [t.p(e["rel"]) for e in ents]
            nbytes = sum(e["size"] for e in ents)
            row = {"files": len(ents), "bytes": nbytes, "workers": w}
            if not args.warm_only:
                row["cold_prep"] = t.make_cold()
                ms, tx, datas = timed(t, lambda: read_files(paths, w))
                row["cold"] = fmt_rate(ms, len(ents), nbytes) | {"tx_bytes": tx, "bad": verify(datas, ents)}
            warms = []
            for _ in range(args.warm_reps):
                ms, tx, datas = timed(t, lambda: read_files(paths, w))
                warms.append((ms, tx, verify(datas, ents)))
            ms, tx, bad = sorted(warms)[len(warms) // 2]
            row["warm"] = fmt_rate(ms, len(ents), nbytes) | {"tx_bytes": tx, "bad": bad}
            res["tests"]["tiers"][label] = row
            print(f"  [{t.kind}] {label}: cold={row.get('cold')} warm={row['warm']}", flush=True)

    raw_tests = tests & {"rand4k", "seqwrite", "randwrite"}
    if raw_tests:
        tmp = ensure_tmp(t)
        try:
            if "seqwrite" in tests:
                p = os.path.join(tmp, "seq32m.bin")
                ms, tx, r = timed(t, lambda: seq_write(p, 32))
                r["tx_bytes"] = tx
                res["tests"]["seqwrite"] = r
                os.remove(p)
                print(f"  [{t.kind}] seqwrite: {r}", flush=True)
            rp = os.path.join(tmp, f"rand{RAND_FILE_MB}m.bin")
            nblk = RAND_FILE_MB * 256
            if "rand4k" in tests or "randwrite" in tests:
                create_pattern_file(rp, RAND_FILE_MB)
            if "rand4k" in tests:
                out = {"cold_prep": t.make_cold()}
                for qd, opt in ((1, args.rand_ops), (16, max(args.rand_ops // 8, 64))):
                    ms, tx, r = timed(t, lambda: rand_read(rp, qd, opt, nblk))
                    r["tx_bytes"] = tx
                    out[f"qd{qd}"] = r
                    print(f"  [{t.kind}] rand4k read QD{qd}: {r}", flush=True)
                res["tests"]["rand4k"] = out
            if "randwrite" in tests:
                out = {}
                for name, mode, qd, opt, salt in (("wt_qd1", "writethrough", 1, args.rand_ops // 2, 11),
                                                  ("wt_qd16", "writethrough", 16, max(args.rand_ops // 16, 32), 12),
                                                  ("flush_qd1", "flush", 1, args.rand_ops // 4, 13)):
                    ms, tx, r = timed(t, lambda: rand_write(rp, qd, opt, nblk, mode, salt))
                    out[name] = r
                    print(f"  [{t.kind}] randwrite {name}: {r}", flush=True)
                res["tests"]["randwrite"] = out
                r = rand_write_multi(tmp, 16, max(args.rand_ops // 16, 32), 14)
                out["wt_qd16_multifile"] = r
                print(f"  [{t.kind}] randwrite wt_qd16_multifile: {r}", flush=True)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    res["mount_ms"] = [round(x, 1) for x in t.mount_ms]
    return res


def md_tables(all_res: dict) -> str:
    kinds = list(all_res)
    L = []
    hdr = "| Test | " + " | ".join(f"{k} cold | {k} warm" for k in kinds) + " |"
    sep = "| :--- |" + " :---: | :---: |" * len(kinds)
    L += ["### Walk+Stat", hdr, sep]
    row = "| Walk+Stat (733 files) |"
    for k in kinds:
        w = all_res[k]["tests"].get("walk", {})
        c, h = w.get("cold"), w.get("warm")
        row += f" {c['ms']} ms ({c['ms_per_file']} ms/f, tx {c['tx_bytes']}) |" if c else " - |"
        row += f" {h['ms']} ms ({h['ms_per_file']} ms/f) |" if h else " - |"
    L.append(row)
    L += ["", "### File tiers", hdr, sep]
    labels = []
    for k in kinds:
        for lb in all_res[k]["tests"].get("tiers", {}):
            if lb not in labels:
                labels.append(lb)
    for label in labels:
        row = f"| {label} |"
        for k in kinds:
            r = all_res[k]["tests"].get("tiers", {}).get(label, {})
            for ph in ("cold", "warm"):
                x = r.get(ph)
                if x:
                    row += f" {x['ms_per_file']} ms/f ({x['files_per_s']:,.0f} f/s, {x['mbps']}M{', tx ' + format(x['tx_bytes'], ',') if ph == 'cold' and x.get('tx_bytes') is not None else ''}{', BAD ' + str(x['bad']) if x.get('bad') else ''}) |"
                else:
                    row += " - |"
        L.append(row)
    L += ["", "### Raw I/O", "| Test | " + " | ".join(kinds) + " |", "| :--- |" + " :---: |" * len(kinds)]
    for name, getter in (
        ("Unbuffered rand 4K read QD1", lambda t: t.get("rand4k", {}).get("qd1")),
        ("Unbuffered rand 4K read QD16", lambda t: t.get("rand4k", {}).get("qd16")),
        ("Rand 4K write WRITE_THROUGH QD1", lambda t: t.get("randwrite", {}).get("wt_qd1")),
        ("Rand 4K write WRITE_THROUGH QD16", lambda t: t.get("randwrite", {}).get("wt_qd16")),
        ("Rand 4K write WRITE_THROUGH QD16 (16 files)", lambda t: t.get("randwrite", {}).get("wt_qd16_multifile")),
        ("Rand 4K write+Flush QD1", lambda t: t.get("randwrite", {}).get("flush_qd1")),
    ):
        row = f"| {name} |"
        for k in kinds:
            x = getter(all_res[k]["tests"])
            row += f" {x['iops']:,.0f} IOPS ({x['ms_per_op']} ms/op{', BAD' if x.get('bad_blocks') or x.get('verify_bad') else ''}) |" if x else " - |"
        L.append(row)
    row = "| 32 MB seq write + fsync |"
    for k in kinds:
        x = all_res[k]["tests"].get("seqwrite")
        row += f" {x['ms']} ms ({x['MBps']} MB/s, {x['mbps']} Mbps) |" if x else " - |"
    L.append(row)
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", action="append", required=True, help="KIND=PATH (kind: lanfs|smb|iscsi|local)")
    ap.add_argument("--label", default="lan250")
    ap.add_argument("--host", default=DEFAULT_HOST, help="server host for ssh (NIC counters, drop_caches)")
    ap.add_argument("--wsl", default=None, help="use local WSL distro instead of ssh for server-side control")
    ap.add_argument("--nic", default=DEFAULT_NIC)
    ap.add_argument("--server", default=f"{DEFAULT_HOST}:{DEFAULT_PORT}", help="lanfs-server addr for lanfs-win")
    ap.add_argument("--win-exe", default=DEFAULT_WIN_EXE)
    ap.add_argument("--win-args", default="", help="extra lanfs-win args (quoted string)")
    ap.add_argument("--no-manage-mount", action="store_true", help="X: already mounted; don't restart it")
    ap.add_argument("--tests", default="walk,tiers,rand4k,seqwrite,randwrite")
    ap.add_argument("--warm-reps", type=int, default=3)
    ap.add_argument("--warm-only", action="store_true")
    ap.add_argument("--rand-ops", type=int, default=3000)
    ap.add_argument("--smb-settle", type=float, default=12.0)
    ap.add_argument("--smb-remote-root", default=os.environ.get("LANFS_SMB_REMOTE_ROOT", ""),
                    help="server path of the smb target root (for fresh cold copies); '' to disable")
    ap.add_argument("--dataset", default="orig,rnd", help="orig (report's compressible io_tiers) and/or rnd "
                    "(incompressible io_tiers_rnd, same sizes)")
    ap.add_argument("--no-drop-caches", action="store_true", help="lanfs cold = fresh mount only (isolates network)")
    ap.add_argument("--no-ssh", action="store_true")
    ap.add_argument("--manage-server", action="store_true", help="start/stop lanfs-server on the server host")
    ap.add_argument("--server-bin", default=DEFAULT_SERVER_BIN)
    ap.add_argument("--remote-root", default=DEFAULT_REMOTE_ROOT)
    ap.add_argument("--bind-port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--watcher", default="fanotify")
    ap.add_argument("--server-args", default="")
    ap.add_argument("--bind-host", default="0.0.0.0")
    args = ap.parse_args()

    manifest = load_manifest()
    rnd_man = Path(__file__).resolve().parent / "dataset_manifest_rnd.json"
    if rnd_man.exists():
        import json as _json
        manifest = manifest + _json.loads(rnd_man.read_text())
    sh = None
    if not args.no_ssh:
        sh = RemoteShell(args.host, sudo=True, wsl_distro=args.wsl)
    all_res: dict = {}
    meta = {"label": args.label, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "server": args.server,
            "win_args": args.win_args, "argv": sys.argv}
    targets = []
    srv = None
    try:
        if args.manage_server and sh:
            srv = ServerCtl(sh, args.server_bin, args.remote_root, args.bind_port, args.watcher,
                            extra=args.server_args, bind_host=args.bind_host)
            srv.start()
        for spec in args.target:
            kind, root = spec.split("=", 1)
            t = Target(kind, root, args, sh)
            targets.append(t)
            print(f"=== {kind} @ {t.root}", flush=True)
            key = kind if kind not in all_res else f"{kind}#{len(all_res)}"
            all_res[key] = bench_target(t, args, manifest)
    finally:
        for t in targets:
            if t.mount:
                t.mount.stop()
            if t.kind == "smb":
                t.cleanup()
        if srv:
            srv.stop()
        ts = time.strftime("%Y%m%d_%H%M%S")
        save_json(f"bench_{args.label}_{ts}.json", {"meta": meta, "results": all_res})
        md = md_tables(all_res) if all_res else ""
        (RESULTS_DIR / f"bench_{args.label}_{ts}.md").write_text(
            f"# Bench {args.label} {meta['time']}\n\n`{' '.join(sys.argv)}`\n\n{md}\n", encoding="utf-8")
        print("\n" + md)
        if sh:
            sh.close()


if __name__ == "__main__":
    main()
