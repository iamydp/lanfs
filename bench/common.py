"""Shared helpers for LanFS verification & benchmarks (owned by @verifier).

Everything here is client-side (Windows) tooling:
  * persistent SSH shell to the Ubuntu server (for Mode A coherency + server control)
  * remote NIC tx_bytes counter + page-cache drop (proves cold reads are real)
  * lanfs-win mount lifecycle (start / wait-for-drive / stop)
  * lanfs-server lifecycle on 250 or local WSL
  * Win32 unbuffered / write-through file I/O via ctypes
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import queue
import shlex
import signal
import subprocess
import threading
import time
import uuid
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BENCH_DIR / "results"
RESULTS_DIR.mkdir(exist_ok=True)

DEFAULT_HOST = os.environ.get("LANFS_HOST", "192.168.0.250")
DEFAULT_PORT = int(os.environ.get("LANFS_PORT", "7700"))
DEFAULT_NIC = os.environ.get("LANFS_NIC", "enp1s0")
DEFAULT_WIN_EXE = os.environ.get(
    "LANFS_WIN_EXE", os.path.expandvars(r"%LOCALAPPDATA%\LanFS\lanfs-win.exe"))
DEFAULT_SERVER_BIN = os.environ.get("LANFS_SERVER_BIN", "/tmp/lanfs-target/release/lanfs-server")
DEFAULT_REMOTE_ROOT = os.environ.get("LANFS_REMOTE_ROOT", "/var/lib/lanfs_bench")


def now_ms() -> float:
    return time.perf_counter() * 1000.0


def save_json(name: str, obj) -> Path:
    p = RESULTS_DIR / name
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def load_manifest() -> list[dict]:
    return json.loads((BENCH_DIR / "dataset_manifest.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------------------
# Remote shell
# --------------------------------------------------------------------------------------
class RemoteShell:
    """A persistent shell on the server (ssh to 250, or `wsl -e` for local WSL).

    run() returns (rc, stdout, t_done_ms) where t_done_ms is the local perf-counter time
    at which the end marker arrived (i.e. the remote command has definitely finished).
    """

    def __init__(self, host: str = DEFAULT_HOST, sudo: bool = True, wsl_distro: str | None = None):
        self.host = host
        self.wsl = wsl_distro
        inner = "sudo -n bash --noprofile --norc" if sudo else "bash --noprofile --norc"
        if wsl_distro:
            argv = ["wsl.exe", "-d", wsl_distro, "-u", "root" if sudo else os.environ.get("WSL_USER", "root"),
                    "--", "bash", "--noprofile", "--norc"]
        else:
            argv = ["ssh", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=5", "-T", host, inner]
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, bufsize=0)
        self._q: queue.Queue[bytes] = queue.Queue()
        self._t = threading.Thread(target=self._pump, daemon=True)
        self._t.start()
        self.lock = threading.Lock()
        rc, out, _ = self.run("echo ready", timeout=30)
        if rc != 0 or "ready" not in out:
            raise RuntimeError(f"remote shell failed to start: {out!r}")

    def _pump(self):
        f = self.p.stdout
        while True:
            line = f.readline()
            if not line:
                self._q.put(b"")
                return
            self._q.put(line)

    def run(self, cmd: str, timeout: float = 60.0, check: bool = False):
        with self.lock:
            marker = "__LANFS_END_" + uuid.uuid4().hex
            # leading \n guarantees the marker starts a line even if cmd output lacks a trailing newline
            payload = f"{{ {cmd}\n}} 2>&1; __rc=$?; printf '\\n%s %s\\n' {marker} $__rc\n"
            self.p.stdin.write(payload.encode())
            self.p.stdin.flush()
            out = []
            deadline = time.monotonic() + timeout
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"remote cmd timed out: {cmd}")
                try:
                    line = self._q.get(timeout=rem)
                except queue.Empty:
                    raise TimeoutError(f"remote cmd timed out: {cmd}")
                if not line:
                    raise RuntimeError("remote shell died; output so far: " + "".join(out))
                s = line.decode(errors="replace")
                if s.startswith(marker):
                    t_done = now_ms()
                    rc = int(s.split()[1])
                    text = "".join(out)
                    if text.endswith("\n"):
                        text = text[:-1]  # the separator newline we injected
                    if check and rc != 0:
                        raise RuntimeError(f"remote cmd failed rc={rc}: {cmd}\n{text}")
                    return rc, text, t_done
                out.append(s)

    def out(self, cmd: str, timeout: float = 60.0) -> str:
        return self.run(cmd, timeout=timeout, check=True)[1].strip()

    def close(self):
        try:
            self.p.stdin.write(b"exit\n")
            self.p.stdin.flush()
            self.p.wait(timeout=5)
        except Exception:
            self.p.kill()


def remote_tx_bytes(sh: RemoteShell, nic: str = DEFAULT_NIC) -> int:
    return int(sh.out(f"cat /sys/class/net/{nic}/statistics/tx_bytes"))


def remote_drop_caches(sh: RemoteShell):
    sh.run("sync; echo 3 > /proc/sys/vm/drop_caches", check=True)


# --------------------------------------------------------------------------------------
# lanfs-server lifecycle (on 250 via ssh, or WSL)
# --------------------------------------------------------------------------------------
class ServerCtl:
    def __init__(self, sh: RemoteShell, bin_path: str = DEFAULT_SERVER_BIN, root: str = DEFAULT_REMOTE_ROOT,
                 port: int = DEFAULT_PORT, watcher: str = "auto", token: str | None = None,
                 extra: str = "", log: str = "/tmp/lanfs-server-bench.log", bind_host: str = "0.0.0.0"):
        self.sh, self.bin, self.root, self.port = sh, bin_path, root, port
        self.watcher, self.token, self.extra, self.log = watcher, token, extra, log
        self.bind_host = bind_host

    def cmdline(self) -> str:
        c = f"{shlex.quote(self.bin)} --root {shlex.quote(self.root)} --bind {self.bind_host}:{self.port} --watcher {self.watcher}"
        if self.token:
            c += f" --token {shlex.quote(self.token)}"
        if self.extra:
            c += " " + self.extra
        return c

    def pids(self) -> list[int]:
        rc, out, _ = self.sh.run(f"pgrep -f -- '--bind {self.bind_host}:{self.port}' || true")
        return [int(x) for x in out.split() if x.strip().isdigit()]

    def start(self, wait_s: float = 10.0):
        if self.pids():
            return
        self.sh.run(f"nohup {self.cmdline()} >>{self.log} 2>&1 </dev/null & disown", check=True)
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            rc, _, _ = self.sh.run(f"ss -ltn 'sport = :{self.port}' | grep -q LISTEN")
            if rc == 0:
                return
            time.sleep(0.1)
        raise RuntimeError("lanfs-server did not start listening; log tail:\n" +
                           self.sh.run(f"tail -30 {self.log}")[1])

    def kill(self, sig: str = "KILL"):
        for pid in self.pids():
            self.sh.run(f"kill -{sig} {pid} 2>/dev/null || true")

    def stop(self):
        self.kill("TERM")
        for _ in range(30):
            if not self.pids():
                return
            time.sleep(0.1)
        self.kill("KILL")

    def log_tail(self, n: int = 40) -> str:
        return self.sh.run(f"tail -{n} {self.log}")[1]


# --------------------------------------------------------------------------------------
# lanfs-win mount lifecycle
# --------------------------------------------------------------------------------------
class Mount:
    def __init__(self, exe: str = DEFAULT_WIN_EXE, server: str = f"{DEFAULT_HOST}:{DEFAULT_PORT}",
                 drive: str = "X:", extra: list[str] | None = None, log_path: Path | None = None,
                 manage: bool = True):
        self.exe, self.server, self.drive = exe, server, drive.rstrip("\\").upper()
        self.extra = extra or []
        self.manage = manage
        self.log_path = log_path or (RESULTS_DIR / "lanfs-win.log")
        self.p: subprocess.Popen | None = None
        self._logf = None

    @property
    def root(self) -> str:
        return self.drive + "\\"

    def mounted(self) -> bool:
        return os.path.exists(self.root)

    def start(self, wait_s: float = 30.0) -> float:
        """Starts lanfs-win; returns ms until the drive answered a listdir()."""
        if not self.manage:
            if not self.mounted():
                raise RuntimeError(f"{self.root} is not mounted and --no-manage-mount was given")
            return 0.0
        if self.mounted():
            raise RuntimeError(f"{self.root} already exists - refusing to start a second mount")
        self._logf = open(self.log_path, "ab")
        argv = [self.exe, "--server", self.server, "--mount", self.drive] + self.extra
        self._logf.write(("\n=== " + time.strftime("%H:%M:%S ") + " ".join(argv) + "\n").encode())
        self._logf.flush()
        t0 = now_ms()
        self.p = subprocess.Popen(argv, stdout=self._logf, stderr=subprocess.STDOUT,
                                  creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            if self.p.poll() is not None:
                raise RuntimeError(f"lanfs-win exited rc={self.p.returncode}; see {self.log_path}")
            if self.mounted():
                try:
                    os.listdir(self.root)
                    return now_ms() - t0
                except OSError:
                    pass
            time.sleep(0.02)
        raise RuntimeError(f"{self.root} did not appear within {wait_s}s; see {self.log_path}")

    def stop(self, wait_s: float = 8.0):
        if not self.manage or self.p is None:
            return
        if self.p.poll() is None:
            try:
                self.p.send_signal(signal.CTRL_BREAK_EVENT)
            except Exception:
                pass
            try:
                self.p.wait(timeout=wait_s)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait(timeout=10)
        deadline = time.monotonic() + 10
        while self.mounted() and time.monotonic() < deadline:
            time.sleep(0.05)
        if self._logf:
            self._logf.close()
            self._logf = None
        self.p = None

    def pid(self) -> int | None:
        return self.p.pid if self.p and self.p.poll() is None else None

    def restart(self) -> float:
        self.stop()
        return self.start()


# --------------------------------------------------------------------------------------
# Win32 raw I/O (ctypes)
# --------------------------------------------------------------------------------------
k32 = ctypes.WinDLL("kernel32", use_last_error=True)

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_ALL = 0x7
OPEN_EXISTING = 3
CREATE_ALWAYS = 2
OPEN_ALWAYS = 4
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_FLAG_NO_BUFFERING = 0x20000000
FILE_FLAG_WRITE_THROUGH = 0x80000000
FILE_FLAG_DELETE_ON_CLOSE = 0x04000000
FILE_FLAG_RANDOM_ACCESS = 0x10000000
INVALID_HANDLE_VALUE = wt.HANDLE(-1).value

k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
k32.CreateFileW.restype = wt.HANDLE
k32.ReadFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.ReadFile.restype = wt.BOOL
k32.WriteFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.WriteFile.restype = wt.BOOL
k32.SetFilePointerEx.argtypes = [wt.HANDLE, ctypes.c_longlong, ctypes.c_void_p, wt.DWORD]
k32.SetFilePointerEx.restype = wt.BOOL
k32.FlushFileBuffers.argtypes = [wt.HANDLE]
k32.FlushFileBuffers.restype = wt.BOOL
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.CloseHandle.restype = wt.BOOL
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD]
k32.VirtualFree.restype = wt.BOOL
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenProcess.restype = wt.HANDLE


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


k32.GetProcessIoCounters.argtypes = [wt.HANDLE, ctypes.POINTER(IO_COUNTERS)]
k32.GetProcessIoCounters.restype = wt.BOOL


def process_io_counters(pid: int) -> dict:
    h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        c = IO_COUNTERS()
        if not k32.GetProcessIoCounters(h, ctypes.byref(c)):
            raise ctypes.WinError(ctypes.get_last_error())
        return {n: getattr(c, n) for n, _ in IO_COUNTERS._fields_}
    finally:
        k32.CloseHandle(h)


class AlignedBuf:
    def __init__(self, size: int):
        self.size = size
        self.addr = k32.VirtualAlloc(None, size, 0x3000, 0x04)  # MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE
        if not self.addr:
            raise MemoryError("VirtualAlloc failed")

    def bytes(self, n: int | None = None) -> bytes:
        return ctypes.string_at(self.addr, self.size if n is None else n)

    def fill(self, data: bytes):
        ctypes.memmove(self.addr, data, len(data))

    def free(self):
        if self.addr:
            k32.VirtualFree(self.addr, 0, 0x8000)
            self.addr = None


class RawFile:
    def __init__(self, path: str, write: bool = False, flags: int = 0, create: int = OPEN_EXISTING):
        access = GENERIC_READ | (GENERIC_WRITE if write else 0)
        self.h = k32.CreateFileW(path, access, FILE_SHARE_ALL, None, create, FILE_ATTRIBUTE_NORMAL | flags, None)
        if self.h == INVALID_HANDLE_VALUE or self.h is None:
            raise ctypes.WinError(ctypes.get_last_error())

    def pread(self, buf: AlignedBuf, offset: int, n: int) -> int:
        if not k32.SetFilePointerEx(self.h, offset, None, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        got = wt.DWORD(0)
        if not k32.ReadFile(self.h, buf.addr, n, ctypes.byref(got), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return got.value

    def pwrite(self, buf: AlignedBuf, offset: int, n: int) -> int:
        if not k32.SetFilePointerEx(self.h, offset, None, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        put = wt.DWORD(0)
        if not k32.WriteFile(self.h, buf.addr, n, ctypes.byref(put), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return put.value

    def flush(self):
        if not k32.FlushFileBuffers(self.h):
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.h:
            k32.CloseHandle(self.h)
            self.h = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def block_pattern(block_idx: int, size: int = 4096) -> bytes:
    """Deterministic, cheap-to-verify 4 KiB block: 8-byte LE index header + filler."""
    head = block_idx.to_bytes(8, "little")
    filler = bytes(((block_idx * 31 + i) & 0xFF) for i in range(256))
    return (head + filler * (size // 256 + 1))[:size]


def run_with_watchdog(fn, timeout_s: float):
    """Runs fn() in a daemon thread. Returns (finished, elapsed_ms, result_or_exc)."""
    box: dict = {}

    def tgt():
        try:
            box["r"] = fn()
        except BaseException as e:  # noqa: BLE001
            box["r"] = e
    t0 = now_ms()
    t = threading.Thread(target=tgt, daemon=True)
    t.start()
    t.join(timeout_s)
    return (not t.is_alive()), now_ms() - t0, box.get("r")
