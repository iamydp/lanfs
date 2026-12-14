import os, sys, time, ctypes
sys.path.insert(0, r"y:\SMB\lanfs\bench")
from common import *

root = sys.argv[1] if len(sys.argv) > 1 else r"X:\\"
manage = root.upper().startswith("X")
sh = srv = m = None
if manage:
    sh = RemoteShell(); srv = ServerCtl(sh, watcher="fanotify"); srv.start()
    m = Mount(log_path=RESULTS_DIR / "lanfs-win-prof.log"); m.start()
try:
    files = []
    for top in ("ag_files", "io_tiers"):
        for dp, dns, fns in os.walk(os.path.join(root, top)):
            files += [os.path.join(dp, f) for f in fns]
    def t(name, fn, reps=5):
        xs = []
        for _ in range(reps):
            t0 = time.perf_counter(); fn(); xs.append((time.perf_counter() - t0) * 1000)
        print(f"{name:42s} " + " ".join(f"{x:7.1f}" for x in xs) + f"   ms ({len(files)} files)")
    t("os.walk only (FindFirst/NextFile)", lambda: [None for _ in os.walk(os.path.join(root, "io_tiers"))] and [None for _ in os.walk(os.path.join(root, "ag_files"))])
    t("scandir entry.stat() (no open)", lambda: [e.stat() for top in ("ag_files", "io_tiers") for dp, dns, fns in os.walk(os.path.join(root, top)) for e in os.scandir(dp)])
    t("os.stat(path) x733", lambda: [os.stat(p) for p in files])
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    def oc():
        for p in files:
            h = k32.CreateFileW(p, 0x80, 7, None, 3, 0x02000000, None)  # FILE_READ_ATTRIBUTES, BACKUP_SEMANTICS
            k32.CloseHandle(h)
    t("CreateFileW(READ_ATTRIBUTES)+Close x733", oc)
    k32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
    t("GetFileAttributesW x733", lambda: [k32.GetFileAttributesW(p) for p in files])
finally:
    if m: m.stop()
    if srv: srv.stop()
    if sh: sh.close()
