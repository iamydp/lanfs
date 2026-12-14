import os, sys, time, ctypes, ctypes.wintypes as wt
sys.path.insert(0, r"y:\SMB\lanfs\bench")
from common import *

root = sys.argv[1]
manage = root.upper().startswith("X")
sh = srv = m = None
if manage:
    sh = RemoteShell(); srv = ServerCtl(sh, watcher="fanotify"); srv.start()
    m = Mount(log_path=RESULTS_DIR / "lanfs-win-prof.log"); m.start()
try:
    files = []
    for dp, dns, fns in os.walk(os.path.join(root, "io_tiers")):
        files += [os.path.join(dp, f) for f in fns]
    files = files[:600]
    kb = ctypes.WinDLL("kernelbase", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    buf = ctypes.create_string_buffer(256)
    fn = getattr(kb, "GetFileInformationByName", None)
    if fn:
        fn.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
        fn.restype = wt.BOOL
        ok = fn(files[0], 0, buf, 256)  # FileStatByNameInfo=0
        print("GetFileInformationByName(FileStatByNameInfo) ok=", bool(ok), "err=", ctypes.get_last_error())
        ok = fn(files[0], 1, buf, 256)  # FileStatLxByNameInfo
        ok2 = fn(files[0], 2, buf, 256)  # FileCaseSensitiveByNameInfo
        ok3 = fn(files[0], 3, buf, 256)  # FileStatBasicByNameInfo
        print("  StatBasic ok=", bool(ok3), "err=", ctypes.get_last_error())
        t0 = time.perf_counter()
        for p in files:
            fn(p, 3, buf, 256)
        print(f"  GetFileInformationByName(StatBasic) x{len(files)}: {(time.perf_counter()-t0)*1000:.1f} ms")
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.GetFileInformationByHandleEx.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    k32.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k32.GetFileType.argtypes = [ctypes.c_void_p]
    hs = [k32.CreateFileW(p, 0x80, 7, None, 3, 0x02200000, None) for p in files]
    for name, f in (("GetFileType", lambda h: k32.GetFileType(h)),
                    ("GetFileInformationByHandle", lambda h: k32.GetFileInformationByHandle(h, buf)),
                    ("Ex FileBasicInfo(0)", lambda h: k32.GetFileInformationByHandleEx(h, 0, buf, 256)),
                    ("Ex FileStandardInfo(1)", lambda h: k32.GetFileInformationByHandleEx(h, 1, buf, 256)),
                    ("Ex FileAttributeTagInfo(9)", lambda h: k32.GetFileInformationByHandleEx(h, 9, buf, 256)),
                    ("Ex FileIdInfo(18)", lambda h: k32.GetFileInformationByHandleEx(h, 18, buf, 256))):
        t0 = time.perf_counter()
        for h in hs:
            f(h)
        print(f"  {name:32s} x{len(files)}: {(time.perf_counter()-t0)*1000:6.1f} ms")
    for h in hs:
        k32.CloseHandle(h)
    t0 = time.perf_counter()
    for p in files:
        os.stat(p)
    print(f"  os.stat x{len(files)}: {(time.perf_counter()-t0)*1000:.1f} ms")
finally:
    if m: m.stop()
    if srv: srv.stop()
    if sh: sh.close()
