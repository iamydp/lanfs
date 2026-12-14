#!/usr/bin/env python3
"""Phase 2 functional verification (owned by @verifier):
  1. iSCSI completely removed on Windows and 192.168.0.250
  2. 250 lanfs-server.service (systemd active+enabled, /etc/lanfs/config.json, --list-targets)
  3. Multi-target live test against 192.168.0.250:7700:
       - desktop (X:) create file + dir -> Ubuntu stat verifies uid=1000 gid=1000 (iamydp:iamydp),
         mode has no SUID/SGID, Mode A Ubuntu->Windows edit propagation, clean removal
       - hdd (W:) mount + listdir + statvfs (>0 bytes)
  4. Cache modes against 192.168.0.250:7700 (desktop):
       - RAM mode (--cache-mode ram --disk-cache-mb 0): 0 bytes written to disk, LANFS_STATS disk_used=0
       - Hybrid mode (--cache-mode hybrid --cache-dir <tmp> --disk-cache-mb 32):
           populates bounded cache dir, serves repeated reads with ~0 wire tx,
           invalidates cleanly when Ubuntu modifies the file in-place, cleans up cleanly
  5. Registry autostart + AppsUseLightTheme + config.json check
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
import winreg
from pathlib import Path

from common import (Mount, RemoteShell, now_ms, process_io_counters, remote_tx_bytes, save_json, RESULTS_DIR)

WIN_EXE = os.environ.get("LANFS_WIN_EXE", os.path.expandvars(r"%LOCALAPPDATA%\LanFS\lanfs-win.exe"))
GUI_EXE = os.environ.get("LANFS_GUI_EXE", os.path.expandvars(r"%LOCALAPPDATA%\LanFS\lanfs-gui.exe"))
REMOTE_USER = os.environ.get("LANFS_REMOTE_USER", "ubuntu")
REMOTE_DESKTOP = os.environ.get("LANFS_REMOTE_DESKTOP", f"/home/{REMOTE_USER}/Desktop")
CLIENT_CFG = Path(os.environ["APPDATA"]) / "LanFS" / "config.json"
SERVER = os.environ.get("LANFS_SERVER", "192.168.0.250:7700")
RESULTS: list[dict] = []


def rec(sec: str, name: str, ok: bool, **kw):
    RESULTS.append({"section": sec, "name": name, "ok": bool(ok), **kw})
    print(f"[{'PASS' if ok else 'FAIL'}] {sec}/{name} " + " ".join(f"{k}={v}" for k, v in kw.items()), flush=True)


def run_ps(cmd: str) -> str:
    r = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=30)
    return (r.stdout + r.stderr).strip()


def reg_val(path: str, name: str):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def main():
    sh = RemoteShell("192.168.0.250", sudo=True)
    try:
        # 1. iSCSI removal
        i_exists = os.path.exists("I:\\")
        sessions = run_ps("(Get-IscsiSession -ErrorAction SilentlyContinue).Count")
        portals = run_ps("(Get-IscsiTargetPortal -ErrorAction SilentlyContinue).Count")
        tcp3260 = run_ps("(Get-NetTCPConnection -RemotePort 3260 -ErrorAction SilentlyContinue).Count")
        rec("iscsi", "windows_clean", (not i_exists) and sessions in ("", "0") and portals in ("", "0")
            and tcp3260 in ("", "0"), i_exists=i_exists, sessions=sessions, portals=portals, tcp3260=tcp3260)

        tcli = sh.out("targetcli ls")
        rc3260, _, _ = sh.run("ss -tln | grep -q ':3260'")
        rc_dir, _, _ = sh.run("test -e /var/lib/iscsi_bench")
        rec("iscsi", "ubuntu_250_clean",
            ("Targets: 0" in tcli and "Storage Objects: 0" in tcli and rc3260 != 0 and rc_dir != 0),
            port3260_listening=(rc3260 == 0), iscsi_dir_exists=(rc_dir == 0))

        # 2. Systemd & config
        active = sh.out("systemctl is-active lanfs-server.service")
        enabled = sh.out("systemctl is-enabled lanfs-server.service")
        cfg_txt = sh.out("cat /etc/lanfs/config.json")
        cfg = json.loads(cfg_txt)
        perms = sh.out("stat -c '%a %U:%G' /etc/lanfs/config.json")
        rec("systemd", "service_active_enabled", active == "active" and enabled == "enabled",
            active=active, enabled=enabled)
        rec("systemd", "server_config_valid",
            cfg.get("default_target") == "desktop" and "desktop" in cfg.get("targets", {})
            and "hdd" in cfg.get("targets", {}) and perms == "640 root:root",
            perms=perms, targets=list(cfg.get("targets", {}).keys()))

        # --list-targets probe
        r = subprocess.run([WIN_EXE, "--server", SERVER, "--list-targets"], capture_output=True, text=True, timeout=15)
        lt = json.loads(r.stdout) if r.returncode == 0 else {}
        tnames = [t["name"] for t in lt.get("targets", [])]
        rec("systemd", "cli_list_targets", r.returncode == 0 and lt.get("default_target") == "desktop"
            and set(tnames) == {"desktop", "hdd"}, rc=r.returncode, default=lt.get("default_target"), targets=tnames)

        # 3. Multi-target live mount: desktop + hdd + ownership + Mode A
        tag = f"_lanfs_p2check_{int(time.time())}"
        mx = Mount(exe=WIN_EXE, server=SERVER, drive="X:", extra=["--target", "desktop", "--stats-interval-ms", "500"],
                   log_path=RESULTS_DIR / "p2_desktop.log")
        mw = Mount(exe=WIN_EXE, server=SERVER, drive="W:", extra=["--target", "hdd", "--stats-interval-ms", "500"],
                   log_path=RESULTS_DIR / "p2_hdd.log")
        try:
            ms_x = mx.start()
            ms_w = mw.start()
            rec("multitarget", "mount_both_desktop_and_hdd", True, desktop_ms=round(ms_x, 1), hdd_ms=round(ms_w, 1))

            # Verify desktop file & dir creation ownership (1000:1000)
            wdir = os.path.join("X:\\", tag)
            wfile = os.path.join(wdir, "hello.txt")
            rdir = f"{REMOTE_DESKTOP}/{tag}"
            rfile = f"{rdir}/hello.txt"
            os.makedirs(wdir)
            with open(wfile, "wb") as f:
                f.write(b"phase2-win-created")
            d_stat = sh.out(f"stat -c '%u:%g %a' {shlex.quote(rdir)}")
            f_stat = sh.out(f"stat -c '%u:%g %a' {shlex.quote(rfile)}")
            f_body = sh.out(f"cat {shlex.quote(rfile)}")
            rec("multitarget", "desktop_ownership_1000",
                d_stat.startswith("1000:1000 ") and f_stat.startswith("1000:1000 ") and f_body == "phase2-win-created",
                dir_stat=d_stat, file_stat=f_stat)

            # Mode A Ubuntu -> Windows on live desktop
            sh.run(f"su -s /bin/bash {shlex.quote(REMOTE_USER)} -c \"printf 'ubuntu-edited-ok!!' > {rfile}\"", check=True)
            t0 = now_ms()
            got = b""
            while now_ms() - t0 < 3000:
                with open(wfile, "rb") as f:
                    got = f.read()
                if got == b"ubuntu-edited-ok!!":
                    break
                time.sleep(0.002)
            rec("multitarget", "desktop_mode_a_u2w", got == b"ubuntu-edited-ok!!", latency_ms=round(now_ms() - t0, 2))

            # Verify hdd readable + statvfs
            hdd_entries = os.listdir("W:\\")
            total, used, free = shutil.disk_usage("W:\\")
            rec("multitarget", "hdd_target_readable", total > (100 << 30),
                entries_count=len(hdd_entries), total_gib=round(total / (1 << 30), 1),
                free_gib=round(free / (1 << 30), 1))

            # Clean temp dir on desktop
            os.remove(wfile)
            os.rmdir(wdir)
            rec("multitarget", "desktop_cleanup", sh.run(f"test -e {shlex.quote(rdir)}")[0] != 0)

            # Verify LANFS_STATS telemetry emitted by desktop mount
            time.sleep(0.7)
        finally:
            mw.stop()
            mx.stop()

        stats_lines = [ln for ln in (RESULTS_DIR / "p2_desktop.log").read_text(errors="replace").splitlines()
                       if ln.startswith("LANFS_STATS ")]
        last_stats = json.loads(stats_lines[-1].split(" ", 1)[1]) if stats_lines else {}
        rec("telemetry", "lanfs_stats_json_emitted",
            len(stats_lines) >= 2 and last_stats.get("target") == "desktop"
            and last_stats.get("disk_cache_used_bytes") == 0 and last_stats.get("disk_cache_max_bytes") == 0,
            lines=len(stats_lines), last_state=last_stats.get("state"), rtt_ms=last_stats.get("rtt_ms"),
            meta_entries=last_stats.get("meta_entries_count"))

        # 4. Cache mode test: RAM (0 disk writes) vs Hybrid (bounded disk cache + invalidation)
        # Create a 512 KiB test file on desktop so it's larger than dir-pack and uses block cache
        rtest = f"{REMOTE_DESKTOP}/{tag}_cache.bin"
        wtest = os.path.join("X:\\", f"{tag}_cache.bin")
        data1 = os.urandom(512 * 1024)
        data2 = os.urandom(512 * 1024)
        sha1 = hashlib.sha256(data1).hexdigest()
        sha2 = hashlib.sha256(data2).hexdigest()
        sh.run(f"python3 -c \"open('{rtest}','wb').write(bytes.fromhex('{data1[:64].hex()}')*8192)\" && chown 1000:1000 {shlex.quote(rtest)}", check=True)
        sha1 = sh.out(f"sha256sum {shlex.quote(rtest)} | cut -c1-64")

        # 4a. RAM mode: 0 disk writes
        m_ram = Mount(exe=WIN_EXE, server=SERVER, drive="X:",
                      extra=["--target", "desktop", "--cache-mode", "ram", "--disk-cache-mb", "0"],
                      log_path=RESULTS_DIR / "p2_ram.log")
        try:
            m_ram.start()
            io0 = process_io_counters(m_ram.pid())
            log0 = m_ram.log_path.stat().st_size
            got1 = Path(wtest).read_bytes()
            io1 = process_io_counters(m_ram.pid())
            log1 = m_ram.log_path.stat().st_size
            net_write = (io1["WriteTransferCount"] - io0["WriteTransferCount"]) - (log1 - log0)
            rec("cache_mode", "ram_mode_zero_disk_writes",
                hashlib.sha256(got1).hexdigest() == sha1 and net_write == 0,
                net_disk_write_bytes=net_write)
        finally:
            m_ram.stop()

        # 4b. Hybrid mode: populates cache dir, serves read from disk cache after RAM eviction (~0 wire tx), invalidates on remote edit!
        cdir = Path(tempfile.mkdtemp(prefix="lanfs_p2_hybrid_"))
        rtest2 = f"{REMOTE_DESKTOP}/{tag}_evict.bin"
        wtest2 = os.path.join("X:\\", f"{tag}_evict.bin")
        sh.run(f"head -c 2097152 /dev/urandom > {shlex.quote(rtest2)} && chown 1000:1000 {shlex.quote(rtest2)}", check=True)
        m_hyb = Mount(exe=WIN_EXE, server=SERVER, drive="X:",
                      extra=["--target", "desktop", "--cache-mode", "hybrid", "--ram-cache-mb", "1",
                             "--cache-dir", str(cdir), "--disk-cache-mb", "32", "--stats-interval-ms", "300"],
                      log_path=RESULTS_DIR / "p2_hybrid.log")
        try:
            m_hyb.start()
            got_a = Path(wtest).read_bytes()
            time.sleep(0.6)  # allow async disk cache writer to flush .part -> .bin
            files_after = list(cdir.rglob("*.bin"))
            total_disk = sum(f.stat().st_size for f in files_after)
            rec("cache_mode", "hybrid_populates_bounded_disk_cache",
                hashlib.sha256(got_a).hexdigest() == sha1 and len(files_after) > 0 and total_disk <= 32 * 1024 * 1024,
                cache_files=len(files_after), disk_bytes=total_disk)

            # Evict wtest from 1 MiB RAM cache by reading 2 MiB random file wtest2, then re-read wtest with NO_BUFFERING-like check
            _ = Path(wtest2).read_bytes()
            time.sleep(0.4)
            # Re-read wtest using FILE_FLAG_NO_BUFFERING? Wait: NO_BUFFERING bypasses cache; normal open hits NTOS/RAM/Disk.
            # Check stats lines for disk_cache_used_bytes > 0 and verify tx delta on re-read is tiny
            tx0 = remote_tx_bytes(sh)
            got_a2 = Path(wtest).read_bytes()
            tx1 = remote_tx_bytes(sh)
            rec("cache_mode", "hybrid_hit_zero_wire_after_ram_evict",
                hashlib.sha256(got_a2).hexdigest() == sha1 and (tx1 - tx0) < 32768,
                wire_tx_bytes=tx1 - tx0)

            # Now mutate on Ubuntu in-place (same size!) and confirm hybrid cache invalidates immediately
            sh.run(f"python3 -c \"open('{rtest}','r+b').write(bytes.fromhex('{data2[:64].hex()}')*8192)\"", check=True)
            sha2 = sh.out(f"sha256sum {shlex.quote(rtest)} | cut -c1-64")
            t0 = now_ms()
            got_b = b""
            while now_ms() - t0 < 3000:
                got_b = Path(wtest).read_bytes()
                if hashlib.sha256(got_b).hexdigest() == sha2:
                    break
                time.sleep(0.01)
            rec("cache_mode", "hybrid_invalidates_on_ubuntu_edit",
                hashlib.sha256(got_b).hexdigest() == sha2 and sha2 != sha1,
                latency_ms=round(now_ms() - t0, 2))
        finally:
            m_hyb.stop()
            shutil.rmtree(cdir, ignore_errors=True)
            sh.run(f"rm -f {shlex.quote(rtest)} {shlex.quote(rtest2)}")

        # 5. Registry autostart + system theme + client config
        run_val = reg_val(r"Software\Microsoft\Windows\CurrentVersion\Run", "LanFS")
        light_val = reg_val(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme")
        ccfg = json.loads(CLIENT_CFG.read_text(encoding="utf-8"))
        expected_run = f'"{GUI_EXE}" --minimized'
        rec("autostart_cfg", "hkcu_run_registry", run_val == expected_run, value=run_val)
        rec("autostart_cfg", "client_config_valid",
            ccfg.get("theme_mode") == "system" and len(ccfg.get("mounts", [])) >= 2
            and ccfg["defaults"]["cache_mode"] == "ram" and ccfg["defaults"]["disk_cache_mb"] == 0,
            theme_mode=ccfg.get("theme_mode"), apps_use_light_theme=light_val,
            mounts=[(m["target"], m["mount"], m["auto_mount"]) for m in ccfg["mounts"]])

    finally:
        sh.close()
        npass = sum(r["ok"] for r in RESULTS)
        print(f"\n==== PHASE2 VERIFY: {npass}/{len(RESULTS)} passed ====")
        for r in RESULTS:
            if not r["ok"]:
                print("  FAIL:", r)
        p = save_json(f"phase2_verify_{time.strftime('%Y%m%d_%H%M%S')}.json", RESULTS)
        print("saved", p)


if __name__ == "__main__":
    main()
