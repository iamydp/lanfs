# LanFS Benchmarks & E2E Verification (`bench/`)

Client-side Python 3.12 verification and benchmark suite (zero third-party pip dependencies) plus a lightweight Rust TCP probe (`tcp_probe_rs/`).

| File | Purpose |
| :--- | :--- |
| `common.py` | SSH / WSL root shell wrapper, NIC `tx_bytes`, `drop_caches`, `lanfs-server` + `lanfs-win` lifecycle, raw Win32 unbuffered I/O (`ctypes`) |
| `e2e_verify.py` | 56 E2E checks: CRUD, case-only & atomic renames, delete-on-close, 16 MiB SHA-256, Linux ↔ Windows real-time Mode A coherency, cache isolation, circuit breaker (`SIGKILL` + `SIGSTOP`), auto-recovery |
| `phase2_verify.py` | Multi-target `systemd` verification, `fchown` UID/GID ownership checks, RAM vs Hybrid disk cache verification |
| `bench_suite.py` | Walk+Stat, small-to-large file cold/warm tier reads, unbuffered random 4K QD1/QD16 reads, random 4K write-through, and 32 MiB sequential write + flush |
| `gen_rnd_dataset.py` | Generates incompressible random test tiers (`io_tiers_rnd/`) |
| `tcp_probe.py`, `tcp_probe_rs/` | Raw TCP RTT and multi-stream bandwidth baseline probes |

## Running Verification & Benchmarks

```powershell
cd bench
# End-to-end functional & fault-injection suite
python e2e_verify.py --manage-server

# Full performance benchmark suite against LanFS and SMB
python bench_suite.py --label lan --manage-server --target lanfs=X:\ --target smb=Y:\bench_set
```
