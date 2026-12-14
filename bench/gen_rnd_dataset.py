#!/usr/bin/env python3
"""Generates io_tiers_rnd/: same file names, counts and sizes as io_tiers/, but INCOMPRESSIBLE random bytes
(seeded, reproducible). The original io_tiers/*.txt are ~18-145x compressible (repeated lines), which would let
LanFS's adaptive LZ4 hide the 100 Mbps wire limit; this variant gives an honest no-compression comparison.

Writes dataset_manifest_rnd.json next to this script and a tar to the given path.
"""
import hashlib
import io
import json
import random
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    out_tar = sys.argv[1]
    man = json.loads((HERE / "dataset_manifest.json").read_text())
    rng = random.Random(20261213)
    entries = []
    with tarfile.open(out_tar, "w") as t:
        for e in man:
            if not e["rel"].startswith("io_tiers/"):
                continue
            rel = "io_tiers_rnd/" + e["rel"][len("io_tiers/"):]
            data = rng.randbytes(e["size"])
            ti = tarfile.TarInfo(rel)
            ti.size = len(data)
            ti.mode = 0o644
            t.addfile(ti, io.BytesIO(data))
            entries.append({"rel": rel, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    (HERE / "dataset_manifest_rnd.json").write_text(json.dumps(entries, indent=0))
    print(len(entries), sum(e["size"] for e in entries))


if __name__ == "__main__":
    main()
