"""Mutation fuzzer for hwp-triage (stdlib only).

Takes the synthetic seed documents from tests/builders.py, flips bytes, truncates,
duplicates chunks and splices seeds together, then checks that analyze_path:
  * never raises,
  * always returns a verdict field the report schema allows.

Usage:
    python3 tests/fuzz/fuzz_mutate.py --iterations 5000 --seed 1
Crashes are written to tests/fuzz/crashes/ (git-ignored) as <sha256>.bin.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import random
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "skills", "hwp-triage", "scripts"))
sys.path.insert(0, os.path.dirname(HERE))

import builders as b  # noqa: E402
from hwp_triage import engine, rules  # noqa: E402
from hwp_triage.limits import Limits  # noqa: E402


def seeds() -> list[tuple[str, bytes]]:
    return [
        ("a.hwp", b.hwp5()),
        ("b.hwp", b.hwp5(flags=0, body=["C:\\Temp\\x.bat"], summary={4: "x"}, bindata=[
            {"kind": "STORAGE", "id": 1, "ext": "OLE", "data": b.packaged_file("x.bat", b"echo")},
            {"kind": "EMBEDDING", "id": 2, "ext": "eps", "data": b"%!PS-Adobe"},
        ])),
        ("c.hwp", b.hwp5(scripts="var u='https://e.example/'")),
        ("d.hwpx", b.hwpx()),
        ("e.hwpx", b.hwpx({"BinData/x.bin": b.fake_pe(), "Contents/s.xml": b"<a>https://x.example/</a>"})),
    ]


def mutate(data: bytes, rng: random.Random, pool: list[bytes]) -> bytes:
    out = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op = rng.randrange(6)
        if not out:
            out = bytearray(rng.choice(pool))
        if op == 0:  # flip a byte
            i = rng.randrange(len(out))
            out[i] ^= 1 << rng.randrange(8)
        elif op == 1:  # set an interesting value
            i = rng.randrange(len(out))
            val = rng.choice([0x00, 0xFF, 0x7F, 0x80, 0xFE])
            out[i : i + 4] = bytes([val]) * min(4, len(out) - i)
        elif op == 2:  # truncate
            out = out[: rng.randrange(len(out) + 1)]
        elif op == 3:  # duplicate a chunk
            i = rng.randrange(len(out))
            out[i:i] = out[i : i + rng.randint(1, 512)]
        elif op == 4:  # splice another seed
            other = rng.choice(pool)
            i = rng.randrange(len(out))
            j = rng.randrange(len(other))
            out[i:] = other[j:]
        else:  # random bytes
            i = rng.randrange(len(out))
            out[i : i + 16] = os.urandom(16)
    return bytes(out)


def run(iterations: int, seed: int, crash_dir: str | None) -> int:
    rng = random.Random(seed)
    base = seeds()
    pool = [d for _, d in base]
    limits = Limits(max_file_size=8 * 1024 * 1024, max_stream_decompressed=4 * 1024 * 1024,
                    max_total_decompressed=16 * 1024 * 1024)
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        for n in range(iterations):
            name, data = rng.choice(base)
            sample = mutate(data, rng, pool)
            path = os.path.join(tmp, name)
            with open(path, "wb") as fh:
                fh.write(sample)
            try:
                res = engine.analyze_path(path, limits)
                ctx = res["ctx"]
                verdict = rules.verdict(ctx["findings"], ctx["complete"], ctx["parsed"])
                assert verdict in ("clean", "suspicious", "malicious", "unknown")
                assert not any(e.startswith("internal error") for e in ctx["errors"]), ctx["errors"]
            except Exception:
                failures += 1
                digest = hashlib.sha256(sample).hexdigest()
                print(f"[{n}] failure on {name} ({digest[:16]}):", file=sys.stderr)
                traceback.print_exc()
                if crash_dir:
                    os.makedirs(crash_dir, exist_ok=True)
                    with open(os.path.join(crash_dir, digest + ".bin"), "wb") as fh:
                        fh.write(sample)
    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--iterations", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--crash-dir", default=os.path.join(HERE, "crashes"))
    args = ap.parse_args()
    failures = run(args.iterations, args.seed, args.crash_dir)
    print(f"{args.iterations} iterations, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
