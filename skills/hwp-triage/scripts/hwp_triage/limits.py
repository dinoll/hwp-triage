"""Size, count and time limits, safe decompression, and process isolation.

The files this tool reads are written by attackers, so the parsers are treated
as an attack surface: every decompression is capped, and each file is analysed
in a separate child process with a wall-clock timeout and (on POSIX) memory,
CPU and file-size rlimits. macOS does not enforce RLIMIT_AS, so
the memory cap only holds on Linux.
"""

from __future__ import annotations

import multiprocessing
import signal
import traceback
import zlib
from dataclasses import dataclass

KB = 1024
MB = 1024 * KB
GB = 1024 * MB


@dataclass(frozen=True)
class Limits:
    max_file_size: int = 100 * MB
    max_stream_decompressed: int = 64 * MB
    max_total_decompressed: int = 256 * MB
    max_ratio: float = 100.0
    ratio_min_size: int = 1 * MB  # ratio is only judged on entries bigger than this
    max_entries: int = 10_000
    timeout: float = 30.0
    max_memory: int = 2 * GB


class LimitExceeded(Exception):
    def __init__(self, kind: str, location: str = "", detail: str = ""):
        super().__init__(f"{kind} at {location}: {detail}")
        self.kind = kind
        self.location = location
        self.detail = detail


class Budget:
    """Tracks the total number of decompressed bytes for one file."""

    def __init__(self, limits: Limits):
        self.limits = limits
        self.used = 0

    def consume(self, n: int, location: str) -> None:
        self.used += n
        if self.used > self.limits.max_total_decompressed:
            raise LimitExceeded(
                "total_decompressed",
                location,
                f"more than {self.limits.max_total_decompressed} bytes decompressed in total",
            )


def inflate(data: bytes, wbits: int, limits: Limits, budget: Budget, location: str) -> bytes:
    """Decompress with a hard output cap. Raises zlib.error or LimitExceeded."""
    d = zlib.decompressobj(wbits)
    cap = limits.max_stream_decompressed
    out = bytearray()
    buf = data
    chunk = 1 * MB
    while buf:
        part = d.decompress(buf, chunk)
        out += part
        budget.consume(len(part), location)
        if len(out) > cap:
            raise LimitExceeded("stream_decompressed", location, f"more than {cap} bytes")
        buf = d.unconsumed_tail
        if d.eof:
            break
        if not part and not buf:
            break
    if not d.eof:
        tail = d.flush(chunk)
        out += tail
        budget.consume(len(tail), location)
        if len(out) > cap:
            raise LimitExceeded("stream_decompressed", location, f"more than {cap} bytes")
        if not out:
            raise zlib.error("incomplete or truncated stream")
    return bytes(out)


# --------------------------------------------------------------------------
# process isolation


def _apply_rlimits(limits: Limits) -> None:
    try:
        import resource
    except ImportError:  # Windows: only the wall-clock timeout applies in v0.1
        return
    cpu = int(limits.timeout) + 5
    for name, value in (
        ("RLIMIT_AS", limits.max_memory),
        ("RLIMIT_CPU", cpu),
        ("RLIMIT_FSIZE", 0),  # the analyser never writes files
        ("RLIMIT_CORE", 0),
    ):
        res = getattr(resource, name, None)
        if res is None:
            continue
        try:
            soft, hard = resource.getrlimit(res)
            if hard != resource.RLIM_INFINITY and value > hard:
                value = hard
            resource.setrlimit(res, (value, hard))
        except (ValueError, OSError):
            pass


def _child_main(conn, target, args, limits: Limits) -> None:
    _apply_rlimits(limits)
    try:
        result = target(*args)
        conn.send(("ok", result))
    except MemoryError:
        conn.send(("limit", "memory", ""))
    except LimitExceeded as exc:
        conn.send(("limit", exc.kind, exc.location))
    except BaseException:  # report, never crash silently
        conn.send(("error", traceback.format_exc(limit=5)))
    finally:
        conn.close()


def run_isolated(target, args: tuple, limits: Limits):
    """Run target(*args) in a fresh child process.

    Returns one of:
      ("ok", result)
      ("limit", kind, location)   kind in timeout|memory|cpu|...
      ("error", text)
    """
    ctx = multiprocessing.get_context("spawn")
    recv_conn, send_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_child_main, args=(send_conn, target, args, limits), daemon=True)
    proc.start()
    send_conn.close()
    try:
        if recv_conn.poll(limits.timeout):
            try:
                msg = recv_conn.recv()
            except (EOFError, OSError):
                msg = None
            proc.join(5)
            if proc.is_alive():
                proc.kill()
                proc.join()
            if msg is not None:
                return msg
            return _exit_status(proc)
        proc.kill()
        proc.join()
        return ("limit", "timeout", "")
    finally:
        recv_conn.close()


def _exit_status(proc):
    code = proc.exitcode
    if code is not None and code < 0:
        sig = -code
        if hasattr(signal, "SIGXCPU") and sig == signal.SIGXCPU:
            return ("limit", "cpu", "")
        if sig == getattr(signal, "SIGKILL", 9):
            return ("limit", "memory", "killed (probably out of memory)")
        return ("error", f"analyser process ended by signal {sig}")
    return ("error", f"analyser process exited with code {code} and no result")

