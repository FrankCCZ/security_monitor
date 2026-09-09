"""One run at a time in a state directory.

Reports and the baseline are each written atomically, which stops a reader from ever
seeing half a file — but it says nothing about two runs overlapping. Both would read
the same baseline, evaluate against it independently, and then write over each other:
the loser's findings vanish, and the baseline that survives is whichever run finished
last. Nothing is corrupt afterwards, which is exactly what makes it hard to notice.

A scheduled run and a manual invocation can overlap when they use the same state
directory. The lock prevents either run from overwriting the other's results.

`flock` rather than a pid file: the kernel drops the lock when the process dies, so a
run killed mid-way leaves nothing to clean up and no stale pid to reason about. The
lock is held for the whole run, from before the collectors to after the final report,
because the window that matters spans reading the baseline and writing it back.
"""
from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from security_monitor.reporting import safe_path

LOCK_NAME = ".lock"


class StateLocked(Exception):
    """Another run holds the state directory, so this one did nothing at all."""


@contextmanager
def exclusive(state_dir: Path) -> Iterator[Path]:
    """Hold the state directory for the duration of the block, or refuse at once.

    Non-blocking on purpose. Waiting would turn a collision into a pile-up: the timer
    fires on a schedule, so a run that waits for a long manual one can still be waiting
    when the next is due. Refusing leaves the state directory untouched, which is the
    honest outcome — the run did not happen, and nothing pretends otherwise.

    The lock file is never unlinked. Removing it looks tidy and introduces a race that
    defeats the whole mechanism: one process can unlink the file while another already
    holds the lock on that inode, and a third then creates a fresh file and locks it,
    leaving two runs believing they are alone.
    """
    path = safe_path(state_dir, LOCK_NAME)
    # O_NOFOLLOW closes the gap between safe_path()'s symlink check and this open.
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise StateLocked(f"another run holds {path}") from exc
        yield path
    finally:
        os.close(descriptor)  # releasing the lock is a side effect of the close
