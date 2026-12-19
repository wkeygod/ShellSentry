"""Linux directory notifications. Periodic full scans reconcile dropped events."""
import ctypes
import logging
import os
from pathlib import Path
import select
import struct
import time

# linux/inotify.h: modify, attrib, close_write, moves, create/delete, self.
CHANGES = 0x00000FCE
DIRECTORY = 0x40000000
OVERFLOW = 0x4000
HEADER = struct.Struct('iIII')


class Inotify:
    def __init__(self):
        self.lib = ctypes.CDLL(None, use_errno=True)
        self.fd = self.lib.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            self.error()

    @staticmethod
    def error():
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))

    def add(self, path):
        if self.lib.inotify_add_watch(self.fd, os.fsencode(path), CHANGES) < 0:
            self.error()

    def wait(self, timeout):
        if not select.select([self.fd], [], [], timeout)[0]:
            return 0
        data = os.read(self.fd, 65536)
        offset = flags = 0
        while offset < len(data):
            _, mask, _, length = HEADER.unpack_from(data, offset)
            flags |= mask
            offset += HEADER.size + length
        if flags & OVERFLOW:
            logging.warning('Inotify overflow, reconciling')
        return flags

    def close(self):
        os.close(self.fd)


def _fail(exc):
    raise exc


def _tree(root, excludes):
    source = Inotify()
    try:
        for folder, dirs, _, fd in os.fwalk(root, onerror=_fail, follow_symlinks=False):
            source.add(f'/proc/self/fd/{fd}')
            rel = Path(folder).relative_to(root)
            dirs[:] = [name for name in dirs if str(rel / name) not in excludes]
        return source
    except BaseException:
        source.close()
        raise


def events(root, interval, excludes=()):
    """Arm watches before scanning. Bound bursts to one wakeup per 100 ms."""
    source = None
    rebuild = True
    try:
        while True:
            if rebuild:
                if source:
                    source.close()
                    source = None
                try:
                    source = _tree(root, excludes)
                except OSError:
                    logging.exception('Cannot watch directory tree, falling back to periodic scans')
            yield None
            if not source:
                time.sleep(interval)
                continue
            flags = source.wait(interval)
            if flags:
                time.sleep(0.1)
                # Bound draining so a busy writer cannot starve the scanner.
                for _ in range(8):
                    more = source.wait(0)
                    if not more:
                        break
                    flags |= more
            rebuild = not flags or flags & (DIRECTORY | OVERFLOW | 0x8C00)
    finally:
        if source:
            source.close()
