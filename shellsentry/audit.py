"""Follow audit.log and numeric auditd rotations using a durable byte cursor."""
import json
import logging
import os
from pathlib import Path
import tempfile

from .events import Inotify


def _save(cursor, position):
    with tempfile.NamedTemporaryFile(dir=cursor.parent, delete=False, mode='w') as tmp:
        json.dump(position, tmp)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, cursor)


def _logs(path):
    logs = []
    for candidate in path.parent.iterdir():
        suffix = candidate.name.removeprefix(path.name + '.')
        if candidate.name.startswith(path.name + '.') and suffix.isdecimal():
            logs.append((int(suffix), candidate))
    return [p for _, p in sorted(logs, reverse=True)] + [path]


def _identity(stream):
    info = os.fstat(stream.fileno())
    return [info.st_dev, info.st_ino]


def _drain(watcher, stream):
    while True:
        pos = stream.tell()
        line = stream.readline()
        if not line.endswith(b'\n'):
            stream.seek(pos)
            break
        watcher.feed(line.decode('utf-8', errors='replace'))
    watcher.finish()


def follow(watcher, path, state):
    """First launch tails new records. Subsequent launches resume from disk."""
    path = Path(path)
    cursor = Path(state) / 'audit-cursor.json' if state else None
    saved = None
    if cursor:
        cursor.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if cursor.exists():
            saved = json.loads(cursor.read_text())
    source = Inotify()
    stream = None
    try:
        source.add(path.parent)
        while True:
            try:
                current = path.stat()
                if stream and _identity(stream) != [current.st_dev, current.st_ino]:
                    _drain(watcher, stream)
                    saved = _identity(stream) + [stream.tell()]
                    stream.close()
                    stream = None
                if not stream:
                    if saved:
                        pending = []
                        for candidate in reversed(_logs(path)):
                            info = candidate.stat()
                            pending.append(candidate)
                            if [info.st_dev, info.st_ino] == saved[:2]:
                                break
                        else:
                            logging.error('Audit cursor missing from retained logs, possible event loss')
                            pending = [path]
                        for candidate in reversed(pending):
                            stream = candidate.open('rb')
                            if _identity(stream) == saved[:2]:
                                stream.seek(saved[2])
                            if candidate != path:
                                _drain(watcher, stream)
                                stream.close()
                                stream = None
                    else:
                        stream = path.open('rb')
                        stream.seek(0, os.SEEK_END)
                if os.fstat(stream.fileno()).st_size < stream.tell():
                    logging.warning('Audit log truncated, restarting at byte zero')
                    stream.seek(0)
                _drain(watcher, stream)
                position = _identity(stream) + [stream.tell()]
                if cursor and position != saved:
                    _save(cursor, position)
                saved = position
            except FileNotFoundError:
                logging.warning('Audit file missing during rotation, retrying')
            else:
                watcher.tick()
            source.wait(1)
    finally:
        if stream:
            stream.close()
        source.close()
