"""ShellSentry file integrity and encrypted snapshot checks."""
import argparse
from collections import Counter
import json
import logging
import os
from pathlib import Path
import subprocess
import threading
import time

from .backup import backup, verify
from .diff import authenticated, changes
from .events import events
from .logging_setup import configure
from .notify import Dispatcher
from .scanner import snapshot


def save(path, record):
    with path.open('x') as stream:
        json.dump(record, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())


def report_backup(root, state, recipient, dispatcher):
    try:
        backup(root, state, recipient)
    except Exception as exc:
        logging.error('Backup failed (%s)', type(exc).__name__)
        dispatcher.send('ShellSentry backup failed', type(exc).__name__)


def monitor(args, root, state, original, excludes):
    legacy = args.command == 'legacy'
    if not legacy:
        configure(None if args.dry_run else state / 'monitor.log')
    dispatcher = None if args.dry_run else Dispatcher(state=state)
    worker = None
    last = original
    try:
        for _ in ([None] if args.once else events(root, args.interval, excludes)):
            try:
                current = snapshot(root, excludes)
            except OSError as exc:
                if args.once:
                    raise
                logging.error('Scan incomplete (%s)', type(exc).__name__)
                if dispatcher:
                    dispatcher.send('ShellSentry scan incomplete', type(exc).__name__)
                time.sleep(1)
                continue
            diff = changes(original, current)
            if current != last:
                if legacy:
                    print(json.dumps(diff, sort_keys=True), flush=True)
                else:
                    logging.warning('Integrity change', extra={'fields': {'changes': diff}})
                if dispatcher:
                    counts = Counter(diff.values())
                    summary = ', '.join(f'{counts[k]} {k}' for k in ('added', 'modified', 'deleted'))
                    dispatcher.send('ShellSentry integrity', f'{root}: {summary}')
            if dispatcher:
                dispatcher.heartbeat()
                if diff and args.recipient and not (worker and worker.is_alive()):
                    worker = threading.Thread(target=report_backup, daemon=True,
                                              args=(root, state, args.recipient, dispatcher))
                    worker.start()
            if args.once:
                if worker:
                    worker.join()
                return int(bool(diff))
            last = current
    finally:
        if dispatcher:
            dispatcher.close()


def run(args):
    if args.command == 'recover-check':
        from .recovery import check
        check(args.remote, args.digest)
        print(json.dumps({'remote_archive_readable': True}))
        return 0
    state = args.state.resolve()
    if args.command == 'verify':
        print(json.dumps({'verified_archives': verify(state)}))
        return 0
    root = args.directory.resolve(strict=True)
    if not root.is_dir() or root == Path('/') or state.is_relative_to(root) or args.interval < 5:
        raise ValueError('Choose a folder, separate state and interval of at least 5 seconds')
    if args.command in ('baseline', 'legacy') and not args.dry_run:
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = state.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('Use a private state directory owned by you (mode 700)')
    path = state / 'baseline.json'
    if args.command == 'baseline':
        excludes = sorted(set(args.exclude))
        save(path, dict(root=str(root), excludes=excludes, files=snapshot(root, excludes)))
        print('Baseline candidate created. Verify and sign offline before starting.')
        return 0
    if args.command == 'legacy':
        excludes = ()
        if not path.exists() and not args.dry_run:
            save(path, [str(root), snapshot(root)])
            print('Unsigned demonstration baseline created.', flush=True)
        saved, original = json.loads(path.read_text())
    else:
        keyring = args.keyring.resolve(strict=True)
        if keyring.is_relative_to(root) or keyring.is_relative_to(state):
            raise ValueError('Keep the trusted keyring outside the watched tree and mutable state')
        pin = keyring.with_name('baseline.sha256').resolve(strict=True)
        if pin.is_relative_to(root) or pin.is_relative_to(state):
            raise ValueError('Keep the release digest outside writable state and the project')
        record = authenticated(path, keyring, pin)
        saved, original, excludes = record['root'], record['files'], tuple(record['excludes'])
    if saved != str(root):
        raise ValueError('Baseline belongs to another directory')
    if args.command == 'status':
        diff = changes(original, snapshot(root, excludes))
        print(json.dumps({'signature': 'valid', 'changes': diff}, sort_keys=True))
        return int(bool(diff))
    return monitor(args, root, state, original, excludes)


def main(argv=None, legacy=False):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    if not legacy:
        recovery = subs.add_parser('recover-check', help='run only on the recovery host')
        recovery.add_argument('--remote', required=True)
        recovery.add_argument('--digest', required=True)
    for name in (['legacy'] if legacy else ['baseline', 'start', 'status', 'verify']):
        sub = subs.add_parser(name)
        sub.add_argument('--state', required=True, type=Path)
        sub.set_defaults(interval=60, dry_run=False)
        if name != 'verify':
            sub.add_argument('directory', type=Path)
        if name == 'baseline':
            sub.add_argument('--exclude', action='append', default=[])
        if name in ('start', 'status'):
            sub.add_argument('--keyring', type=Path, required=True)
        if name in ('start', 'legacy'):
            sub.add_argument('--once', action='store_true')
            sub.add_argument('--interval', type=int, default=60)
            sub.add_argument('--recipient', default=os.getenv('SNAPSHOT_RECIPIENT') or None)
            sub.add_argument('--dry-run', action='store_true')
    args = parser.parse_args(argv)
    try:
        return run(args)
    except subprocess.SubprocessError:
        parser.error('Recovery check failed' if args.command == 'recover-check' else 'Baseline signature verification failed')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
