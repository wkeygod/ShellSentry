"""Serialize encrypted snapshots and check ciphertext integrity without private keys."""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import pwd
import re
import shlex
import socket
import subprocess
import tempfile
import threading
import time

STATE = '/var/lib/shellsentry'
HOST = socket.gethostname()
TELEGRAM_PART = 45 * 1024 * 1024


@contextmanager
def locked(state):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = state.stat()
    if state.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError('Expected private state directory')
    with (state / '.backup.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def digest(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError('Missing or empty snapshot')
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def checksum(path):
    return path.with_suffix('.gpg.sha256')


def verify(state):
    state = Path(state)
    archives = [*state.glob('snapshot-*.gpg'), *(state / 'snapshots').glob('shellsentry-*.gpg')]
    if not archives:
        raise FileNotFoundError('No encrypted snapshots')
    for archive in archives:
        if digest(archive) != checksum(archive).read_text().strip():
            raise ValueError(f'Snapshot checksum mismatch: {archive.name}')
    return len(archives)


def create(paths, out, recipient, remote):
    if not re.fullmatch(r'[a-fA-F0-9]{40}|[a-fA-F0-9]{64}', recipient):
        raise ValueError('Expected full GPG fingerprint')
    if not paths or any(not Path(p).is_absolute() or not Path(p).exists()
                        or out.resolve().is_relative_to(Path(p).resolve()) for p in paths):
        raise ValueError('Missing source or overlapping snapshot directory')
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        staged = Path(tmp) / out.name
        sources = [str(p).lstrip('/') for p in paths]
        with subprocess.Popen(['tar', '-C', '/', '-czf', '-', '--', *sources],
                              stdout=subprocess.PIPE) as tar:
            try:
                subprocess.run(['gpg', '--batch', '--trust-model', 'always', '--recipient', recipient,
                                '--output', str(staged), '--encrypt'], stdin=tar.stdout,
                               check=True, timeout=10800)
                tar.stdout.close()
                if tar.wait(timeout=60):
                    raise OSError('Incomplete archive')
            except BaseException:
                tar.kill()
                raise
        checksum(staged).write_text(digest(staged) + '\n')
        checksum(staged).replace(checksum(out))
        staged.replace(out)
    if remote:
        if remote.startswith('-') or ':' not in remote:
            raise ValueError('Expected rclone remote')
        for file in (out, checksum(out)):
            subprocess.run(['rclone', 'copy', '--immutable', '--checksum', str(file), remote],
                           check=True, timeout=10800, stderr=subprocess.DEVNULL)


def backup(root, state, recipient):
    with locked(state):
        if any(time.time() - p.stat().st_mtime < 10800 for p in state.glob('snapshot-*.gpg')):
            return
        create([root], state / f'snapshot-{time.time_ns()}.gpg', recipient, os.getenv('RCLONE_REMOTE'))


def split_file(path, size=TELEGRAM_PART):
    """The file itself when small enough, else parts name.001, name.002... (join: cat name.0* > name)."""
    if os.path.getsize(path) <= size:
        return [path]
    parts = []
    with open(path, 'rb') as src:
        while True:
            chunk = src.read(size)
            if not chunk:
                break
            part = f'{path}.{len(parts) + 1:03d}'
            with open(part, 'wb') as out:
                out.write(chunk)
            parts.append(part)
    return parts


def telegram_file(path, caption):
    token, chat = os.getenv('NOTICE_BOT_TOKEN', ''), os.getenv('NOTICE_CHAT_ID', '')
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', token) or not chat:
        return False
    try:                       # curl reads the address with the token from stdin: it never shows in the process list
        out = subprocess.run(['curl', '-q', '-sS', '-m', '1200', '-K', '-', '--form-string', f'chat_id={chat}',
                              '--form-string', f'caption={caption[:1000]}', '-F', f'document=@{path}'],
                             input=f'url = "https://api.telegram.org/bot{token}/sendDocument"\n',
                             capture_output=True, text=True, timeout=1300).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return '"ok":true' in out


class Backup:
    """A backup the moment a session reaches the folder, at most one every BACKUP_GAP_MINUTES (default 10).
    BACKUP_COMMAND = your own backup command (run as BACKUP_USER when set); otherwise, with SNAPSHOT_RECIPIENT (a GPG
    key fingerprint), an encrypted copy of WATCH_DIRS and SNAPSHOT_INCLUDE, after BACKUP_PRE_COMMAND (a database dump
    for example), sent to Telegram (in 45 MB parts) and to RCLONE_REMOTE, the last SNAPSHOT_KEEP kept here."""

    def __init__(self, cfg):
        self.command = cfg.get('BACKUP_COMMAND', '')
        self.user = cfg.get('BACKUP_USER', '')
        self.recipient = cfg.get('SNAPSHOT_RECIPIENT', '')
        if self.recipient and not re.fullmatch(r'[a-fA-F0-9]{40}|[a-fA-F0-9]{64}', self.recipient):
            raise SystemExit('SNAPSHOT_RECIPIENT: give the full fingerprint of a GPG public key')
        self.pre = cfg.get('BACKUP_PRE_COMMAND', '')
        self.paths = [d for d in cfg.get('WATCH_DIRS', '').split(':') + cfg.get('SNAPSHOT_INCLUDE', '').split(':')
                      if d.startswith('/')]
        self.remote = cfg.get('RCLONE_REMOTE', '')
        self.keep = int(cfg.get('SNAPSHOT_KEEP') or 10)
        if self.keep < 1:
            raise ValueError('SNAPSHOT_KEEP must be positive')
        self.gap = float(cfg.get('BACKUP_GAP_MINUTES') or 10) * 60
        self.state = Path(cfg.get('STATE_DIR') or STATE)
        self.last, self.running = 0.0, None

    @property
    def enabled(self):
        return bool(self.command or self.recipient)

    def start(self, report):
        """Starts it in the background; returns the sentence for the alert."""
        if not self.enabled:
            return ''
        if self.running and self.running.is_alive():
            return 'Backup: one is already running.'
        if time.time() - self.last < self.gap:
            return f'Backup: the last one started less than {int(self.gap // 60)} minutes ago.'
        self.last = time.time()
        self.running = threading.Thread(target=self.run, args=(report,), daemon=True)
        self.running.start()
        return 'Backup: started now.'

    def run(self, report):
        try:
            with locked(self.state):
                result = self.run_command() if self.command else self.snapshot()
        except Exception as exc:
            self.last = 0
            result = ('Backup FAILED', type(exc).__name__)
        report(*result)

    def run_command(self):
        argv = shlex.split(self.command)
        cwd = None
        if self.user:
            cwd = pwd.getpwnam(self.user).pw_dir
            argv = ['runuser', '-u', self.user, '--', 'env', '-i', f'HOME={cwd}',
                    f'USER={self.user}', f'LOGNAME={self.user}', 'PATH=/usr/local/bin:/usr/bin:/bin'] + argv
        with open(self.state / 'backup.log', 'a', encoding='utf-8') as log:
            subprocess.run(argv, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                           cwd=cwd, timeout=10800, check=True)
        return 'Backup finished (exit 0)', 'Command exit 0. See private backup.log.'

    def snapshot(self):
        if self.pre:
            subprocess.run(self.pre, shell=True, check=True, timeout=1800, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        name = f'shellsentry-{HOST}-{time.time_ns()}.tar.gz.gpg'
        out = self.state / 'snapshots' / name
        out.parent.mkdir(mode=0o700, exist_ok=True)
        create(self.paths, out, self.recipient, self.remote)
        if os.getenv('NOTICE_BOT_TOKEN'):
            with tempfile.TemporaryDirectory(dir=self.state) as tmp:
                link = Path(tmp) / name
                os.link(out, link)
                parts = split_file(str(link))
                if not all(telegram_file(p, f'{name} part {i}/{len(parts)}')
                           for i, p in enumerate(parts, 1)):
                    raise OSError('Telegram upload failed')
        old = sorted(out.parent.glob('shellsentry-*.gpg'), key=lambda p: p.stat().st_mtime_ns)
        for file in old[:-self.keep]:
            if file != out:
                file.unlink()
                checksum(file).unlink(missing_ok=True)
        return 'Backup made', f'{name} ({out.stat().st_size} bytes)'
