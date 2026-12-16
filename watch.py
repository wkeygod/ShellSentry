"""Visible foreground file integrity monitor for one directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import smtplib
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage


def snapshot(root):
    result = {}
    def fail(error):
        raise error

    for folder, dirs, files, fd in os.fwalk(root, follow_symlinks=False, onerror=fail):
        for name in dirs + files:
            key = str((Path(folder) / name).relative_to(root))
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            mode = info.st_mode
            digest = None
            if stat.S_ISREG(mode):
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                with os.fdopen(os.open(name, flags, dir_fd=fd), 'rb') as stream:
                    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                        raise OSError('File changed during scan')
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            elif stat.S_ISLNK(mode):
                digest = os.readlink(name, dir_fd=fd)
            result[key] = [mode, info.st_uid, info.st_gid, digest]
    return result


def changes(old, new):
    return {k: 'added' if k not in old else 'deleted' if k not in new else 'modified'
            for k in sorted(old.keys() | new.keys()) if old.get(k) != new.get(k)}


def backup(root, state, recipient):
    if not re.fullmatch(r'[a-fA-F0-9]{40}|[a-fA-F0-9]{64}', recipient):
        raise ValueError('Expected full GPG fingerprint')
    now = int(time.time())
    if any(now - p.stat().st_mtime < 10800 for p in state.glob('snapshot-*.gpg')):
        return
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        out = Path(tmp) / 'archive.gpg'
        with subprocess.Popen(['tar', '-C', root, '-czf', '-', '.'], stdout=subprocess.PIPE) as tar:
            try:
                subprocess.run(['gpg', '--batch', '--trust-model', 'always', '--recipient', recipient,
                                '--output', out, '--encrypt'], stdin=tar.stdout, check=True)
            finally:
                tar.stdout.close()
            if tar.wait():
                raise OSError('Incomplete archive')
        out.rename(state / f'snapshot-{now}.gpg')


def notify(message, subject='ShellSentry'):
    email = os.getenv('NOTICE_EMAIL')
    token = os.getenv('NOTICE_BOT_TOKEN')
    chat = os.getenv('NOTICE_CHAT_ID')
    failures = []
    if email:
        mail = EmailMessage()
        mail['To'] = email
        mail['Subject'] = subject
        mail.set_content(message)
        try:
            send_mail(mail)
        except (OSError, smtplib.SMTPException, subprocess.SubprocessError, ValueError):
            failures.append('email')
    if token or chat:
        try:
            if not chat or not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', token or ''):
                raise ValueError()
            text = (subject + '\n' + message)[:4000]
            data = urllib.parse.urlencode({'chat_id': chat, 'text': text}).encode()
            with urllib.request.urlopen(f'https://api.telegram.org/bot{token}/sendMessage', data, timeout=15) as res:
                if not json.load(res).get('ok'):
                    raise ValueError()
        except (OSError, ValueError):
            failures.append('Telegram')
    if failures:
        print('Delivery failed for ' + ', '.join(failures), file=sys.stderr, flush=True)
    return not failures


def send_mail(mail):
    """Through an SMTP account when NOTICE_SMTP_HOST is set (port 465 SSL, else STARTTLS), else local sendmail."""
    host = os.getenv('NOTICE_SMTP_HOST')
    if not host:
        subprocess.run(['/usr/sbin/sendmail', '-i', '-t'], input=mail.as_bytes(), check=True, timeout=30)
        return
    port = int(os.getenv('NOTICE_SMTP_PORT') or 465)
    user = os.getenv('NOTICE_SMTP_USER', '')
    mail['From'] = os.getenv('NOTICE_FROM') or user
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, timeout=30)
    else:
        server = smtplib.SMTP(host, port, timeout=30)
        server.starttls()
    with server:
        if user:
            server.login(user, os.getenv('NOTICE_SMTP_PASSWORD', ''))
        server.send_message(mail)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--state', required=True, type=Path)
    parser.add_argument('--interval', type=int, default=60)
    parser.add_argument('--recipient', help='Verified GPG public key fingerprint')
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    root = args.directory.resolve(strict=True)
    state = args.state.resolve()
    if not root.is_dir() or root == Path('/') or state.is_relative_to(root) or args.interval < 5:
        parser.error('Choose a folder, separate state directory and interval of at least 5 seconds')
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        parser.error('Use a private state directory owned by you (mode 700)')
    baseline = state / 'baseline.json'
    if not baseline.exists():
        initial = snapshot(root)
        with baseline.open('x') as stream:
            json.dump([str(root), initial], stream)
        print('Baseline created. Verify the starting files before trusting it.', flush=True)
    saved, original = json.loads(baseline.read_text())
    if saved != str(root):
        parser.error('State directory belongs to a different folder')
    last = original
    while True:
        current = snapshot(root)
        diff = changes(original, current)
        if current != last:
            print(json.dumps(diff, sort_keys=True), flush=True)
            counts = [f'{list(diff.values()).count(kind)} {kind}' for kind in ('added', 'modified', 'deleted')]
            notify('ShellSentry — ' + ', '.join(counts))
        if diff and args.recipient:
            try:
                backup(root, state, args.recipient)
            except (OSError, subprocess.SubprocessError):
                print('Backup failed. Check tar and GPG.', file=sys.stderr, flush=True)
        if args.once:
            return int(bool(diff))
        last = current
        time.sleep(args.interval)


if __name__ == '__main__':
    sys.exit(main())
