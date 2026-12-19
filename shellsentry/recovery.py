"""Run only on a recovery machine with an independently approved digest."""
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path


def check(remote, expected):
    if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*:[^\r\n]+\.gpg', remote):
        raise ValueError('Expected a named rclone remote and encrypted archive path')
    if not re.fullmatch('[a-f0-9]{64}', expected):
        raise ValueError('Expected a trusted lowercase SHA-256 digest')
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / 'snapshot.gpg'
        subprocess.run(['rclone', 'copyto', remote, str(archive)], check=True,
                       timeout=10800, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        with archive.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
                raise ValueError('Remote ciphertext differs from approved digest')
        # Never extract paths or persist plaintext, even for a failed check.
        with subprocess.Popen(['gpg', '--batch', '--no-tty', '--pinentry-mode', 'error',
                               '--decrypt', str(archive)], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL) as decrypt:
            try:
                subprocess.run(['tar', '-tzf', '-'], stdin=decrypt.stdout,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               check=True, timeout=10800)
                decrypt.stdout.close()
                if decrypt.wait(timeout=60):
                    raise ValueError('GPG verification failed')
            except BaseException:
                decrypt.kill()
                raise
