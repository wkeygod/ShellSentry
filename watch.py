"""Compatibility entry point for unsigned local demonstration baselines."""
import sys

from shellsentry.backup import backup
from shellsentry.cli import main
from shellsentry.diff import changes
from shellsentry.notify import notify, send_mail
from shellsentry.scanner import snapshot


if __name__ == '__main__':
    sys.exit(main(['legacy', *sys.argv[1:]], legacy=True))
