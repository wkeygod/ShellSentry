"""Preview the real ShellSentry hook without changing your login."""
import argparse
import os
from pathlib import Path
import pty
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--quiet', action='store_true', help='disable the terminal bell')
    parser.add_argument('--warning-only', action='store_true', help='simulate warning without forced exit')
    args = parser.parse_args()
    hook = Path(__file__).resolve().with_name('notice.bash')
    if not hook.is_file():
        parser.error('Run the preview from a ShellSentry checkout with notice.bash')
    print('ShellSentry  /  Local SSH simulation  /  No alerts or blocks', flush=True)
    with tempfile.TemporaryDirectory() as home:
        (Path(home) / 'private').mkdir()
        master, slave = pty.openpty()
        try:
            env = dict(PATH='/usr/bin:/bin', HOME=home, PS1='', TERM='dumb',
                       HOOK=str(hook), COLUMNS=str(shutil.get_terminal_size().columns),
                       SSH_CONNECTION='192.0.2.1 1234 192.0.2.2 22', SSH_TTY=os.ttyname(slave),
                       FOLDER_NOTICE_DIR='private', FOLDER_NOTICE_DEMO='1', FOLDER_NOTICE_LOG='0',
                       FOLDER_NOTICE_BELL=str(int(not args.quiet)),
                       FOLDER_NOTICE_EXIT_SSH=str(int(not args.warning_only)))
            # Only the child gets the simulated SSH terminal. Feed fixed commands
            # so a failed hook cannot leave an interactive shell open.
            os.write(master, b'source "$HOOK" || exit 2\ncd private || exit 2\nexit 0\n')
            child = subprocess.run(['bash', '--noprofile', '--norc', '-i'], env=env,
                                   cwd=home, stdin=slave, capture_output=True, timeout=10)
        finally:
            os.close(slave)
            os.close(master)
    output = child.stderr
    start = output.find(b'\033[1;37;41m')
    if start < 0 or b'[PRIVATE DIRECTORY]' not in output:
        parser.error('The warning did not appear')
    if output[:start].endswith(b'\a'):
        start -= 1
    sys.stdout.buffer.write(output[start:].removesuffix(b'exit 0\nexit\n'))
    sys.stdout.flush()
    if child.returncode != (0 if args.warning_only else 77):
        parser.error(f'Unexpected child exit status {child.returncode}')
    print('Preview complete. ' + ('The shell stayed open through the warning.'
          if args.warning_only else 'The simulated SSH shell closed (exit 77).'))


if __name__ == '__main__':
    main()
