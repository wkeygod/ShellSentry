import hashlib
import os
from pathlib import Path
import stat


def snapshot(root, excludes=()):
    """Skip exact root-relative entries, pruning excluded directories."""
    root = Path(root)
    excluded = set(excludes)
    for item in excluded:
        path = Path(item)
        if path.is_absolute() or '..' in path.parts or not path.parts or str(path) != item:
            raise ValueError('Exclusions must be canonical relative paths')
    result = {}
    def fail(error):
        raise error

    for folder, dirs, files, fd in os.fwalk(root, follow_symlinks=False, onerror=fail):
        relative = Path(folder).relative_to(root)
        dirs[:] = [d for d in dirs if str(relative / d) not in excluded]
        for name in dirs + files:
            key = str((Path(folder) / name).relative_to(root))
            if key in excluded:
                continue
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            mode = info.st_mode
            digest = None
            if stat.S_ISREG(mode):
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                with os.fdopen(os.open(name, flags, dir_fd=fd), 'rb') as stream:
                    if not os.path.samestat(info, os.fstat(stream.fileno())):
                        raise OSError('File changed during scan')
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            elif stat.S_ISLNK(mode):
                digest = os.readlink(name, dir_fd=fd)
            result[key] = [mode, info.st_uid, info.st_gid, digest]
    return result
