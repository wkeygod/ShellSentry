def changes(old, new):
    return {k: 'added' if k not in old else 'deleted' if k not in new else 'modified'
            for k in sorted(old.keys() | new.keys()) if old.get(k) != new.get(k)}


def authenticated(path, keyring, pin):
    """Verify the exact bytes consumed. Supply a dedicated public-only keyring."""
    import hashlib
    import json
    import subprocess

    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != pin.read_text().strip():
        raise ValueError('Baseline differs from the approved release')
    subprocess.run(['gpgv', '--keyring', str(keyring.resolve(strict=True)),
                    str(path.with_suffix('.json.sig')), '-'], input=data,
                   check=True, timeout=30, stderr=subprocess.DEVNULL)
    return json.loads(data)
