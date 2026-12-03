#!/usr/bin/env python3
"""Preflight both Cargo graphs and detect lockfile mutation around a command.

For cargo-fuzz versions that lack --locked, this is a detection guard, not an
atomic guarantee that an unlocked Cargo invocation cannot transiently resolve.
"""
import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCKS = [ROOT / 'Cargo.lock', ROOT / 'fuzz/Cargo.lock']


def guarded(command, cwd, locks=LOCKS, runner=subprocess.run):
    before = {p: p.read_bytes() for p in locks}
    try:
        returncode = runner(command, cwd=cwd, check=False).returncode
    finally:
        changed = [str(p) for p, data in before.items() if not p.is_file() or p.read_bytes() != data]
        if changed:
            print('Unexpected lockfile mutation: ' + ', '.join(changed), file=sys.stderr)
    return 1 if changed else returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fuzz', action='store_true')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        parser.error('command required after --')
    cwd = ROOT / 'fuzz' if args.fuzz else ROOT
    try:
        # Use the same selected toolchain and working directory as the guarded command.
        for manifest in (ROOT / 'Cargo.toml', ROOT / 'fuzz/Cargo.toml'):
            result = guarded(['cargo', 'metadata', '--locked', '--format-version', '1', '--manifest-path', str(manifest)], cwd, runner=lambda *a, **kw: subprocess.run(*a, **kw, stdout=subprocess.DEVNULL))
            if result:
                return result
        return guarded(command, cwd)
    except OSError as e:
        print(f'Locked command blocked: {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
