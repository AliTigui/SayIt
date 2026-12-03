#!/usr/bin/env python3
"""Check audit reference anchors and snapshot bytes, not authenticity or security."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'audit/SNAPSHOT.json'
STATUSES = {'SOURCE_ONLY', 'LOCAL_FIXTURE_ONLY', 'BLOCKED', 'NOT_ESTABLISHED', 'REQUIRES_EXTERNAL_VALIDATION'}


def safe_path(root, name):
    p = Path(name)
    if p.is_absolute() or '..' in p.parts or not p.parts:
        raise ValueError(f'unsafe path: {name}')
    target = root / p
    if any(x.is_symlink() for x in (target, *target.parents) if x != root and root in x.parents):
        raise ValueError(f'symlink: {name}')
    if not target.is_file():
        raise ValueError(f'missing file: {name}')
    return target


def validate_claims(root):
    claims = json.loads(safe_path(root, 'audit/claims.json').read_text())
    seen = set()
    for c in claims:
        if c['id'] in seen or c['status'] not in STATUSES:
            raise ValueError(f'invalid claim: {c["id"]}')
        seen.add(c['id'])
        if not all(c[k] for k in ('claim', 'source', 'evidence', 'acceptance', 'limitations')):
            raise ValueError(f'incomplete claim: {c["id"]}')
        for a in c['source']:
            lines = safe_path(root, a['path']).read_text().splitlines()
            n = a['line']
            if not isinstance(n, int) or not 1 <= n <= len(lines) or not a['anchor'] or a['anchor'] not in lines[n-1]:
                raise ValueError(f'stale anchor: {c["id"]}: {a["path"]}:{n}')
        for e in c['evidence']:
            safe_path(root, e)
    if not seen:
        raise ValueError('empty claims')
    return len(seen)


def inventory(root):
    files = {}
    for p in sorted(root.rglob('*')):
        rel = p.relative_to(root)
        if set(rel.parts) & {'.git', '__pycache__', 'target', '.pytest_cache'} or rel.as_posix() == MANIFEST:
            continue
        if p.is_symlink():
            raise ValueError(f'symlink: {rel}')
        if p.is_file():
            files[rel.as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return files


def verify(root):
    n = validate_claims(root)
    expected = json.loads(safe_path(root, MANIFEST).read_text())['sha256']
    actual = inventory(root)
    if actual != expected:
        missing = sorted(expected.keys()-actual.keys())
        extra = sorted(actual.keys()-expected.keys())
        changed = sorted(k for k in actual.keys() & expected.keys() if actual[k] != expected[k])
        raise ValueError(f'inventory mismatch missing={missing} extra={extra} changed={changed}')
    return n, len(actual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['create', 'verify', 'claims'])
    args = parser.parse_args()
    try:
        if args.mode == 'create':
            n = validate_claims(ROOT)
            files = inventory(ROOT)
            (ROOT / MANIFEST).write_text(json.dumps({'algorithm':'SHA-256', 'scope':'all snapshot files except manifest and transient build/cache/Git dirs', 'sha256':files}, indent=2)+'\n')
            print(f'Created inventory: {len(files)} files, {n} claims')
        elif args.mode == 'verify':
            n, count = verify(ROOT)
            print(f'PASS: {n} claims and {count} file hashes match (not authenticity)')
        else:
            print(f'PASS: {validate_claims(ROOT)} claim references')
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print(f'FAIL: {exc}')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
