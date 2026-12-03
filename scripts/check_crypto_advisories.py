#!/usr/bin/env python3
"""Conservative offline gate for two known advisories; not a full RustSec audit.

Checks all lock entries, including optional/target-specific packages, and rejects
prereleases for these two packages. Cargo audit/deny and builds remain required.
"""
import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = {
    'crypto-bigint': ('RUSTSEC-2026-0387', (0, 7, 6)),
    'rsa': ('RUSTSEC-2023-0071', (0, 10, 0)),
}
STABLE = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')


def patched(version, minimum):
    match = STABLE.fullmatch(version)
    return bool(match and tuple(map(int, match.groups())) >= minimum)


def inspect(root):
    report = {'scope': 'Known advisory version floors and deny exceptions only; no runtime or full database assessment', 'locks': {}, 'errors': []}
    for relative in ('Cargo.lock', 'fuzz/Cargo.lock'):
        packages = tomllib.loads((root / relative).read_text())['package']
        if not isinstance(packages, list) or not packages:
            raise ValueError(f'{relative}: empty or invalid package inventory')
        entries = []
        for package in packages:
            name, version = package['name'], package['version']
            if not isinstance(name, str) or not isinstance(version, str):
                raise ValueError(f'{relative}: invalid package identity')
            if name not in RULES:
                continue
            advisory, minimum = RULES[name]
            ok = patched(version, minimum)
            parents = sorted({f"{p['name']} {p['version']}" for p in packages for dep in p.get('dependencies', []) if dep == name or dep == f'{name} {version}' or dep.startswith(f'{name} {version} (')})
            entry = {'name': name, 'version': version, 'source': package.get('source', 'local'), 'advisory': advisory, 'minimum_stable': '.'.join(map(str, minimum)), 'passes_version_floor': ok, 'lock_parents': parents}
            entries.append(entry)
            if not ok:
                report['errors'].append(f'{relative}: {advisory}: {name} {version} does not meet stable version floor {entry["minimum_stable"]}')
        report['locks'][relative] = entries
    config = tomllib.loads((root / 'deny.toml').read_text())
    advisory_config = config['advisories']
    if advisory_config.get('ignore', []) != []:
        report['errors'].append('deny.toml: advisory exceptions are not authorized by current policy')
    report['pass'] = not report['errors']
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        report = inspect(args.root)
        content = json.dumps(report, indent=2, sort_keys=True) + '\n'
        if args.output:
            args.output.write_text(content)
        else:
            print(content, end='')
        return 0 if report['pass'] else 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f'Cannot validate dependency policy: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
