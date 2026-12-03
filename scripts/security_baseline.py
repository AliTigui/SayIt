#!/usr/bin/env python3
"""Read-only lockfile/SBOM inventory; not Cargo resolution or an advisory audit."""
import argparse
import hashlib
import json
from pathlib import Path
import tomllib
from collections import defaultdict

ROOT = Path(__file__).resolve().parents[1]


def inspect(root):
    graphs = {}
    versions = {}
    for label, relative in [('root', 'Cargo.lock'), ('fuzz', 'fuzz/Cargo.lock')]:
        data = (root / relative).read_bytes()
        pkgs = tomllib.loads(data.decode())['package']
        v = defaultdict(set)
        reverse = defaultdict(list)
        for p in pkgs:
            v[p['name']].add(p['version'])
            for dep in p.get('dependencies', []):
                reverse[dep.split()[0]].append({'parent': p['name'], 'version': p['version'], 'dependency': dep})
        versions[label] = {n: sorted(s) for n, s in v.items()}
        digest = hashlib.sha256(data).hexdigest()
        sbom = json.loads((root / 'sbom' / f'{label}.spdx.json').read_text())
        sbom_digest = sbom['documentNamespace'].rsplit(':', 1)[-1]
        graphs[label] = {'lock_sha256': digest, 'package_entries': len(pkgs), 'registry_entries': sum('source' in p for p in pkgs), 'sbom_entries': len(sbom['packages']), 'sbom_lock_digest': sbom_digest, 'sbom_digest_matches': digest == sbom_digest, 'versions': versions[label], 'reverse_edges': {n: reverse[n] for n in ('crypto-bigint', 'rsa', 'elliptic-curve', 'ssh-key-fork-arti', 'p256', 'p384', 'p521')}}
    shared = sorted(versions['root'].keys() & versions['fuzz'].keys())
    manifest = tomllib.loads((root / 'Cargo.toml').read_text())
    pins = {n: x['version'][1:] if isinstance(x, dict) else x[1:] for n, x in manifest['workspace']['dependencies'].items() if (isinstance(x, dict) and x.get('version', '').startswith('=')) or (isinstance(x, str) and x.startswith('='))}
    mismatches = {n: {k: versions[k][n] for k in graphs} for n in shared if versions['root'][n] != versions['fuzz'][n]}
    absent_pins = {k: {n: {'expected': ver, 'locked': versions[k][n]} for n, ver in pins.items() if n in versions[k] and ver not in versions[k][n]} for k in graphs}
    return {'scope': 'Static inventory only: no feature, target, runtime or advisory resolution', 'workspace_members': manifest['workspace']['members'], 'workspace_exact_pins': pins, 'graphs': graphs, 'shared_name_version_set_differences': mismatches, 'manifest_exact_pins_missing_for_present_packages': absent_pins}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--check', action='store_true', help='Fail if a known SBOM digest or exact-pin mismatch is present')
    args = parser.parse_args()
    report = inspect(ROOT)
    out = json.dumps(report, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.write_text(out)
    else:
        print(out, end='')
    if args.check and (any(not g['sbom_digest_matches'] for g in report['graphs'].values()) or any(report['manifest_exact_pins_missing_for_present_packages'].values())):
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
