#!/usr/bin/env python3
"""Static lock policy, not a substitute for Cargo's resolver or binary SBOM."""
import argparse
import json
from pathlib import Path
import tomllib
from security_baseline import ROOT, inspect

# Versions and source integrity of security-critical shared packages must agree.
# This does not imply feature equivalence or compare platform-only packages.
CRITICAL = {
    'arti-client', 'tor-keymgr', 'tor-key-forge', 'ssh-key-fork-arti',
    'crypto-bigint', 'elliptic-curve', 'rsa', 'p256', 'p384', 'p521',
    'openmls', 'openmls_rust_crypto', 'openmls_traits', 'ml-kem', 'ml-dsa',
    'snow', 'libp2p', 'libp2p-identity', 'rusqlite', 'libsqlite3-sys',
    'chacha20poly1305', 'argon2', 'hkdf', 'hmac', 'sha2', 'zeroize',
    'getrandom', 'rand', 'rand_core', 'rustls', 'rustls-webpki', 'ring',
    'tokio', 'aead', 'aes-gcm', 'curve25519-dalek', 'ed25519-dalek',
    'hpke', 'x25519-dalek', 'subtle', 'ctutils', 'constant_time_eq',
}


def identity_sets(path):
    packages = tomllib.loads(path.read_text())['package']
    if not packages:
        raise ValueError(f'empty package list: {path}')
    result = {}
    for p in packages:
        key = (p['version'], p.get('source', ''), p.get('checksum', ''))
        if key in result.setdefault(p['name'], set()):
            raise ValueError(f'duplicate package identity: {p["name"]}')
        result[p['name']].add(key)
    return result


def compare(root, fuzz, names):
    return {name: {'root': sorted(root[name]), 'fuzz': sorted(fuzz[name])}
            for name in sorted(root.keys() & fuzz.keys() & names)
            if root[name] != fuzz[name]}


def report(root):
    base = inspect(root)
    a = identity_sets(root / 'Cargo.lock')
    b = identity_sets(root / 'fuzz/Cargo.lock')
    critical = CRITICAL | set(base['workspace_exact_pins']) | {
        n for n in a.keys() | b.keys() if n.startswith('tor-')}
    differences = compare(a, b, critical)
    return {
        'scope': 'Static lockfile identities, exact pins and SBOM digests; feature and target equivalence not established',
        'critical_shared_identity_differences': differences,
        'all_shared_identity_differences': compare(a, b, a.keys() | b.keys()),
        'manifest_exact_pins_missing_for_present_packages': base['manifest_exact_pins_missing_for_present_packages'],
        'sbom_digest_matches': {k: v['sbom_digest_matches'] for k, v in base['graphs'].items()},
        'passed': not differences and not any(base['manifest_exact_pins_missing_for_present_packages'].values()) and all(v['sbom_digest_matches'] for v in base['graphs'].values()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        result = report(ROOT)
        content = json.dumps(result, sort_keys=True, indent=2) + '\n'
        if args.output:
            args.output.write_text(content)
        else:
            print(content, end='')
        return 0 if result['passed'] else 1
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f'Lock policy failed: {e}')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
