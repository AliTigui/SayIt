"""Build and verify a complete flat release inventory signed by OpenSSL Ed25519.
Trust the public key and expected release identity via an independent channel.
"""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

MANIFEST = 'RELEASE-MANIFEST.json'
SIGNATURE = 'RELEASE-MANIFEST.sig'
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]*\Z')
SHA = re.compile(r'[a-f0-9]{40}\Z')


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def inventory(directory):
    result = {}
    for p in sorted(directory.iterdir()):
        if not NAME.fullmatch(p.name) or p.is_symlink() or not p.is_file():
            raise ValueError(f'unsafe release entry: {p.name}')
        if p.name not in (MANIFEST, SIGNATURE):
            result[p.name] = {'sha256': digest(p), 'size': p.stat().st_size}
    if not result:
        raise ValueError('empty release')
    return result


def expected_assets(version):
    names = {'NOTICE.md', 'sbom-root.spdx.json', 'sbom-fuzz.spdx.json', 'SHA256SUMS'}
    for os, formats in {'linux-x86_64': ('deb', 'tar.gz'), 'windows-x86_64': ('msi', 'zip'),
                        'macos-x86_64': ('dmg', 'tar.gz'), 'macos-aarch64': ('dmg', 'tar.gz')}.items():
        names.update({f'sbom-native-{os}.spdx.json', f'build-{os}.json'})
        for ext in formats:
            artifact = f'p2p-messenger-{version}-{os}.{ext}'
            names.update({artifact, artifact + '.sha256'})
    return names


def identity(repo, tag, commit):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
        raise ValueError('invalid repository')
    if not re.fullmatch(r'v[0-9][A-Za-z0-9.+_-]*', tag) or not SHA.fullmatch(commit):
        raise ValueError('invalid tag or commit')
    return {'repository': repo, 'tag': tag, 'commit': commit}


def create(directory, repo, tag, commit):
    expected = identity(repo, tag, commit)
    for name in (MANIFEST, SIGNATURE):
        if (directory / name).exists() or (directory / name).is_symlink():
            raise ValueError('manifest/signature already exists')
    files = inventory(directory)
    if set(files) != expected_assets(tag[1:]):
        raise ValueError(f'asset set mismatch: missing={sorted(expected_assets(tag[1:]) - set(files))}, extra={sorted(set(files) - expected_assets(tag[1:]))}')
    data = {'schema': 1, **expected, 'files': files}
    (directory / MANIFEST).write_text(json.dumps(data, sort_keys=True, indent=2) + '\n', encoding='utf-8')


def require_ed25519(key, public):
    args = ['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER']
    if public:
        args.append('-pubin')
    der = subprocess.check_output(args)
    if len(der) != 44 or not der.startswith(bytes.fromhex('302a300506032b6570032100')):
        raise ValueError('release key must be Ed25519')


def sign(directory, key):
    require_ed25519(key, False)
    if (directory / SIGNATURE).exists() or (directory / SIGNATURE).is_symlink():
        raise ValueError('signature already exists')
    subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key),
                    '-in', str(directory / MANIFEST), '-out', str(directory / SIGNATURE)], check=True)


def verified_manifest(directory, public_key, repo, tag, commit):
    require_ed25519(public_key, True)
    expected = identity(repo, tag, commit)
    for name in (MANIFEST, SIGNATURE):
        p = directory / name
        if p.is_symlink() or not p.is_file():
            raise ValueError(f'missing or unsafe {name}')
    if (directory / SIGNATURE).stat().st_size != 64:
        raise ValueError('invalid Ed25519 signature length')
    subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', str(public_key),
                    '-in', str(directory / MANIFEST), '-sigfile', str(directory / SIGNATURE)], check=True)
    data = json.loads((directory / MANIFEST).read_text(encoding='utf-8'))
    files = data.get('files')
    if not isinstance(files, dict) or data != {'schema': 1, **expected, 'files': files} or set(files) != expected_assets(tag[1:]):
        raise ValueError('release identity or signed asset set mismatch')
    return files


def verify(directory, public_key, repo, tag, commit):
    files = verified_manifest(directory, public_key, repo, tag, commit)
    if files != inventory(directory):
        raise ValueError('release inventory mismatch')


def verify_file(directory, public_key, repo, tag, commit, asset):
    files = verified_manifest(directory, public_key, repo, tag, commit)
    if asset not in files:
        raise ValueError('asset not in signed inventory')
    p = directory / asset
    if p.is_symlink() or not p.is_file() or files[asset] != {'sha256': digest(p), 'size': p.stat().st_size}:
        raise ValueError('asset mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['create', 'sign', 'verify', 'verify-file'])
    parser.add_argument('directory', type=Path)
    parser.add_argument('--repo')
    parser.add_argument('--tag')
    parser.add_argument('--commit')
    parser.add_argument('--key', type=Path)
    parser.add_argument('--asset')
    args = parser.parse_args()
    if args.command == 'sign':
        sign(args.directory, args.key)
    elif args.command == 'create':
        create(args.directory, args.repo, args.tag, args.commit)
    elif args.command == 'verify-file':
        verify_file(args.directory, args.key, args.repo, args.tag, args.commit, args.asset)
    else:
        verify(args.directory, args.key, args.repo, args.tag, args.commit)


if __name__ == '__main__':
    main()
