"""Record build inputs next to packaged artifacts, for subsequent attestation."""
import argparse
import json
import os
import platform
import subprocess
from pathlib import Path
from release_manifest import digest, inventory


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target', required=True)
    p.add_argument('--asset-os', required=True)
    p.add_argument('--dist', type=Path, required=True)
    p.add_argument('--verify', action='store_true')
    args = p.parse_args()
    if args.verify:
        record = args.dist / f'build-{args.asset_os}.json'
        data = json.loads(record.read_text(encoding='utf-8'))
        actual = inventory(args.dist)
        del actual[record.name]
        expected = {'repository': os.environ['GITHUB_REPOSITORY'], 'commit': os.environ['GITHUB_SHA'],
                    'ref': os.environ['GITHUB_REF'], 'run_id': os.environ['GITHUB_RUN_ID'],
                    'target': args.target, 'outputs': actual,
                    'lockfiles': {n: digest(Path(n)) for n in ('Cargo.lock', 'fuzz/Cargo.lock')}}
        if any(data.get(k) != v for k, v in expected.items()):
            raise ValueError('build record mismatch')
        return
    data = {
        'schema': 1, 'repository': os.environ['GITHUB_REPOSITORY'],
        'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
        'ref': os.environ['GITHUB_REF'], 'workflow_ref': os.environ['GITHUB_WORKFLOW_REF'],
        'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'],
        'runner_os': os.environ['RUNNER_OS'], 'platform': platform.platform(),
        'image_os': os.environ.get('ImageOS'), 'image_version': os.environ.get('ImageVersion'),
        'target': args.target, 'cargo_args': ['build', '--locked', '--release', '-p', 'p2p-desktop', '--features', 'native', '--target', args.target],
        'rustc': subprocess.check_output(['rustc', '-vV'], text=True),
        'cargo': subprocess.check_output(['cargo', '--version'], text=True).strip(),
        'lockfiles': {n: digest(Path(n)) for n in ('Cargo.lock', 'fuzz/Cargo.lock')},
        'outputs': inventory(args.dist),
    }
    (args.dist / f'build-{args.asset_os}.json').write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')

if __name__ == '__main__':
    main()
