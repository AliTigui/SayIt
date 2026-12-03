#!/usr/bin/env python3
"""Trace exact lockfile identities; not feature or runtime reachability."""
import argparse
from collections import defaultdict, deque
import json
from pathlib import Path
import re
import tomllib
from check_crypto_advisories import RULES, patched

ROOT = Path(__file__).resolve().parents[1]
EDGE = re.compile(r'([^\s]+)(?: ([^\s]+)(?: \((.+)\))?)?\Z')


def trace(packages):
    by_name = defaultdict(list)
    ids = {}
    for p in packages:
        key = (p['name'], p['version'], p.get('source', ''))
        if key in ids:
            raise ValueError(f'duplicate package {key}')
        ids[key] = p
        by_name[key[0]].append(key)
    reverse = defaultdict(set)
    for parent, p in ids.items():
        for dep in p.get('dependencies', []):
            m = EDGE.fullmatch(dep)
            if not m:
                raise ValueError(f'invalid dependency {dep!r}')
            name, version, source = m.groups()
            candidates = [k for k in by_name[name] if (version is None or k[1] == version) and (source is None or k[2] == source)]
            if len(candidates) != 1:
                raise ValueError(f'non-unique dependency {dep!r} from {parent}: {candidates}')
            reverse[candidates[0]].add(parent)
    affected = []
    for target in sorted(ids):
        if target[0] not in RULES or patched(target[1], RULES[target[0]][1]):
            continue
        paths = {target: [target]}
        todo = deque([target])
        while todo:
            child = todo.popleft()
            for parent in sorted(reverse[child]):
                if parent not in paths:
                    paths[parent] = [parent, *paths[child]]
                    todo.append(parent)
        local = sorted(k for k in paths if not k[2] and k[0].startswith('p2p-'))
        affected.append({'package':target, 'advisory':RULES[target[0]][0],
                         'direct_parents': sorted(reverse[target]),
                         'transitive_ancestor_count': len(paths)-1,
                         'shortest_local_package_paths': [paths[k] for k in local]})
    return affected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = {'scope':'Exact lockfile identity edges only; optional/dev/target edges included; no feature or runtime reachability claim', 'graphs':{}}
    for name in ('Cargo.lock','fuzz/Cargo.lock'):
        result['graphs'][name] = trace(tomllib.loads((ROOT/name).read_text())['package'])
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
