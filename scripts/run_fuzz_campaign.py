#!/usr/bin/env python3
"""Run bounded synthetic libFuzzer campaigns on Linux, retaining honest evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
NIGHTLY = 'nightly-2026-12-01'


def inventory(directory: Path) -> dict:
    files = sorted(p for p in directory.rglob('*') if p.is_file())
    return {'files': len(files), 'bytes': sum(p.stat().st_size for p in files),
            'entries': [{'path': str(p.relative_to(directory)), 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for p in files]}


def parse_stats(lines) -> dict:
    """Extract reported counters, not percentages or proof of code coverage."""
    stats = {'executed_units': None, 'coverage_counter_reported': None,
             'features_reported': None, 'fuzzer_reported_seconds': None, 'done_line': False}
    for line in lines:
        if match := re.search(r'^#\d+\s+DONE\s+cov:\s*(\d+)\s+ft:\s*(\d+)', line):
            stats.update(coverage_counter_reported=int(match[1]), features_reported=int(match[2]), done_line=True)
        if match := re.search(r'Done\s+(\d+)\s+runs?\s+in\s+(\d+)\s+second', line):
            stats.update(executed_units=int(match[1]), fuzzer_reported_seconds=int(match[2]))
        if match := re.search(r'stat::number_of_executed_units:\s*(\d+)', line):
            stats['executed_units'] = int(match[1])
    return stats


def run_process(command: list[str], log: Path, deadline: int) -> tuple[int, bool, float]:
    started = time.monotonic()
    with log.open('w', encoding='utf-8') as out:
        try:
            proc = subprocess.Popen(command, cwd=ROOT/'fuzz', stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as error:
            out.write(f'Cannot start command: {error}\n')
            return 127, False, time.monotonic()-started
        try:
            status = proc.wait(timeout=deadline)
        except subprocess.TimeoutExpired:
            try:
                import os
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            return 124, True, time.monotonic()-started
        return status, False, time.monotonic()-started


def classify(status: int, timed_out: bool, stats: dict, artifacts: dict, seconds: int) -> str:
    if timed_out or status != 0 or artifacts['files']:
        return 'FAILED_OR_BLOCKED'
    # libFuzzer uses integer-second reporting; allow one second for rounding.
    if not stats['done_line'] or not stats['executed_units'] or stats['fuzzer_reported_seconds'] is None or stats['fuzzer_reported_seconds'] < seconds-1:
        return 'INCOMPLETE'
    return 'COMPLETED_NO_REPORTED_CRASH'


def campaign(target: str, output: Path, seconds: int, seed: int, max_len: int) -> dict:
    directory = output/target
    directory.mkdir()
    corpus = directory/'corpus'
    artifacts = directory/'artifacts'
    corpus.mkdir()
    artifacts.mkdir()
    initial = ROOT/'fuzz'/'corpus'/target
    if initial.is_dir():
        for item in sorted(initial.iterdir()):
            if item.is_file() and not item.is_symlink():
                shutil.copyfile(item, corpus/item.name)
    before = inventory(corpus)
    log = directory/'run.log'
    locks = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'Cargo.lock',ROOT/'fuzz/Cargo.lock')}
    command = [sys.executable, str(ROOT/'scripts/run_locked_command.py'), '--fuzz', '--', 'cargo', '+'+NIGHTLY, 'fuzz', 'run', '--sanitizer', 'address', target, str(corpus), '--',
               f'-max_total_time={seconds}', f'-max_len={max_len}', '-timeout=10', '-rss_limit_mb=2048', f'-seed={seed}', '-print_final_stats=1', f'-artifact_prefix={artifacts}/']
    if not shutil.which('cargo'):
        log.write_text('BLOCKED: cargo not on PATH; no fuzz process started.\n')
        code, expired, wall = 127, False, 0.0
    else:
        code, expired, wall = run_process(command, log, seconds+1800)
    with log.open(errors='replace') as handle:
        stats = parse_stats(handle)
    after, crashes = inventory(corpus), inventory(artifacts)
    summary = {'target':target,'command':command,'requested_fuzz_seconds':seconds,'command_wall_seconds':round(wall,3),
               'returncode':code,'external_timeout':expired,'seed':seed,'max_len':max_len,'lockfile_sha256_before':locks,
               'lockfile_sha256_after':{name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() if (ROOT/name).is_file() else None for name in locks},
               'initial_corpus':before,'final_corpus':after,'artifacts':crashes,'reported_stats':stats,
               'status':classify(code,expired,stats,crashes,seconds)}
    if summary['lockfile_sha256_before'] != summary['lockfile_sha256_after']:
        summary['status']='FAILED_LOCKFILE_MUTATION'
    (directory/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    return summary


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    with (ROOT/'fuzz/Cargo.toml').open('rb') as file:
        targets=sorted(entry['name'] for entry in tomllib.load(file)['bin'])
    parser.add_argument('--target',action='append',choices=targets,help='repeat for selected targets; default all')
    parser.add_argument('--seconds',type=int,default=30)
    parser.add_argument('--seed',type=int,default=12345)
    parser.add_argument('--max-len',type=int,default=131072)
    parser.add_argument('--output',type=Path,required=True,help='new directory, outside production vaults')
    args=parser.parse_args()
    if sys.platform != 'linux' or not 1<=args.seconds<=259200 or not 1<=args.seed<=4294967295 or not 1<=args.max_len<=1048576:
        parser.error('Linux only; seconds 1..259200, seed 1..2^32-1, max-len 1..1048576')
    selected=list(dict.fromkeys(args.target or targets))
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    index=[]
    for target in selected:
        result=campaign(target,output,args.seconds,args.seed,args.max_len)
        index.append({k:result[k] for k in ('target','status','returncode','requested_fuzz_seconds','command_wall_seconds','reported_stats')})
        (output/'index.json').write_text(json.dumps(index,indent=2)+'\n')
        print(f"{target}: {result['status']}",flush=True)
    return int(any(row['status']!='COMPLETED_NO_REPORTED_CRASH' for row in index))


if __name__=='__main__':
    raise SystemExit(main())
