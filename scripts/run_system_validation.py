#!/usr/bin/env python3
"""Run scoped system-validation suites, preserving failures and evidence.
Only the explicitly requested live probe uses the public Tor network.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SUITES = {
    'controller': ['-p', 'p2p-chat', '--test', 'controller'],
    'contact-trust': ['-p', 'p2p-chat', '--test', 'contact_trust'],
    'network-pq': ['-p', 'p2p-network', '--test', 'pq_transport'],
    'network-resilience': ['-p', 'p2p-network', '--test', 'resilience'],
    'network-internal': ['-p', 'p2p-network', '--lib'],
    'mls': ['-p', 'p2p-groups'],
    'storage': ['-p', 'p2p-storage'],
    'identity': ['-p', 'p2p-identity'],
    'message-persistence': ['-p', 'p2p-messaging', '--test', 'persistence'],
}

DEFAULT_SUITES = tuple(SUITES)
SUITES.update({
    'shaping-regression': ['-p', 'p2p-network', '--lib', 'traffic_shaping::tests'],
    'pq-record-regression': ['-p', 'p2p-network', '--lib', 'pq_transport::tests'],
    'chat-pairwise': ['-p', 'p2p-chat', 'pairwise'],
    'identity-pairwise': ['-p', 'p2p-identity', 'pairwise'],
    'network-pairwise': ['-p', 'p2p-network', 'pairwise'],
    'storage-pairwise': ['-p', 'p2p-storage', 'pairwise'],
    'chat-refresh': ['-p', 'p2p-chat', 'refresh'],
})
TEST_SUMMARY = re.compile(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;', re.MULTILINE)


def lock_hashes(root):
    return {n: hashlib.sha256((root / n).read_bytes()).hexdigest()
            for n in ('Cargo.lock', 'fuzz/Cargo.lock')}


def test_counts(log):
    matches = TEST_SUMMARY.findall(log)
    return {k: sum(int(m[i+1]) for m in matches)
            for i, k in enumerate(('passed', 'failed', 'ignored'))}


def verdict(code, log, mode):
    if code != 0:
        return 'FAIL'
    if mode == 'rust-tests':
        counts = test_counts(log)
        if counts['failed'] or any(m[0] == 'FAILED' for m in TEST_SUMMARY.findall(log)):
            return 'FAIL'
        return 'PASS' if counts['passed'] > 0 else 'INCONCLUSIVE'
    if mode == 'live-tor':
        markers = ('TWO_INSTANCE result=PASS', 'TWO_INSTANCE bidirectional=true',
                   'TWO_INSTANCE connected a_sees_b=true b_sees_a=true')
        return 'PASS' if all(m in log.splitlines() or any(l.startswith(m + ' ') for l in log.splitlines()) for m in markers) else 'INCONCLUSIVE'
    raise ValueError(f'unknown validation mode: {mode}')


def run(name, argv, output, timeout, mode, env=None, prerequisites=()):
    start = time.monotonic()
    missing = [tool for tool in prerequisites if shutil.which(tool) is None]
    code = None
    if missing:
        status, log = 'BLOCKED', 'Missing executable(s): ' + ', '.join(missing)
    else:
        # Stream logs to disk, not an unbounded pipe. Kill the whole POSIX
        # process group on timeout (Cargo spawns compiler/test processes).
        try:
            with tempfile.TemporaryFile() as capture:
                proc = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=capture,
                                        stderr=subprocess.STDOUT, start_new_session=(os.name == 'posix'))
                try:
                    code = proc.wait(timeout=timeout)
                    status = None
                except subprocess.TimeoutExpired:
                    if os.name == 'posix':
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    else:
                        proc.kill()
                    proc.wait()
                    status = 'INCONCLUSIVE'
                capture.seek(0)
                log = capture.read().decode('utf-8', errors='replace')
                if status is None:
                    status = verdict(code, log, mode)
                else:
                    log += '\nExecution timed out; process group termination attempted on POSIX.'
        except OSError as error:
            status, log = 'BLOCKED', str(error)
    (output / (name + '.txt')).write_text(log + '\n')
    return {'name': name, 'command': argv, 'mode': mode, 'status': status,
            'exit_code': code, 'wall_seconds': round(time.monotonic()-start, 3),
            'test_counts': test_counts(log) if mode == 'rust-tests' else None,
            'log': name + '.txt'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--timeout', type=int, default=1800, help='per-command wall-clock limit')
    parser.add_argument('--live-tor', action='store_true', help='opt in to real Tor with synthetic identities')
    parser.add_argument('--suite', action='append', choices=SUITES)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 7200:
        parser.error('timeout outside 1..7200 seconds')
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    before = lock_hashes(ROOT)
    results = []
    for name in dict.fromkeys(args.suite or DEFAULT_SUITES):
        argv = ['cargo', 'test', '--locked', *SUITES[name], '--', '--test-threads=1']
        results.append(run(name, argv, out, args.timeout, 'rust-tests', prerequisites=('cargo', 'rustc')))
    if args.live_tor:
        # Never reuse an operator's real identities or keystores.
        with tempfile.TemporaryDirectory(prefix='p2p-system-test-') as tmp:
            env = dict(os.environ, PROBE_DATA_DIR_A=str(Path(tmp)/'a'), PROBE_DATA_DIR_B=str(Path(tmp)/'b'), PROBE_TIMEOUT_SECS='300')
            results.append(run('live-tor', ['cargo', 'run', '--locked', '-p', 'p2p-network', '--example', 'managed_tor_two_instance_probe'], out, args.timeout, 'live-tor', env=env, prerequisites=('cargo', 'rustc')))
    else:
        results.append({'name':'live-tor', 'status':'NOT_EXECUTED', 'reason':'explicit opt-in required'})
    after = lock_hashes(ROOT)
    report = {'scope':'synthetic local integration suites; live Tor only when opted in',
              'results':results, 'lockfiles_before':before, 'lockfiles_after':after, 'lockfiles_unchanged':before == after}
    (out/'index.json').write_text(json.dumps(report, indent=2)+'\n')
    for r in results:
        print(r['status'], r['name'])
    return 0 if before == after and all(r['status'] in ('PASS', 'NOT_EXECUTED') for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
