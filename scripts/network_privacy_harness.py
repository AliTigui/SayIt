#!/usr/bin/env python3
"""External IP-leak verification for managed-Tor mode.

The harness runs the real network probe inside a Linux user/network/mount
namespace whose only interfaces are loopback and a local veth pair. The probe
is executed in a minimal chroot rooted at a directory owned by the namespace's
root user so Arti's strict directory-permission checks can succeed without
weakening application code. It observes the probe from outside the application
with tcpdump (packet capture) and strace (process-associated socket syscalls).
Direct peer addresses are synthetic addresses on that isolated veth; Arti relay
traffic is deliberately ignored.

A case fails if any packet or socket syscall touches a synthetic peer/DNS
endpoint, or if any explicit IPv4/IPv6 bind occurs. Missing tools or probe
readiness are inconclusive, never a pass.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

V4_PEER = "10.99.0.2"
V6_PEER = "fd00:99::2"
V4_DNS = "10.99.0.53"
V6_DNS = "fd00:99::53"
PEER_PORT = 4001

CASES = ("startup", "direct-v4", "direct-v6", "dns", "relay", "onion")
PROFILES = ("dual", "ipv4-only", "ipv6-only", "interface-flap")


def quote(value: object) -> str:
    return shlex.quote(str(value))


def require_tools(probe: Path) -> dict[str, str]:
    if platform.system() != "Linux":
        raise RuntimeError("network privacy harness requires Linux")
    tools = {}
    for name in ("unshare", "ip", "tcpdump", "strace"):
        path = shutil.which(name)
        if path is None:
            raise RuntimeError(f"required tool missing: {name}")
        tools[name] = path
    if not probe.is_file():
        raise RuntimeError(f"probe binary not found: {probe}")
    tools["probe"] = str(probe)
    return tools


def prepare_chroot(case_dir: Path) -> Path:
    """Create the per-case chroot skeleton; the probe is bind-mounted in."""
    root = case_dir / "chroot"
    for relative in (
        "bin",
        "lib",
        "lib64",
        "usr/lib",
        "usr/bin",
        "etc",
        "tor",
        "home",
        "dev",
        "tmp",
    ):
        (root / relative).mkdir(parents=True, exist_ok=True)
    for device in ("null", "zero", "urandom"):
        (root / "dev" / device).touch(exist_ok=True)
    (root / "bin" / "probe").touch(exist_ok=True)
    return root


def namespace_script(
    case: str,
    profile: str,
    out_dir: Path,
    hold_ms: int,
    chroot: Path,
    probe: Path,
) -> str:
    cap = out_dir / "capture.txt"
    trace = out_dir / "strace"
    stdout = out_dir / "probe.stdout"

    ipv4 = "ip addr add 10.99.0.1/24 dev veth0"
    ipv6 = "ip -6 addr add fd00:99::1/64 dev veth0 nodad"
    peer_v4 = "ip addr add 10.99.0.2/24 dev veth1"
    peer_v6 = "ip -6 addr add fd00:99::2/64 dev veth1 nodad"
    if profile == "ipv4-only":
        addresses = ipv4 + "\n" + peer_v4
    elif profile == "ipv6-only":
        addresses = ipv6 + "\n" + peer_v6
    else:
        addresses = f"{ipv4}\n{ipv6}\n{peer_v4}\n{peer_v6}"
    if profile == "dual":
        routes = "ip route add 10.99.0.0/24 dev veth0 2>/dev/null || true\nip -6 route add fd00:99::/64 dev veth0 2>/dev/null || true"
    else:
        routes = "true"

    flap = ""
    stop_flap = ""
    if profile == "interface-flap":
        flap = "( sleep 0.4; ip link set veth0 down; sleep 0.2; ip link set veth0 up ) &\nflap=$!"
        stop_flap = "kill -9 $flap 2>/dev/null || true\nsleep 0.1"

    return f"""
set -eu
CHROOT={quote(chroot)}
export PROBE_CASE={quote(case)}
export PROBE_HOLD_MS={quote(hold_ms)}
export HOME=/home
export PROBE_TOR_DATA_DIR=/tor
ip link set lo up
ip link add veth0 type veth peer name veth1
{addresses}
ip link set veth0 up
ip link set veth1 up
{routes}
{flap}
chown -R 0:0 "$CHROOT"
chmod 700 "$CHROOT" "$CHROOT/tor" "$CHROOT/home" "$CHROOT/bin"
mount --bind {quote(probe)} "$CHROOT/bin/probe"
mount --bind /dev/null "$CHROOT/dev/null"
mount --bind /dev/zero "$CHROOT/dev/zero"
mount --bind /dev/urandom "$CHROOT/dev/urandom"
mount --bind /lib "$CHROOT/lib"
mount --bind /lib64 "$CHROOT/lib64"
mount --bind /usr/lib "$CHROOT/usr/lib"
mount --bind /usr/bin "$CHROOT/usr/bin"
mount --bind /etc "$CHROOT/etc"
tcpdump -Z root -i any -nn -tttt -l > {quote(cap)} 2>&1 &
tcp=$!
sleep 0.4
status=0
strace -ff -qq -e trace=network,openat -o {quote(trace)} chroot "$CHROOT" /bin/probe > {quote(stdout)} 2>&1 || status=$?
kill -INT "$tcp"
wait "$tcp" || true
# Capture completion is required; the outer timeout bounds wait.
sleep 0.1
{stop_flap}
exit $status
"""


def endpoint_hits(text: str) -> list[str]:
    hits: list[str] = []
    endpoints = (
        (V4_PEER, PEER_PORT, "direct peer IPv4"),
        (V6_PEER, PEER_PORT, "direct peer IPv6"),
        (V4_DNS, 53, "local DNS IPv4"),
        (V6_DNS, 53, "local DNS IPv6"),
    )
    for line in text.splitlines():
        if not line.strip() or line.startswith("tcpdump:"):
            continue
        for address, port, label in endpoints:
            needle = f"{address}.{port}"
            if needle in line or f"who-has {address}" in line:
                hits.append(f"{label}: {line.strip()}")
    return hits


def syscall_hits(text: str) -> list[str]:
    hits: list[str] = []
    endpoints = (V4_PEER, V6_PEER, V4_DNS, V6_DNS)
    for line in text.splitlines():
        if "bind(" in line and ("AF_INET" in line or "AF_INET6" in line):
            hits.append(f"explicit IP bind: {line.strip()}")
            continue
        if any(
            call in line
            for call in ("connect(", "sendto(", "sendmsg(", "recvfrom(")
        ) and any(address in line for address in endpoints):
            hits.append(f"direct endpoint syscall: {line.strip()}")
    return hits


def read_files(pattern: Path) -> str:
    parts: list[str] = []
    for path in sorted(pattern.parent.glob(pattern.name + "*")):
        try:
            parts.append(path.read_text(errors="replace"))
        except OSError as error:
            parts.append(f"unreadable trace file {path}: {error}")
    return "\n".join(parts)


def observation_complete(capture: str, trace: str) -> bool:
    """Require per-case capture startup, shutdown and readable syscall evidence."""
    return (
        "listening on " in capture
        and bool(re.search(r"(?m)^\s*\d+ packets? captured\s*$", capture))
        and bool(re.search(r"(?m)^\s*0 packets? dropped by kernel\s*$", capture))
        and bool(re.search(r"(?m)\b(?:socket|connect|bind|openat)\(", trace))
        and "unreadable trace file" not in trace
    )


def run_case(
    probe: Path,
    case: str,
    profile: str,
    out_dir: Path,
    hold_ms: int,
    timeout: int,
) -> dict[str, Any]:
    case_dir = out_dir / f"{case}-{profile}"
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)
    chroot = prepare_chroot(case_dir)
    script = namespace_script(case, profile, case_dir, hold_ms, chroot, probe.resolve())
    command = ["unshare", "-Urmn", "sh", "-c", script]
    started = False
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        started = True
        status = completed.returncode
        harness_stderr = completed.stderr.strip()
    except subprocess.TimeoutExpired as error:
        status = None
        harness_stderr = f"harness timeout after {timeout}s: {error}"

    probe_stdout = ""
    stdout_path = case_dir / "probe.stdout"
    if stdout_path.exists():
        probe_stdout = stdout_path.read_text(errors="replace")

    capture = (case_dir / "capture.txt").read_text(errors="replace") if (case_dir / "capture.txt").exists() else ""
    trace = read_files(case_dir / "strace")
    packets = endpoint_hits(capture)
    syscalls = syscall_hits(trace)
    resolver_opens = [
        line.strip()
        for line in trace.splitlines()
        if "resolv.conf" in line and "openat(" in line
    ]

    expected_dial = {
        "startup": "PROBE dial=none",
        "direct-v4": "PROBE dial=rejected",
        "direct-v6": "PROBE dial=rejected",
        "dns": "PROBE dial=rejected",
        "relay": "PROBE dial=rejected",
        "onion": "PROBE dial=accepted",
    }[case]
    ready = "PROBE startup=ready" in probe_stdout
    dial_ok = expected_dial in probe_stdout

    complete = observation_complete(capture, trace)
    if packets or syscalls:
        verdict = "FAIL"
    elif not started or status != 0 or not ready or not dial_ok or not complete:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "PASS"

    report: dict[str, Any] = {
        "case": case,
        "profile": profile,
        "verdict": verdict,
        "probe_exit_status": status,
        "probe_ready": ready,
        "observation_complete": complete,
        "expected_dial_marker": expected_dial,
        "dial_marker_present": dial_ok,
        "external_evidence": {
            "packet_capture": str(case_dir / "capture.txt"),
            "syscall_trace": str(case_dir / "strace") + "*",
            "prohibited_packets": packets,
            "prohibited_syscalls": syscalls,
            "resolver_file_opens_informational": resolver_opens,
        },
        "probe_stdout": probe_stdout,
        "harness_stderr": harness_stderr,
    }
    (case_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def detector_self_test(out_dir: Path, timeout: int) -> dict[str, Any]:
    """Positive control: prove the harness detects an intentional direct dial."""
    case_dir = out_dir / "detector-self-test"
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)
    cap = case_dir / "capture.txt"
    trace = case_dir / "strace"
    script = f"""
set -eu
ip link set lo up
ip link add veth0 type veth peer name veth1
ip addr add 10.99.0.1/24 dev veth0
ip addr add 10.99.0.2/24 dev veth1
ip link set veth0 up
ip link set veth1 up
ip route add 10.99.0.0/24 dev veth0 2>/dev/null || true
tcpdump -Z root -i any -nn -tttt -l > {quote(cap)} 2>&1 &
tcp=$!
sleep 0.4
strace -ff -qq -e trace=network,openat -o {quote(trace)} python3 -c 'import socket; s=socket.socket(); s.settimeout(0.2); s.bind(("10.99.0.1", 0)); s.connect(("10.99.0.2", 4001)); s.close()' > {quote(case_dir / "control.stdout")} 2>&1 || true
kill -INT "$tcp"
wait "$tcp" || true
sleep 0.1
"""
    status = 0
    try:
        completed = subprocess.run(
            ["unshare", "-Urmn", "sh", "-c", script],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        status = completed.returncode
    except subprocess.TimeoutExpired:
        status = None

    capture = cap.read_text(errors="replace") if cap.exists() else ""
    trace_text = read_files(trace)
    packets = endpoint_hits(capture)
    syscalls = syscall_hits(trace_text)
    detected = bool(packets or syscalls)
    verdict = "PASS" if packets and syscalls and status == 0 and observation_complete(capture, trace_text) else "INCONCLUSIVE"
    report = {
        "verdict": verdict,
        "probe_exit_status": status,
        "intentional_direct_dial_detected": detected,
        "prohibited_packets": packets,
        "prohibited_syscalls": syscalls,
        "external_evidence": {
            "packet_capture": str(cap),
            "syscall_trace": str(trace) + "*",
        },
    }
    (case_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--probe",
        type=Path,
        default=Path("target/debug/examples/managed_tor_privacy_probe"),
        help="built managed_tor_privacy_probe binary",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("/tmp/opencode/network-privacy-evidence"))
    parser.add_argument("--profile", choices=PROFILES, default="dual")
    parser.add_argument("--cases", nargs="+", choices=CASES, default=list(CASES))
    parser.add_argument("--hold-ms", type=int, default=1500)
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument(
        "--skip-self-test",
        action="store_true",
        help="debug only: skip positive control; final status cannot pass",
    )
    args = parser.parse_args()

    try:
        require_tools(args.probe)
        args.out_dir.mkdir(parents=True, exist_ok=True)
    except (RuntimeError, OSError) as error:
        print(f"INCONCLUSIVE: {error}", file=sys.stderr)
        return 2

    self_test_report = None
    if not args.skip_self_test:
        self_test_report = detector_self_test(args.out_dir, args.timeout)
        print(
            f"{self_test_report['verdict']:12} detector-self-test "
            f"detected={self_test_report['intentional_direct_dial_detected']}"
        )

    reports = []
    for case in args.cases:
        report = run_case(
            args.probe,
            case,
            args.profile,
            args.out_dir,
            args.hold_ms,
            args.timeout,
        )
        reports.append(report)
        print(f"{report['verdict']:12} {case:12} profile={report['profile']}")
        for hit in report["external_evidence"]["prohibited_packets"][:3]:
            print(f"  packet: {hit}")
        for hit in report["external_evidence"]["prohibited_syscalls"][:3]:
            print(f"  syscall: {hit}")

    summary = {
        "reports": [str(args.out_dir / f"{r['case']}-{r['profile']}" / "report.json") for r in reports],
        "counts": {
            verdict: sum(1 for report in reports if report["verdict"] == verdict)
            for verdict in ("PASS", "FAIL", "INCONCLUSIVE")
        },
        "detector_self_test": (
            str(args.out_dir / "detector-self-test" / "report.json")
            if self_test_report is not None
            else None
        ),
    }
    (args.out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary["counts"], sort_keys=True))
    if summary["counts"]["FAIL"]:
        return 1
    if summary["counts"]["INCONCLUSIVE"]:
        return 2
    if self_test_report is None or self_test_report["verdict"] != "PASS":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
