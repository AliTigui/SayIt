#!/usr/bin/env python3
"""List every declared cargo-fuzz target and check boundary coverage.

The security workflow uses this script to drive its bounded fuzz smoke from the
fuzz manifest instead of a hand-maintained target list. It fails closed when a
required codec boundary target is missing or when duplicate target names would
make the smoke loop ambiguous.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "fuzz" / "Cargo.toml"

REQUIRED_TARGETS = {
    # Wire boundaries: legacy, current, and application setup/file frames.
    "fuzz_envelope",
    "fuzz_v3_envelope",
    "fuzz_v4_envelope",
    "fuzz_setup",
    "fuzz_file",
    "fuzz_channel",
    # Trust/contact boundaries: portable identity, URI, and contact state.
    "fuzz_identity_export",
    "fuzz_contact_uri",
    "fuzz_trust_contact",
    # At-rest boundary: arbitrary encrypted database images.
    "fuzz_vault_db",
}


def main() -> int:
    with MANIFEST.open("rb") as handle:
        manifest = tomllib.load(handle)
    targets = [entry["name"] for entry in manifest.get("bin", []) if "name" in entry]
    if len(targets) != len(set(targets)):
        print("duplicate fuzz target names", file=sys.stderr)
        return 1
    missing = sorted(REQUIRED_TARGETS.difference(targets))
    if missing:
        print(f"missing required fuzz targets: {', '.join(missing)}", file=sys.stderr)
        return 1
    if not targets:
        print("no fuzz targets declared", file=sys.stderr)
        return 1
    print("\n".join(sorted(targets)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
