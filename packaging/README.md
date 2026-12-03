# Packaging scripts

These scripts build distributable artifacts from a native `p2p-desktop` binary. They add no Cargo dependency and no runtime service.

- `linux/package.sh`: portable `.tar.gz` and Debian `.deb` using `dpkg-deb`.
- `windows/package.ps1`: portable `.zip` and WiX 3.14+ `.msi`; requires the `WIX` environment variable and `candle.exe`/`light.exe` in its `bin` directory.
- `macos/package.sh`: `.app`, portable `.tar.gz`, and `.dmg` using `hdiutil`; optional `MACOS_SIGNING_IDENTITY` for local builds; required signing and notarization in production mode.
- `NOTICE.md`: included in every package with license, signature verification, and no-central-infrastructure notes.

See [docs/BUILDING.md](../docs/BUILDING.md) for exact commands, artifact names, verification, and platform limitations. See [docs/RELEASE_SECURITY_GAPS.md](../docs/RELEASE_SECURITY_GAPS.md) for unsigned, provenance, reproducibility, and fuzz-campaign gaps. The release matrix is defined in `.github/workflows/build.yml`.

Production signing, trust bootstrap, verification commands and unresolved deployment prerequisites are documented in [SECURITY_SUPPLY_CHAIN.md](../SECURITY_SUPPLY_CHAIN.md).
