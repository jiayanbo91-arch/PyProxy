# PyProxy Verge

PyProxy Verge is a Windows-first derivative client built on the open-source
[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev) project
and its Mihomo integration. It carries forward the useful product ideas from
the earlier PyProxy prototype while using the mature Tauri/Rust/React desktop
architecture.

## Current integration strategy

- Base source: Clash Verge Rev, pinned to commit
  `2bce842968402439df0f98220ea9fdca16461e94` (2026-11-28).
- Proxy engine: Mihomo, not the earlier standalone sing-box process.
- UI/runtime: upstream Tauri 2 + Rust + React/TypeScript implementation.
- Existing PyProxy source remains in `PyProxy/`; this work is isolated on the
  `pyproxy-verge` branch and does not replace the original `main` branch.
- `apply_branding.py` applies the product identity to a clean upstream
  checkout. The upstream source is fetched during the Windows Actions build,
  so this repository stores only our overlay and build instructions.

## Feature mapping

| Earlier PyProxy feature | PyProxy Verge implementation |
| --- | --- |
| Home status and current node | Upstream Home and Current Proxy cards |
| Public exit IP | Upstream IP information card |
| Client/core version | System Information and Mihomo information cards |
| Proxy list and protocol/group selection | Upstream Mihomo proxy groups and proxy members |
| Per-subscription independent node pools | The Proxy page adds a separate pool view that reads each remote/local profile and displays its own static node list; activating a profile switches its own runtime configuration |
| Subscription download/update | Native remote profile import/update with progress and error handling |
| Latency testing without list flicker | Upstream delay manager batches group notifications and updates node rows without rebuilding the whole list |
| Windows system proxy and TUN | Upstream system proxy and Mihomo TUN support |

The earlier PyProxy parser and sing-box process manager are not copied into the
new client: Mihomo already owns protocol parsing, subscription configuration,
node selection, system proxy, and TUN. Reimplementing those paths in parallel
would create two competing sources of truth.

## Build

The workflow `.github/workflows/build-pyproxy-verge.yml` checks out this
repository and the pinned upstream source, applies the branding overlay, then
builds Windows installers with the upstream build toolchain.

Run it from GitHub Actions using **Build PyProxy Verge (Windows)**. The output
is a build artifact, not a signed public release. Automatic updates are
intentionally disabled until a PyProxy Verge release feed and signing key are
configured.

## License and attribution

Clash Verge Rev is distributed under GPL-3.0-only. This derivative must
preserve the applicable GPL notices and provide the corresponding source when
binaries are conveyed. See `THIRD_PARTY_NOTICES.md` and the upstream
`LICENSE`. The upstream project name and authorship are not claimed as ours.
