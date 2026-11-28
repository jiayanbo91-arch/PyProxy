#!/usr/bin/env python3
"""Apply PyProxy Verge branding and product overlays to a pinned upstream checkout."""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data):
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\\n",
        encoding="utf-8",
    )


def replace_once(source: str, old: str, new: str, label: str) -> str:
    count = source.count(old)
    if count != 1:
        raise RuntimeError(f"Expected exactly one patch anchor for {label}; found {count}")
    return source.replace(old, new, 1)


def apply_frontend_overlay(root: Path):
    overlay = Path(__file__).resolve().parent / "overlay"
    for source in overlay.rglob("*"):
        if not source.is_file():
            continue
        relative = source.relative_to(overlay)
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    proxy_page = root / "src" / "pages" / "proxies.tsx"
    source = proxy_page.read_text(encoding="utf-8")
    source = replace_once(
        source,
        "import { ProxyGroups } from '@/components/proxy/proxy-groups'\\n",
        "import { ProxyGroups } from '@/components/proxy/proxy-groups'\\n"
        "import { SubscriptionPools } from '@/components/proxy/subscription-pools'\\n",
        "proxy page import",
    )
    source = replace_once(
        source,
        "  const [chainConfirmOpen, setChainConfirmOpen] = useState(false)\\n",
        "  const [chainConfirmOpen, setChainConfirmOpen] = useState(false)\\n"
        "  const [showSubscriptionPools, setShowSubscriptionPools] = useState(false)\\n",
        "proxy page state",
    )
    source = replace_once(
        source,
        "      title={\\n        isChainMode ? (",
        "      title={\\n        showSubscriptionPools\\n          ? '订阅节点池'\\n          : isChainMode ? (",
        "proxy page title",
    )
    source = replace_once(
        source,
        "      <ProxyGroups\\n        mode={curMode ?? 'rule'}\\n"
        "        isChainMode={isChainMode}\\n"
        "        chainConfigItems={chainConfigItems}\\n"
        "        onExitChainMode={onExitChainMode}\\n"
        "      />",
        "      <Box sx={{ display: 'flex', gap: 1, mb: 1 }}>\\n"
        "        <Button\\n"
        "          size='small'\\n"
        "          variant={!showSubscriptionPools ? 'contained' : 'outlined'}\\n"
        "          onClick={() => setShowSubscriptionPools(false)}\\n"
        "        >\\n"
        "          运行时代理\\n"
        "        </Button>\\n"
        "        <Button\\n"
        "          size='small'\\n"
        "          variant={showSubscriptionPools ? 'contained' : 'outlined'}\\n"
        "          onClick={() => setShowSubscriptionPools(true)}\\n"
        "        >\\n"
        "          订阅节点池\\n"
        "        </Button>\\n"
        "      </Box>\\n"
        "      {showSubscriptionPools ? (\\n"
        "        <SubscriptionPools />\\n"
        "      ) : (\\n"
        "        <ProxyGroups\\n"
        "          mode={curMode ?? 'rule'}\\n"
        "          isChainMode={isChainMode}\\n"
        "          chainConfigItems={chainConfigItems}\\n"
        "          onExitChainMode={onExitChainMode}\\n"
        "        />\\n"
        "      )}",
        "proxy page pool switcher",
    )
    proxy_page.write_text(source, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True, help="Clash Verge Rev source root")
    args = parser.parse_args()
    root = args.root.resolve()

    package_path = root / "package.json"
    tauri_path = root / "src-tauri" / "tauri.conf.json"
    cargo_path = root / "src-tauri" / "Cargo.toml"

    package = load_json(package_path)
    package["name"] = "pyproxy-verge"
    package["version"] = "0.1.0"
    save_json(package_path, package)

    tauri = load_json(tauri_path)
    tauri["version"] = "0.1.0"
    tauri["productName"] = "PyProxy Verge"
    tauri["identifier"] = "io.github.jiayanbo91.pyproxy-verge"
    bundle = tauri.setdefault("bundle", {})
    bundle["publisher"] = "PyProxy Verge contributors"
    bundle["longDescription"] = "PyProxy Verge - a Windows proxy client based on Clash Verge Rev and Mihomo."
    bundle["shortDescription"] = "PyProxy Verge"
    updater = tauri.get("plugins", {}).get("updater")
    if isinstance(updater, dict):
        updater["endpoints"] = []

    schemes = tauri.get("plugins", {}).get("deep-link", {}).get("desktop", {}).get("schemes")
    if isinstance(schemes, list):
        tauri["plugins"]["deep-link"]["desktop"]["schemes"] = ["pyproxy", "pyproxy-verge"]
    save_json(tauri_path, tauri)

    cargo_text = cargo_path.read_text(encoding="utf-8")
    cargo_text = cargo_text.replace('version = "2.6.0"', 'version = "0.1.0"', 1)
    cargo_path.write_text(cargo_text, encoding="utf-8")

    apply_frontend_overlay(root)

    print("Applied PyProxy Verge product metadata and per-subscription node-pool view.")
    print("Mihomo remains the only proxy engine; native profiles are independent subscription pools.")
    print("Updater endpoints are disabled until PyProxy Verge has its own signing key and release feed.")


if __name__ == "__main__":
    main()
