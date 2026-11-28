#!/usr/bin/env python3
"""Apply PyProxy Verge branding to a pinned Clash Verge Rev checkout.

This intentionally changes only product metadata and the update channel.
Core, TUN, profile, proxy-group and Mihomo behavior remain upstream-owned.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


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
    # Never send users of this derivative to the upstream application's updater.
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

    print("Applied PyProxy Verge product metadata.")
    print("Upstream Mihomo/TUN/profile functionality is retained unchanged.")
    print("Updater endpoints are disabled until PyProxy Verge has its own signing key and release feed.")


if __name__ == "__main__":
    main()
