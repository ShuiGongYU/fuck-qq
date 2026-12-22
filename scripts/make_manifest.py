#!/usr/bin/env python3
"""由发布产物生成组件目录条目 component.json。"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

COMPONENT_ID = "encrypted-audio-decoder"
ABI = 1
FILES = {
    "arm64-v8a": "libmdc-arm64-v8a.so",
    "armeabi-v7a": "libmdc-armeabi-v7a.so",
    "x86_64": "libmdc-x86_64.so",
    "windows-x64": "mdc-windows-x64.dll",
    "linux-x64": "libmdc-linux-x64.so",
    "linux-arm64": "libmdc-linux-arm64.so",
    "macos-arm64": "libmdc-macos-arm64.dylib",
    "macos-x64": "libmdc-macos-x64.dylib",
}


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True, type=Path)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--min-app-version", default="")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    version = args.tag.removeprefix("v")
    if version == args.tag or not version:
        raise SystemExit(f"tag 须形如 v1.0.0: {args.tag}")

    files = {}
    for key, name in FILES.items():
        path = args.dir / name
        if not path.is_file() or path.stat().st_size == 0:
            raise SystemExit(f"缺少产物: {path}")
        files[key] = {
            "url": f"https://github.com/{args.repo}/releases/download/{args.tag}/{name}",
            "sha256": sha256_of(path),
            "size": path.stat().st_size,
        }

    manifest = {
        "id": COMPONENT_ID,
        "version": version,
        "abi": ABI,
        "minAppVersion": args.min_app_version or "<发布时填写>",
        "files": files,
    }
    text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
