#!/usr/bin/env python3
"""Publish a Gate library and its compatible loader configuration atomically."""

import argparse
import base64
import datetime
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import urllib.error
import urllib.request


REPOSITORY = "iHOWi2/gate-pubgm-updates"
BRANCH = "main"
BANGJO_URL = "https://github.com/Ardiandri/ZOLOC/raw/refs/heads/main/libBangjo.so"
RAW_BASE = f"https://raw.githubusercontent.com/{REPOSITORY}/{BRANCH}"


def derive(values):
    return bytes((value & 255) ^ 95 ^ ((index * 29) & 255)
                 for index, value in enumerate(values))


def encrypt_config(plaintext):
    key = derive([-85, -3, 46, 93, -67, 87, -26, 51,
                  -57, 23, -94, -106, 76, 71, 125, -56])
    iv = derive([99, 104, -11, 29, 45, 112, -78, -64,
                 -96, 35, -83, 106, -29, 112, 84, 105])
    encrypted = subprocess.run(
        ["openssl", "enc", "-aes-128-cbc", "-K", key.hex(), "-iv", iv.hex()],
        input=plaintext.encode(), capture_output=True, check=True,
    ).stdout
    return base64.b64encode(encrypted) + b"\n"


def prepare(library_path, version, directory):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", version):
        raise ValueError("Version must contain only ASCII letters, digits, '.', '_' or '-'")
    if version in {".", ".."}:
        raise ValueError("Invalid version")
    library = library_path.read_bytes()
    if (len(library) < 64 or library[:6] != b"\x7fELF\x02\x01"
            or struct.unpack_from("<H", library, 16)[0] != 3
            or struct.unpack_from("<H", library, 18)[0] != 183):
        raise ValueError("Expected an ELF64 little-endian AArch64 shared library")
    patches = (directory / "patches.txt").read_text().strip()
    for line in patches.splitlines():
        if not re.fullmatch(r"[^,\s]+,[012]", line):
            raise ValueError(f"Invalid patch entry: {line!r}")
    digest = hashlib.sha256(library).hexdigest()
    artifact = f"versions/{version}/libgate.so"
    main_url = f"{RAW_BASE}/{artifact}"
    plaintext = f"{main_url}\n\n{BANGJO_URL}\n\n{patches}\n"
    manifest = {
        "schema_version": 1,
        "version": version,
        "game_version": "4.7.0",
        "abi": "arm64-v8a",
        "size": len(library),
        "sha256": digest,
        "url": main_url,
        "bangjo_url": BANGJO_URL,
        "config_url": f"{RAW_BASE}/cfg.txt?v=0001",
        "built_in_bypass": False,
        "published_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    return {
        artifact: library,
        "libgate.so": library,
        "cfg.txt": encrypt_config(plaintext),
        "cfg.plain.txt": plaintext.encode(),
        "version.json": (json.dumps(manifest, indent=2) + "\n").encode(),
        "SHA256SUMS": (f"{digest}  libgate.so\n{digest}  {artifact}\n").encode(),
    }


def api(token, path, method="GET", body=None):
    payload = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(
        "https://api.github.com" + path, data=payload, method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gate-update-publisher",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"GitHub HTTP {error.code}: {error.read().decode()}") from None


def publish(files, version, token):
    prefix = f"/repos/{REPOSITORY}"
    reference = api(token, f"{prefix}/git/ref/heads/{BRANCH}")
    parent = reference["object"]["sha"]
    previous = api(token, f"{prefix}/git/commits/{parent}")
    tree = api(token, f"{prefix}/git/trees/{previous['tree']['sha']}?recursive=1")
    immutable = f"versions/{version}/libgate.so"
    if any(entry["path"] == immutable for entry in tree["tree"]):
        raise ValueError(f"Version {version!r} already exists; choose a new version")
    entries = []
    blobs = {}
    for path, content in files.items():
        digest = hashlib.sha256(content).digest()
        if digest not in blobs:
            result = api(token, f"{prefix}/git/blobs", "POST", {
                "content": base64.b64encode(content).decode(), "encoding": "base64",
            })
            blobs[digest] = result["sha"]
        entries.append({"path": path, "mode": "100644", "type": "blob", "sha": blobs[digest]})
    new_tree = api(token, f"{prefix}/git/trees", "POST", {
        "base_tree": previous["tree"]["sha"], "tree": entries,
    })
    commit = api(token, f"{prefix}/git/commits", "POST", {
        "message": f"Publish Gate {version}", "tree": new_tree["sha"], "parents": [parent],
    })
    api(token, f"{prefix}/git/refs/heads/{BRANCH}", "PATCH", {
        "sha": commit["sha"], "force": False,
    })
    print(f"Published {version}: https://github.com/{REPOSITORY}/commit/{commit['sha']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("version", help="New, unique version, for example 1.0.1")
    parser.add_argument("--prepare-only", type=Path, metavar="DIRECTORY",
                        help="Write publication files locally, without GitHub access")
    arguments = parser.parse_args()
    directory = Path(__file__).resolve().parent
    files = prepare(arguments.library, arguments.version, directory)
    if arguments.prepare_only:
        for name, content in files.items():
            target = arguments.prepare_only / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        print(f"Prepared {len(files)} files in {arguments.prepare_only}")
        return
    for name in ["README.md", "patches.txt", "update.py", "test_update.py", ".gitignore"]:
        files[name] = (directory / name).read_bytes()
    token = os.environ.get("GH_TOKEN") or getpass.getpass("GitHub token (not saved): ")
    if not token:
        parser.error("A GitHub token is required")
    publish(files, arguments.version, token)


if __name__ == "__main__":
    main()
