#!/usr/bin/env python3
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import urllib.request

MAX_BYTES = 10 * 1024 * 1024  # 10 MB cap
ELF_MAGIC = b"\x7fELF"


def quarantine_url(url: str, quarantine_dir: Path) -> dict:
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "Wget/1.21.4"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = resp.read(MAX_BYTES + 1)

    if len(data) > MAX_BYTES:
        raise ValueError("Payload exceeds maximum allowed size")

    sha256 = hashlib.sha256(data).hexdigest()
    is_elf = data.startswith(ELF_MAGIC)
    ext = ".elf" if is_elf else ".bin"
    out_file = quarantine_dir / f"{sha256}{ext}"
    meta_file = quarantine_dir / f"{sha256}.json"

    out_file.write_bytes(data)
    meta = {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "source_url": url,
        "sha256": sha256,
        "size_bytes": len(data),
        "is_elf": is_elf,
        "stored_path": str(out_file),
    }
    meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: quarantine_elf.py <url>", file=sys.stderr)
        sys.exit(1)
    result = quarantine_url(sys.argv[1], Path("quarantine"))
    print(json.dumps(result, indent=2))