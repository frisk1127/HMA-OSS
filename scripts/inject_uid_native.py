#!/usr/bin/env python3
"""Inject the custom uid-native arm64-v8a.so loader into Gradle-built Zygisk module ZIPs."""
import hashlib
import re
from pathlib import Path
import sys
import zipfile


def inject_zip(zip_path: Path, so_path: Path) -> None:
    if not zip_path.is_file():
        raise SystemExit(f"Module ZIP not found: {zip_path}")
    if not so_path.is_file():
        raise SystemExit(f"Native loader not found: {so_path}")

    so_bytes = so_path.read_bytes()
    if so_bytes[:4] != b"\x7fELF" or so_bytes[4] != 2:
        raise SystemExit(f"Invalid ELF64 binary: {so_path}")
    so_sha256 = hashlib.sha256(so_bytes).hexdigest()

    tmp_path = zip_path.with_suffix(".zip.tmp")
    replaced = False
    verify_updated = False
    seen = set()

    with zipfile.ZipFile(zip_path, "r") as src, zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            name = item.filename
            seen.add(name)
            if name == "zygisk/arm64-v8a.so":
                dst.writestr(item, so_bytes)
                replaced = True
            elif name == "customize.d/00-verify-resources.sh":
                text = src.read(name).decode("utf-8")
                updated, count = re.subn(
                    r"(do_verify\s+zygisk/arm64-v8a\.so\s+)[0-9a-fA-F]{64}",
                    rf"\g<1>{so_sha256}",
                    text,
                )
                if count != 1:
                    raise SystemExit(f"Failed to update arm64-v8a.so hash in {name} (matches={count})")
                dst.writestr(item, updated.encode("utf-8"))
                verify_updated = True
            else:
                dst.writestr(item, src.read(name))

        if not replaced:
            dst.writestr("zygisk/arm64-v8a.so", so_bytes)
            replaced = True

    required = {"classes.dex", "manager.apk", "module.prop", "customize.sh"}
    missing = required - seen
    if missing:
        tmp_path.unlink(missing_ok=True)
        raise SystemExit(f"Module ZIP {zip_path} is missing expected entries: {sorted(missing)}")

    tmp_path.replace(zip_path)
    print(f"Injected {so_path} ({len(so_bytes)} bytes, sha256={so_sha256}, verify_updated={verify_updated}) into {zip_path}")


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("Usage: inject_uid_native.py <arm64-v8a.so> <module.zip> [more.zip ...]")
    so_path = Path(sys.argv[1])
    for target in sys.argv[2:]:
        inject_zip(Path(target), so_path)


if __name__ == "__main__":
    main()
