#!/usr/bin/env python3
"""Build a crDroid-recovery-sideloadable edify zip that writes a patched boot.img.

It reuses update-binary (the edify updater) from the crDroid ROM zip, so the
resulting package behaves exactly like the ROM's own boot flashing step.

Usage:
    make_magisk_boot_zip.py <crdroid-rom.zip> <patched-boot.img> <out.zip>
"""
import os
import sys
import zipfile

UPDATER = "META-INF/com/google/android/updater-script"
UPDATE_BINARY = "META-INF/com/google/android/update-binary"

SCRIPT = """ui_print("****************************************");
ui_print(" Flashing Magisk-patched boot image");
ui_print("****************************************");
show_progress(0.500000, 10);
package_extract_file("boot.img", "/dev/block/bootdevice/by-name/boot");
ui_print("Boot image flashed.");
"""


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    rom, boot, out = sys.argv[1:4]
    if not os.path.isfile(rom) or not os.path.isfile(boot):
        print("missing input file", file=sys.stderr)
        return 1
    if os.path.getsize(boot) == 0:
        print("empty boot image", file=sys.stderr)
        return 1

    with zipfile.ZipFile(rom) as z:
        try:
            update_binary = z.read(UPDATE_BINARY)
        except KeyError:
            print(f"{UPDATE_BINARY} not found in {rom}", file=sys.stderr)
            return 1
        if len(update_binary) < 1000:
            print("update-binary looks wrong (too small)", file=sys.stderr)
            return 1

    def add(z, name, data, mode=0o644):
        zi = zipfile.ZipInfo(name, date_time=(2026, 12, 29, 22, 0, 0))
        zi.external_attr = (mode & 0xFFFF) << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(zi, data)

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        add(z, UPDATE_BINARY, update_binary, 0o755)
        add(z, UPDATER, SCRIPT.encode(), 0o644)
        add(z, "boot.img", open(boot, "rb").read(), 0o644)
    print("wrote", out, os.path.getsize(out), "bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
