# Tools

No prebuilt binaries are shipped; build everything yourself with the
`aarch64-linux-gnu-gcc` cross toolchain (static binaries, no Android NDK).

```
ghost/      temporary root on stock RMX2030EX_11_C.73 (CVE-2026-43499 port)
qsee/       QSEECom helpers and the cryptoeng TA storage tools
scripts/    helper scripts (root, ADB UI automation, Magisk zip builder)
reference/  reference QSEE storage table (newtable.bin) produced during the exploit
```

## ghost/ — temporary root on stock C.73

```bash
cd ghost
aarch64-linux-gnu-gcc -static -O2 -pthread -D__ARM \
  -DTARGET_CONFIG_H='"targets/rmx2030-c73/target.h"' -Isrc -I. \
  src/ghost_main.c src/main.c src/fops.c src/kgsl_leak.c src/pipe.c \
  src/root.c src/slide.c src/util.c -o ghost_v6
aarch64-linux-gnu-gcc -static -O2 helper/gmph2.c -o gmph2
aarch64-linux-gnu-gcc -static -O2 helper/segv.c -o segv
```

`ghost_v6` needs the exact kernel offsets in
`targets/rmx2030-c73/target.h` (stock C.73, kernel `4.14.117-perf+`). It does
not work on the crDroid kernel (4.14.357-openela-Stormbreaker). On a successful
run it prints `ghost done root_child_done=1` and starts the root daemon
(`/dev/rcmd`, `/dev/rout`). The daemon lives until the next reboot.

## qsee/ — QSEECom / TEE storage

Build:

```bash
cd qsee
for t in stor_tool14 stor_tool16 qsee_tool kmsend qload uefi_tool; do
  aarch64-linux-gnu-gcc -static -O2 "$t.c" -o "$t"
done
```

Required on-device files:

- `/data/local/tmp/cryptoeng_raw.img` — assembled from your own device's signed
  `cryptoeng` TA split images (`cryptoeng.mdt`, `.b00`..`.b07`). Not included:
  proprietary Qualcomm/OPPO firmware. Size on C.73: 111,195 bytes.
- For `stor_tool16`, the cmnlib runtime base of the current boot is compiled in
  (`0x3c60d000` in the published source, from the tested boot). cmnlib is
  randomized per boot; update `CLOSE` or read the GOT/PLT first.

`stor_tool14` modes:

```
open <partid> | devinfo | add <id> <size>
read  <handle> <lba> <count> [outfile]
write <handle> <lba> <count> <infile>
xwrite <handle> <lba> <count> <infile>
readp  <partid> <lba> <count> [outfile]     open+read via ROP
writep <partid> <lba> <count> <infile>     open+write via ROP
wread / readto <partid> <lba> <count> <addr>          arbitrary TA address
wreadoff / readtooff <partid> <lba> <count> <offset>  relative to slide+0x10000
```

`stor_tool16 closep <partid>` opens the partition and calls
`qsee_stor_remove_client` in cmnlib — the close-handle bug used to remove
storage-table entries.

`qsee_tool.c` is the early QSEECom loader/command tool (loads keymaster TA from
a ELF/split image, sends `0x200`–`0x205` Keymaster commands); `kmsend.c` and
`qload.c` are minimal loaders used while probing other TAs; `uefi_tool.c` sends
commands to `qcom.tz.uefisecapp` (see WRITEUP, UEFI section — requires keeping
an fd open so QSEECom does not unload the TA).

## scripts/

- `run_ghost.sh` — push + run the root exploit (`ADB_SERIAL=...`).
- `rcmd.sh` — send a command to `/dev/rcmd` and print `/dev/rout`.
- `setup_rootd2_cmd.sh` — second root daemon bound to `/dev/rcmd2`/`/dev/rout2`
  (useful when the first daemon is busy).
- `ui.py` — `uiautomator dump` + `input tap/swipe/text/key` automation helper.
- `make_magisk_boot_zip.py` — builds a small edify sideload zip from a crDroid ROM
  zip plus Magisk-patched `boot.img`.
- `patch_rom_zip.py` — replaces `boot.img` inside a crDroid OTA zip by copying
  raw zip records (used for the 12.12 -> 12.14 in-place update with root).

## reference/

`newtable.bin` is the 2048-byte QSEE storage table written during the working
unlock (for layout reference on C.73). It keeps the stock entries 0..10 and
adds the overlapping `0x4b4d4449` alias for KMTB DeviceInfo (start 12, size 8,
ACL `b9d74f0aa7e3e753`).
