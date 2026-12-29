# QSEE tools (QSEECom + `cryptoeng` TA storage)

These are the tools from the unlock research. They talk to `/dev/qseecom`
directly via ioctls and allocate ION buffers from the QSECOM heap, so no
Android NDK or vendor libraries are needed — only a static aarch64 binary.

```bash
for t in stor_tool14 stor_tool16 qsee_tool kmsend qload uefi_tool; do
  aarch64-linux-gnu-gcc -static -O2 "$t.c" -o "$t"
done
```

## Files

- **`stor_tool14.c`** — the main storage tool. Loads the signed 32-bit
  `cryptoeng` TA from `/data/local/tmp/cryptoeng_raw.img` (assembled from your
  own device's split `cryptoeng.mdt` + `.b00..b07`), leaks TA slide/canary from
  command `0x1775`, builds a ROP chain in the TA shared buffer, and invokes
  `qsee_stor_device_init/open/read/write/add` via TA PLT stubs.
- **`stor_tool16.c`** — same idea, plus `closep <partid>` which calls
  `qsee_stor_remove_client` in cmnlib (`cmnlib_base + 0x1ca31`). The base is
  boot-randomized; edit `CLOSE` to match the current boot (the published
  constant `0x3c60d000` is from the tested boot).
- **`qsee_tool.c`** — early QSEECom loader/command tool (loads keymaster TA from
  an ELF or split image; sends Keymaster commands `0x200`–`0x205`).
- **`km_read.c`** — Keymaster DeviceInfo read probe.
- **`kmsend.c` / `qload.c`** — minimal TA loader / command sender.
- **`uefi_tool.c`** — prototype for `qcom.tz.uefisecapp` UEFI variable commands
  (see WRITEUP; keep an fd open so QSEECom doesn't unload the TA).

## Requirements on device

- temporary root (GhostLock port) to access `/dev/qseecom` and write
  `/data/local/tmp`.
- `/data/local/tmp/cryptoeng_raw.img` (proprietary TA image, not shipped).
  Expected size on RMX2030EX_11_C.73: 111,195 bytes (`rawmdt = 7260`).
- A matching TA shared-buffer mapping: the TA maps only
  `0x5e460000..0x5e461fff`; the tool uses `shm+0x1800` for I/O (max 0x800
  bytes = 4 sectors). Do not switch to `shm+0x4000` — it is unmapped.

## Storage commands (from `stor_tool14`)

```
open <partid> | devinfo | add <id> <size>
read  <handle> <lba> <count> [outfile]
write <handle> <lba> <count> <infile>
xwrite <handle> <lba> <count> <infile>
readp  <partid> <lba> <count> [outfile]
writep <partid> <lba> <count> <infile>
wread  <partid> <lba> <count> <addr>
readto <partid> <lba> <count> <addr>
wreadoff <partid> <lba> <count> <offset>    # offset relative to slide+0x10000
readtooff <partid> <lba> <count> <offset>
```

`wread`/`readto` read/write arbitrary TA-address memory through the ROP chain;
`wreadoff`/`readtooff` take an offset relative to the TA base (`slide+0x10000`).

## Hardcoded offsets

All TA gadget/stub offsets and the shared-buffer layout in `stor_tool14.c` are
for the C.73 `cryptoeng` TA (TA base is randomized per boot; the tool derives
the slide at runtime). Update them if you use another firmware build.
