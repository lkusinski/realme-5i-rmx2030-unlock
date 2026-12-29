# Technical write-up — unlocking realme 5i RMX2030 (C.73) from scratch

This is a condensed, cleaned-up version of the research diary. Everything was
tested on one **realme 5i RMX2030 (r5x, SM6125)** running
**RMX2030EX_11_C.73** (Android 10 / realme UI 1.0, A-only, kernel
`4.14.117-perf+`, verified boot green) in December 2026. Addresses and offsets
are specific to this firmware.

> The device was owned by the person doing the work; all experiments were on
> that single phone. Keep full partition backups before touching anything. The
> exploit temporarily gives root and writes RPMB-backed TEE storage — a wrong
> value can leave the device unbootable.

## 0. Summary of the chain

```
stock C.73 (locked, no fastboot)
   │
   ├─ 1. GhostLock (CVE-2026-43499) port ──► temporary root shell
   │       KGSL stale-VMA KASLR leak → rtmutex PI race/rawmidi write →
   │       pipe physrw → modprobe_path/core_pattern → /dev/rcmd daemon
   │
   ├─ 2. cryptoeng TA ROP via /dev/qseecom ──► qsee_stor_* arbitrary calls
   │       0x1775 disclosure → TA slide + canary + shm base
   │       close-handle bug → remove table entries → add(start=0,size=4)
   │       overwrite QSEE storage table in RPMB (sectors 0..3)
   │
   ├─ 3. forged table adds alias 0x4b4d4449 → KMTB DeviceInfo (sectors 12..19)
   │       read DeviceInfo, set [0x0d]=[0x0e]=1, write back, reboot
   │       → bootloader unlocked (orange, flash.locked=0)
   │
   ├─ 4. dd crDroid recovery via root, reboot recovery, sideload ROM+GApps
   │       (no fastboot needed)
   │
   └─ 5. Magisk: patch boot.img from ROM zip; wrap in edify zip;
           sideload from crDroid recovery; grant shell in Magisk app
```

## 1. What did not work

### Official unlock (DeepTesting) — dead
The In-Depth Test APK protocol (v1 AES/`O_NETON`, `applyLkUnlock`) returns
`-1002 该机型不支持申请` for RMX2030/RMX2030EX/RMX1911 and friends; status
endpoint returns `-1008 未提交申请`; v2 needs a HeyTap token and an allow-listed
model. No legal OPPO token was available.

### Fastboot is gated by an OPPO RSA signature
In ABL (`0x33e7c` = `FastbootApp`) the entry point calls
`ReadSecurityState` (`0xc618`); when secure boot is reported, it reads a
512-byte credential from `opporeserve1` (eMMC LBA 8710, offset `0x440c00`;
UFS offset `0x45a000`), checks the 8-char serial (`+0x100`), optional model
(`+0x12c`, checked against RPMB via `0x8310`) and calls
`VB_Fastboot_Unlock_Verify` in `VerifiedBootDxe` (`0x27c8`), which verifies an
RSA-2048 signature with the public key at RVA `0xd8b1` (exponent `0x10001`).
The `opporeserve1` credential block is all zeroes; there is no project
whitelist in ABL. Failure path prints `fastboot_unlock_verify error and
reboot.` and resets. `IsAllowUnlock` (`frp` last byte = 1) is necessary but not
sufficient. This remains true after the final unlock — fastboot never starts.

`misc`/`boot-fastboot` tricks also do nothing: the `boot-fastboot` branch in
C.73 ABL is dead code (`0x153d8: mov w0, wzr; ret`).

### `devinfo` is not the backend
Writing `is_unlocked`/`is_unlock_critical` bytes `[0x0d]=[0x0e]=1` into the
`devinfo` partition changed nothing: after reboot the phone was still
`ro.boot.verifiedbootstate=green`, `ro.boot.flash.locked=1`. The write also
survived, proving it was simply ignored. ABL's verified-boot code
(`RWDeviceState` at `0x156c`) picks the backend by SCM security state:
`((state & 0x47) == 0x40)` → Keymaster TA via QSEECom (`0x202`/`0x203`),
otherwise fallback to `devinfo` — but on this unit the RPMB/Keymaster path is
what actually runs.

### Keymaster `0x202/0x203` and the SW fuse
Keymaster TA handler table (TA VA base `0x10000`, file offset `0x31628`):

| cmd | handler | meaning |
|---|---|---|
| `0x200` | `0x5e4` | GET_VERSION |
| `0x201` | `0xbb54` | SET_ROT |
| `0x202` | `0xb62c` | READ_KM_DEVICE_STATE |
| `0x203` | `0xb8c0` | WRITE_KM_DEVICE_STATE |
| `0x204` | `0xbe3c` | MILESTONE_CALL (`qsee_blow_sw_fuse(1)`) |
| `0x205` | `0xbe90` | GET_AUTH_TOKEN_KEY |

`0x202/0x203` first check `qsee_is_sw_fuse_blown(1)`. The boot chain
(`VerifiedBootDxe::SendMilestone` → TA `0x204`) blows SW fuse 1 on the first
verified boot; the fuse state is OR-only (`qsee_blow_sw_fuse`, no clear path)
and `0x202` returns `-15` (`f1 ff ff ff` error from Android). So Keymaster
cannot be used to write DeviceInfo on a normal boot.

### `vbmeta` rename / AVB bypass
`LoadImageAndAuthVB2` (`0x5ab0`) always runs `AvbSlotVerify`; missing or
renamed vbmeta leads to verification failure and then to the FastbootApp gate
→ reset loop. Not usable.

### UEFI Variable TA (`qcom.tz.uefisecapp`) / BDS boot order
An interesting alternative was explored: the XBL BDS reads `BootNext`,
`BootOrder` and `Boot####` variables, and the UEFI variable TA is reachable
from Android through `/dev/qseecom` (commands `0x8000`–`0x8018`). Writing a
custom `Boot####` in a FAT partition (`bluetooth`, `logfs`, `modem`) could boot
an EFI app before ABL. Two traps: `qseecom_release()` of the last fd unloads
the TA (`ref_cnt` 1→0), and reloading it from Android sets `IsReloadedFlag` (SW
fuse 2), after which `svc_uefi_var_entry` rejects all commands with
`0x80000003`. This route was left aside once the storage-table exploit worked.

### 64-bit TA loading / TA identity
Loading 64-bit TA images through QSEECom (`soter64`, `km_split`) failed with
SCM `-38/-1`; only 32-bit TA images load. A TA's identity/ACL is the first 8
bytes of `SHA256(name)` from the signed metadata segment (e.g. `cryptoeng` →
`b9d74f0aa7e3e753`, `keymaster64` → `0dd1dd5507751483`). Loading a signed 32-bit
TA under a different nonexistent name does not change its ACL.

## 2. Stage 1 — temporary root on stock C.73 (GhostLock port)

`tools/ghost/` is the RMX2030 port of the GhostLock exploit
(CVE-2026-43499), with target offsets in
`targets/rmx2030-c73/target.h` derived from the exact C.73 `vmlinux`.

Chain (`ghost_main.c`):

1. **KASLR leak via KGSL stale VMA** (`kgsl_leak.c`): a KGSL user-page mapping
   with no cache maintenance lets a `CP_MEM_WRITE` read stale DRAM from a freed
   `vm_area_struct`; the leaked `ext4_file_vm_ops` pointer gives the kernel slide
   (`SLIDE_CHILD_ATTEMPTS` = 64 because the leak is probabilistic). On the
   stock kernel this succeeds within a few attempts.
2. **rtmutex PI race → stack paint → rawmidi arbitrary write** (`fops.c`,
   `main.c`): writes kernel pointers through `rawmidi`/`sendmsg` stack paint.
3. **pipe physical read/write** (`pipe.c`): once a pipe buffer head is
   controlled, kernel virtual→physical translation lets the exploit patch
   kernel memory.
4. **Privilege escalation** (`root.c`, `util.c`): overwrite `modprobe_path` and
   `core_pattern` to execute a helper via UMH (user mode helper). The helper
   `gmph2` cannot create files in `/data` when executed by UMH because kthreadd
   has no fscrypt keyring (`ENOKEY`), so it uses `/dev/rcmd`, `/dev/rout`,
   `/dev/root_marker`, `/dev/root_daemon.lock` and runs a loop that executes
   commands from `/dev/rcmd` as root (`u:r:kernel:s0`).
5. **Page-cache warm-up**: after a fresh boot the helper binary is not in
   page cache, so UMH exec fails (`Core dump to |/data/local/tmp/gmph2 pipe
   failed`). Running `cat /data/local/tmp/gmph2 >/dev/null` from a normal ADB
   shell, plus the tiny `segv` program (sets `RLIMIT_CORE` and segfaults)
   triggers the core-dump helper; `/dev/rcmd` then appears.

On a stock C.73 boot this takes about 13 seconds when it works. Root is lost on
every reboot.

## 3. Stage 2 — abusing the signed `cryptoeng` TA

`cryptoeng` is a 32-bit TA loaded by a vendor service at boot; the same signed
image can be loaded from `/dev/qseecom` (`tools/qsee/qsee_tool.c`,
`stor_tool14.c`). The binary image is extracted from the phone firmware
(`cryptoeng.mdt` + `.b00..b07`, concatenated to `/data/local/tmp/cryptoeng_raw.img`).

### Disclosure and ROP

`stor_tool14.c` sends command `0x1775` with crafted request parameters (AES
decrypt path, slot 3, indexes 11 and 12) and gets back 32-byte plaintext blocks
that XOR down to 16 bytes containing: the TA stack canary, `r8`, `r9`, `r10`
and a return address (`lr`). From those:

```
slide = lr - 0x1b2c1
shm   = r8 - 0x2004
```

`shm = 0x5e460000` on the tested boot is the physical shared-buffer address
mapped identity into the TA address space. The TA maps only
`0x5e460000..0x5e461fff` (0x2000 bytes); the earlier choice `shm+0x4000` was
unmapped and failed. The usable I/O buffer is `shm+0x1800` (max 0x800 = 4
sectors).

ROP gadgets/functions (relative to `slide`, Thumb bit set where needed):

| symbol | offset | role |
|---|---|---|
| GA | `slide + 0x1081c + 1` | `pop {r0,r1,r2,r5,pc}` |
| GB | `slide + 0x12838 + 1` | `pop {r0,r2,r3,r4,r6,pc}` |
| GC | `slide + 0x2020e + 1` | `pop {r4,r5,r6,r7,lr}; bx r3` |
| GRET | `slide + 0x107d0 + 1` | return / trampoline |
| GSTORE | `slide + 0x136b0 + 1` | storage helper |
| R_INIT | `slide + 0x1030a + 1` | init |
| F_DEVINIT | `slide + 0x10150` | `qsee_stor_device_init` PLT stub |
| F_READ | `slide + 0x10168` | `qsee_stor_read_sectors` |
| F_DEVGI | `slide + 0x10174` | `qsee_stor_device_get_info` |
| F_OPEN | `slide + 0x10180` | `qsee_stor_open_partition` |
| F_ADD | `slide + 0x1018c` | `qsee_stor_add_partition` |
| F_WRITE | `slide + 0x10198` | `qsee_stor_write_sectors` |

Shared-buffer layout used by the forged structures:
`devh = shm+0x700`, `kmh = shm+0x720`, `clients = shm+0x1200`,
ROP slots = `shm+0x1400`, I/O buffer = `shm+0x1800`.

The close primitive (`stor_tool16.c` → `closep <partid>`) calls
`qsee_stor_remove_client` in cmnlib (`cmnlib_base + 0x1ca31`; cmnlib base
changes across boots, read it from the TA GOT/PLT before using). The tool
builds a compact ROP chain that does `devinit → open(partid) → close(clients)`
through the TA stubs and the cmnlib function.

### QSEE storage table

The storage table is stored in RPMB sectors 0..3 (QSEE sector = 512 B, so 2048
bytes = 8 raw 256-byte RPMB blocks). Layout observed on this phone:

```
offset 0x00  u32 magic      "PTBL" (0x4c425450 LE)
offset 0x04  u32 version    0x10200
offset 0x08  u32 used       0xbd in the final table
offset 0x0c  u32 count      number of entries (12 in the final table)
offset 0x10  entries[count], each 16 bytes:
             u32 id, u16 start (sector), u16 size (sectors), u8 acl[8]
```

Original entries (0..10):

| # | id | start | size | ACL |
|---|---|---|---|---|
| 0 | `0x0` | 8 | 4 | `0000000000000000` |
| 1 | `0x4b4d5442` (KMTB) | 12 | 40 | `0dd1dd5507751483` (keymaster64) |
| 2 | `0x474b3232` (GK22) | 52 | 24 | `0dd1dd5507751483` |
| 3 | `0xff03` | 76 | 64 | `b9d74f0aa7e3e753` (cryptoeng) |
| 4 | `0x53515446` | 140 | 20 | `2adc46e99afb78ba` |
| 5 | `0xff00` | 160 | 8 | `88e2cce43eeadb36` |
| 6 | `0xff02` | 168 | 8 | `b9d74f0aa7e3e753` |
| 7 | `0x18ba39` | 176 | 4 | `0dd1dd5507751483` |
| 8 | `0x214b4102` | 180 | 4 | `2adc46e99afb78ba` |
| 9 | `0x22c` | 184 | 1 | `e4aa35d285e46d0c` |
| 10 | `0x2025a69` | 185 | 4 | `e4aa35d285e46d0c` |

`start` grows on every normal `add_partition`, so overlaps cannot be created
directly. The close-handle bug changes that:

1. `stor_tool16 closep 0x54534554` zeroes the last entry and bumps count;
2. `stor_tool16 closep 0x54455354` drops `count` to 12, `used=0xbd`, entry 11
   zeroed;
3. `stor_tool14 add 0x4f564c50 4` creates a new entry with **start=0, size=4**
   and cryptoeng ACL — it overlaps sectors 0..3, i.e. the storage table itself;
4. `stor_tool14 writep 0x4f564c50 0 4 newtable.bin` overwrites the table.

The forged table in `tools/reference/newtable.bin` keeps entries 0..10 and adds:

```
entry 11: id=0x4b4d4449  start=12  size=8  acl=b9d74f0aa7e3e753 (cryptoeng)
```

This is an alias for KMTB's first 8 sectors (DeviceInfo, 4096 bytes). After the
next reboot QSEE reloads the table from RPMB and the alias opens from the
cryptoeng TA.

### Unlock

Using the alias (and only reading 2048 B at a time because of the TA shared
buffer limit):

```
stor_tool14 readp 0x4b4d4449 0 4 /dev/di0.bin     # magic "ANDROID-BOOT!" at 0
# patch bytes 0x0d and 0x0e to 0x01
stor_tool14 writep 0x4b4d4449 0 4 /dev/di0_patched.bin
# verify with readp
reboot
```

At first boot after the table swap the flags read back `0,0` (ABL rewrites
DeviceInfo through its verify path). After patching them to `1,1` and doing a
second reboot the phone booted with:

```
ro.boot.verifiedbootstate=orange
ro.boot.flash.locked=0
ro.boot.vbmeta.device_state=unlocked
ro.boot.veritymode=enforcing
```

The phone dropped into ColorOS "recovery mode v1.2" asking to format data
(standard after unlock); formatting data and rebooting brought up stock
Android 10 with ADB enabled. Verified boot now reports orange while `devinfo`
still has its old untouched bytes.

## 4. Stage 3 — crDroid 12.12 without fastboot

Detailed commands are in [CRDROID.md](CRDROID.md). Key points:

- Root is lost on every reboot; re-run `ghost_v6` on stock to get `/dev/rcmd`.
- Flash `20260914-recovery.img` (64 MiB) with `dd` to
  `/dev/block/bootdevice/by-name/recovery` (`/dev/block/mmcblk0p60`, 131072
  sectors) and verify SHA-256 readback.
- **YMMV note about files:** the separately linked `20260914-boot.img` and
  `20260914-recovery.img` have different hashes from `boot.img` and
  `recovery.img` inside the ROM zip. The ROM zip flashes its own `boot.img`,
  `dtbo.img` and `vbmeta.img` (not `recovery.img`). Use the standalone
  `20260914-recovery.img` for the recovery partition, but extract `boot.img`
  from the ROM zip for Magisk patching.
- crDroid recovery's ADB shows `unauthorized` (it looks for keys under
  `/product/etc/security/adb_keys`), but `adb sideload` needs no auth:
  - Factory reset → Format data/factory reset
  - Apply update → Apply from ADB → `adb sideload crDroid...zip` (status 0)
  - Apply from ADB again → `adb sideload NikGapps...zip` (status 0)
  - Reboot system now.
- First boot takes several minutes. crDroid 12.12 reports Android 16, build
  `BP4A.251205.006`, kernel `4.14.357-openela-Stormbreaker-g07c256f79f74`.
- **Spoofing note:** inside crDroid `getprop ro.boot.verifiedbootstate` says
  `green`, `ro.boot.flash.locked=1`, `ro.boot.vbmeta.device_state=locked` and
  `ro.build.fingerprint` is a fake stock realme Android 10 fingerprint — that's
  crDroid's Play Integrity spoofing. `/proc/cmdline` still contains the real
  `androidboot.verifiedbootstate=orange` passed by ABL. Don't mistake the
  spoofed props for a re-locked bootloader.

## 5. Stage 4 — Magisk 31.1 via an edify sideload zip

`ghost_v6` does not work on the crDroid kernel (the KGSL KASLR leak fails with
`status=0x100` on 64/64 attempts; different kernel). Instead:

1. Install `Magisk-v31.1.apk`, push `boot.img` extracted from the **ROM zip**
   to `/sdcard/Download/boot.img`.
2. In Magisk: Install → Select and Patch a File → `boot.img` → gives
   `magisk_patched-31100_xxxxx.img` (67,108,864 bytes). Pull it back to the PC.
3. Build an edify flashable zip (`tools/scripts/make_magisk_boot_zip.py`)
   containing:
   - `META-INF/com/google/android/update-binary` taken from the crDroid ROM
     zip (the 2.6 MB edify updater binary),
   - `META-INF/com/google/android/updater-script`:
     ```
     ui_print("Flashing Magisk-patched boot image");
     package_extract_file("boot.img", "/dev/block/bootdevice/by-name/boot");
     ```
   - `boot.img` = patched image.
4. Reboot to crDroid recovery, Apply update → Apply from ADB, `adb sideload
   magisk_boot_flash.zip`, reboot system.
5. Magisk 31.1 runs (`magisk -v` → `31.1:MAGISK:R`, `/product/bin/su`).
   Note: crDroid recovery's `otacerts.zip` contains only the crDroid release
   cert, yet sideloading NikGapps and our custom zip both succeeded — in
   practice manual sideload did not reject them. YMMV if recovery changes.
6. Magisk 31 denies `su` from ADB shell by default until a policy row exists
   (`su: request rejected (2000)` in logcat). Open Magisk → Superuser → the
   `Grant Superuser` FAB → check `com.android.shell` (Shell) → it writes the
   policy immediately. Then `su -c id` returns
   `uid=0(root) context=u:r:magisk:s0`.

## 6. Optional setup notes

- **GApps:** NikGapps crDroid official arm64 16 installs 27 Google packages
  including GMS, Play Store and `com.google.android.projection.gearhead`
  (Android Auto) + its overlay. Sign in to a Google account in Play Store for
  Android Auto; no account is created by the ROM.
- **Tailscale:** download the direct APK from `pkgs.tailscale.com/stable/`
  (universal APK), install, log in; device appears under its hostname on the
  tailnet. Set `settings put secure always_on_vpn_app com.tailscale.ipn`
  (`always_on_vpn_lockdown=0`) so it reconnects after reboot.
- **Wireless debugging over Tailscale:** enable Developer options → Wireless
  debugging; when paired with the same ADB key as the PC, `adb connect
  <tailscale-ip>:<port>` works without USB and shows up as a second transport.
  The TLS port changes/off after reboots depending on the build; re-enable in
  Developer options after a reboot.
- **Screen lock:** Play Store purchases require a secure lock screen. The
  lock-screen grace period is `Settings.Secure.lock_screen_lock_after_timeout`
  (ms, max 30 min there). The "Power button instantly locks" toggle, however,
  is stored by `LockSettingsService`, **not** in Settings.Secure/System — the
  usual `settings put` keys have no effect; toggle it in the UI:
  Settings → Security & privacy → Device unlock → Screen lock (enter PIN) →
  turn off "Lock with power button". Then a power press only sleeps the screen.
- **MTP while locked:** Developer options → Default USB configuration → File
  transfer applies when connected to a trusted host and the phone is unlocked.
  Android blocks MTP while the keyguard is showing (charge/ADB only); this is
  intentional.
- **SetupWizard leftovers:** after first boot crDroid may show a notification
  "Finish setting up your device" from `com.google.android.setupwizard`. Once
  setup is done, `pm disable-user --user 0 com.google.android.setupwizard`
  removes it; `am force-stop com.android.settings` clears the crDroid donation
  notification.

## 7. Pitfall list (the things that cost the most time)

| Problem | Cause / fix |
|---|---|
| `adb reboot bootloader` always returns to Android | OPPO fastboot RSA gate; do not fight it, use root+dd+sideload |
| `devinfo` edits ignored | real backend is RPMB/KMTB via Keymaster/VB, not `devinfo` |
| Keymaster `0x202/0x203` return `-15` | SW fuse 1 blown by boot chain (`0x204`), OR-only |
| `qsee_stor_add_partition` cannot overlap | start always grows; use close-handle bug to remove last entries then add with start=0 |
| TA read/write via `shm+0x4000` fails | TA maps only 0x2000 of the shared buffer; use `shm+0x1800`, max 4 sectors |
| `stor_tool16` fails after reboot | `CMN_BASE` for cmnlib changes; read it from the TA GOT before editing `CLOSE` |
| UMH helper exec fails (`ENOKEY`) | kthreadd has no fscrypt keyring; `cat` the helper from shell to warm page cache, use `/dev/*` for control files |
| TA `qcom.tz.uefisecapp` commands rejected | `qseecom_release` unloaded it; re-loading sets `IsReloadedFlag` → `0x80000003` |
| 64-bit TA load fails (SCM -38/-1) | only 32-bit TAs load on this TZ |
| SourceForge download ~150 KB/s and stalls | default mirror is slow; use the redirect token with `phoenixnap`/`pilotfiber`/`netix` `.dl.sourceforge.net` mirrors (~4–5 MB/s) |
| `20260914-boot.img` hash differs from ROM zip `boot.img` | patch the ROM zip's `boot.img`, not the standalone support file |
| crDroid recovery `adb` unauthorized | recovery uses `/product/etc/security/adb_keys`; sideload still works without auth |
| `ghost_v6` fails on crDroid | KGSL leak status 0x100 on kernel 4.14.357; use Magisk patch + edify sideload instead |
| `su` from ADB returns permission denied | Magisk 31 needs a DB policy; grant `com.android.shell` in Superuser tab |
| `settings put ... power_button_instantly_locks` does nothing | stored in LockSettingsService; toggle in Screen lock UI |
| MTP not offered while locked | Android security policy; unlock the phone first |

## 8. Timeline

- Dec 28 09:17 – Dec 29 22:21 (about 37 hours wall-clock, with long waits for
  the owner to unlock the screen after reboots and overnight).
- Main phases: research + host tooling + backups + stock C.73 update (morning
  Dec 28); GhostLock port and root (evening); ABL/Keymaster/devinfo/fastboot
  analysis (night); UEFI/BDS alternative (morning Dec 29); QSEE storage exploit
  and unlock (afternoon/evening); crDroid/GApps/Magisk (evening).
