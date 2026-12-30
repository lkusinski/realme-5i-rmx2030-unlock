# Step-by-step: crDroid 12.12 (Android 16) + NikGapps + Magisk 31.1 (no fastboot)

Tested after the unlock in [UNLOCK.md](UNLOCK.md), on stock
`RMX2030EX_11_C.73` with `verifiedbootstate=orange` and **fastboot still
blocked** by the OPPO gate. Everything here uses ADB + temporary root + the
crDroid recovery sideload.

## Downloads

Download these on a host with enough disk space (the ROM is 1.5 GB, GApps
450 MB, each image 64 MB):

| File | Where | SHA-256 (this build) |
|---|---|---|
| `crDroidAndroid-16.0-20260914-r5x-v12.12.zip` | crDroid SourceForge for `r5x/12.x` | `610fc3a467b07aeda8fd16c52516ba669299e95a9bb411005bd26aaeb708590f` |
| `20260914-recovery.img` | crDroid `r5x/12.x/recovery/` | `0adcb47de724d9280d60d2c815de3eac666a757293cd2b4a16f7cbb2f8a8482d` |
| `20260914-boot.img` | same folder | `7524be2230a4429f4ddbd7a90289769ed74934bab71509510046c11e9f95b9be` |
| `NikGapps-crdroid-official-arm64-16-20260223-signed.zip` | NikGapps crDroid official | `47b5fdf8b5472b617e8a96fa1385d9457abf850997aea6e31de06edc648c4390` |
| `Magisk-v31.1.apk` | GitHub topjohnwu/Magisk releases | `89cefac0a318afa39fb3880c45c87b036c05bc1ebf02a7a715b7f8d7c26ac6e7` |

SourceForge tip: if the default redirect/mirror gives ~150 KB/s and stalls,
use the mirror hosts `phoenixnap.dl.sourceforge.net`, `pilotfiber.dl.sourceforge.net`
or `netix.dl.sourceforge.net` with the `?viasf=1&fid=...&e=...&st=...` query
from the `sourceforge.net/.../download` redirect. Those gave 4–5 MB/s from a
Windows PC where the plain URL was throttled. Verify all SHA-256 sums before
flashing.

> **File mismatch warning:** the standalone `20260914-boot.img` /
> `20260914-recovery.img` are *not* byte-identical to `boot.img` /
> `recovery.img` inside the ROM zip. Use the standalone **recovery** image for
> the recovery partition (that is the official crDroid instruction), but use
> the **`boot.img` extracted from the ROM zip** for Magisk patching — the ROM
> installer writes its own `boot.img`, `dtbo.img` and `vbmeta.img` to the
> partitions and does not touch `recovery`.

## 1. Flash crDroid recovery with root (fastboot is unavailable)

After unlock, reboot normally. Re-run the GhostLock temporary root from
[UNLOCK.md](UNLOCK.md) step 1 (`ghost_v6`, `gmph2`, `segv`; `cat` warm-up), then
push and write recovery:

```bash
adb push 20260914-recovery.img /data/local/tmp/recovery.img
adb shell 'sha256sum /data/local/tmp/recovery.img'       # must match table above

# from root shell via /dev/rcmd (adjust path if needed):
P=$(readlink -f /dev/block/bootdevice/by-name/recovery)  # /dev/block/mmcblk0p60
cat /sys/class/block/$(basename $P)/size                  # 131072 sectors = 64 MiB
dd if=/data/local/tmp/recovery.img of=$P bs=4096
sync
dd if=$P bs=4096 count=16384 | sha256sum                 # same SHA-256
```

`adb reboot recovery` now boots crDroid Recovery (USB `VID_18D1&PID_D001`,
crDroid logo). Recovery ADB shows `unauthorized` because its adbd reads keys
from `/product/etc/security/adb_keys` instead of `/data/misc/adb`; **sideload
does not need authorization**.

## 2. Wipe and sideload ROM + GApps

On the phone (Volume/Power or touch, depending on recovery build):

1. **Factory Reset → Format data / factory reset** (confirm; erases `/data`).
2. Back to main menu → **Apply update → Apply from ADB**.
3. On the PC:

```bash
adb devices                       # 3e... sideload
adb sideload crDroidAndroid-16.0-20260914-r5x-v12.12.zip
# wait for "Total xfer: 1.00x" and on phone "Install completed with status 0"

# again on the phone: Apply update → Apply from ADB
adb sideload NikGapps-crdroid-official-arm64-16-20260223-signed.zip
# phone shows status 0 (takes a minute or two)
```

4. **Reboot system now**. First boot takes several minutes (crDroid boot
   animation). Finish the setup wizard (language, Wi-Fi; Google sign-in can be
   done later in Play Store).

Note: crDroid recovery's `otacerts.zip` contains only the crDroid release key
(checked in its ramdisk), yet sideloading NikGapps (a different key) and a
custom edify zip both succeeded in practice. Manual sideload did not reject
them here; do not rely on this if recovery changes.

## 3. Verify the ROM and enable ADB

After boot:

```bash
adb shell getprop ro.build.version.release    # 16
adb shell getprop ro.build.display.id         # BP4A.251205.006
adb shell getprop ro.build.security_patch     # or dumpsys package | grep SPL
adb shell cat /proc/cmdline | grep verified   # androidboot.verifiedbootstate=orange
adb shell getprop ro.boot.verifiedbootstate   # green (crDroid spoofing!)
```

`ro.boot.verifiedbootstate=green`, `ro.boot.flash.locked=1` and
`ro.boot.vbmeta.device_state=locked` are **spoofed by crDroid** for Play
Integrity; ABL's real state is `androidboot.verifiedbootstate=orange` in
`/proc/cmdline`. The ROM runs kernel
`4.14.357-openela-Stormbreaker-g07c256f79f74`.

Enable **Developer options** (Settings → About phone → tap Build number 7×),
turn on **USB debugging**, accept the host key, and choose **File transfer**
when connecting to your PC.

## 4. Magisk 31.1 (patch boot.img from the ROM zip, sideload via edify zip)

`ghost_v6` does not work on crDroid's kernel (KGSL leak fails `status=0x100`),
so use the Magisk app and a recovery sideload:

1. Extract `boot.img` from the ROM zip (`unzip crDroid...zip boot.img`). Do not
   use the separately downloaded `20260914-boot.img` (different hash).
2. Install the Magisk APK and patch:

```bash
adb install Magisk-v31.1.apk
adb push boot.img /sdcard/Download/boot.img
```

On the phone: open **Magisk → Install → Select and Patch a File → Download/boot.img**.
Wait for “All done!”, output is `/sdcard/Download/magisk_patched-31100_*.img`.

3. Pull it and build the flashable zip (script extracts `update-binary` from
   the ROM zip and creates `updater-script` + `boot.img`):

```bash
adb pull /sdcard/Download/magisk_patched-31100_xxxxx.img magisk_patched.img
python3 tools/scripts/make_magisk_boot_zip.py \
    crDroidAndroid-16.0-20260914-r5x-v12.12.zip magisk_patched.img magisk_boot_flash.zip
```

4. Reboot to crDroid recovery:

```bash
adb reboot recovery
```

On the phone: **Apply update → Apply from ADB**, then:

```bash
adb sideload magisk_boot_flash.zip     # phone: status 0
# Reboot system now
```

5. After boot Magisk 31.1 is active:

```bash
adb shell 'magisk -v; magisk -V'       # 31.1:MAGISK:R
```

**Grant root to ADB shell:** Magisk 31 denies `su` from shell until a policy
row exists (`logcat` shows `su: request rejected (2000)`). Open **Magisk →
Superuser → Grant Superuser (FAB) → check `Powłoka / com.android.shell`** (the
checkbox writes the DB immediately). Then:

```bash
adb shell 'su -c id'    # uid=0(root) context=u:r:magisk:s0
```

## 5. GApps, Play Store, Android Auto

- Play Store (`com.android.vending`), GMS and Android Auto
  (`com.google.android.projection.gearhead` + overlay
  `com.nikgapps.overlay.androidauto`) are part of the NikGapps crDroid
  official package. Sign in to Google in Play Store before using Android Auto.
- The phone has no SIM in the tested unit; Android Auto needs mobile data or a
  hotspot for navigation/music.
- Optional: Play Integrity / banking apps can be added to Magisk DenyList and
  a Play Integrity Fix module if required.

## 6. Post-install quality-of-life used on the test phone

- **Tailscale:** install `tailscale-android-universal-*.apk` from
  `pkgs.tailscale.com/stable/`, sign in; then:
  `settings put secure always_on_vpn_app com.tailscale.ipn` (and
  `always_on_vpn_lockdown 0`) so the VPN starts after reboot.
- **Wireless debugging over Tailscale:** Developer options → Wireless debugging
  → pair with the PC's adb key (the paired entries list shows the host) →
  `adb connect <tailscale-ip>:<port>`. The port changes/reverts on reboot; USB
  always works as fallback.
- **Lock screen grace period:** keep PIN+fingerprint (needed for Play Store
  purchases), set `lock_screen_lock_after_timeout=1800000` (30 min),
  `screen_off_timeout=120000`, `stay_on_while_plugged_in=7`, and turn **off**
  "Lock with power button" in *Settings → Security & privacy → Device unlock →
  Screen lock* (this toggle is stored in LockSettingsService, not in
  Settings.Secure — `settings put ... power_button_instantly_locks` is ignored).
- **MTP:** Developer options → Default USB configuration → File transfer.
  Android only exposes MTP when the phone is unlocked; while the keyguard is
  showing it charges / offers ADB only.
- **Clean-up:** after setup, `pm disable-user --user 0
  com.google.android.setupwizard` removes the lingering “Finish setting up
  your device” notification. `am force-stop com.android.settings` clears the
  crDroid donation notification.

## Uninstall / rollback

Keep the original stock firmware (OFP/ozip `RMX2030EX_11_C.73` or full EDL
package) and your partition backups. There is no fastboot on this phone; to
return to stock you would flash a signed stock ROM through realme's recovery
(or EDL/QFIL as the last resort) — do not wipe the QSEE storage table without
a plan.

## Updating 12.12 > 12.14 in place (tested 2026-12-30)

Tested from `crDroidAndroid-16.0-20260914-r5x-v12.12.zip` to
`crDroidAndroid-16.0-20261119-r5x-v12.14.zip` (SPL 2026-09-01 -> 2026-11-01).
`/data` is kept: Google account, GApps, Tailscale login/VPN and Magisk policy
survive; root is kept by patching `boot.img` inside the ROM zip before flashing.

1. Download ROM 12.14 + `20261119-recovery.img` (verify `unzip -t`/SHA-256).
2. Extract `boot.img` from the 12.14 ROM zip and patch it in the Magisk app
   (`Install -> Select and Patch a File`), like in section 4 above.
3. Replace `boot.img` inside the ROM zip (raw zip record surgery; keeps
   `metadata:69:349,metadata.pb:486:275` property-file offsets valid and
   handles data-descriptor entries):
   ```bash
   python3 tools/scripts/patch_rom_zip.py crDroid-12.14.zip patched_boot.img crDroid-12.14-magisk.zip
   ```
   `zipfile.testzip()` should return None and the `boot.img` entry SHA-256 must
   match the patched image. Recovery here did not enforce whole-file signature
   verification for manual sideload, so a modified zip works (same reason
   NikGapps and the custom Magisk zip worked).
4. Update recovery with root (`su -c dd`) from `20261119-recovery.img` (optional
   but recommended) and reboot to recovery.
5. Recovery -> Apply update -> Apply from ADB -> `adb sideload
   crDroid...12.14-magisk.zip` -> status 0 -> Reboot system now. No factory reset.
6. Verify after boot: `ro.crdroid.build.version=12.14`,
   `ro.build.version.security_patch=2026-11-01`, `su -c id` still root, GApps and
   account present.

Notes from the tested update:

- **Do not try the `/cache/recovery/command` + `--update_package=/data/local/tmp/...`
  shortcut**: crDroid recovery cannot mount FBE `/data` (`Failed to mount /data:
  File exists`), so automatic install from `/data` aborts; sideload is required.
- **Wi-Fi may need reconnecting**: the OTA update cleared the saved Wi-Fi network
  list (`WifiConfigStore.xml` had an empty `NetworkList`). After boot reconnect to
  Wi-Fi (e.g. `cmd wifi connect-network <SSID> wpa2 <pass>` as root) and Tailscale
  with always-on VPN reconnects (`tun*` gets the tailnet IP).
- Lock-screen settings, Magisk shell grant and Tailscale's always-on VPN survive
  the dirty flash.
