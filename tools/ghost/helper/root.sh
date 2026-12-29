#!/system/bin/sh
exec >/data/local/tmp/root_out.txt 2>&1
id
echo "---"
cat /proc/version
cat /proc/sys/kernel/random/boot_id 2>/dev/null
ls -ld /data/local/tmp
