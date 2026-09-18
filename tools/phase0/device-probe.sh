#!/system/bin/sh
echo F=$(pidof fluxd)
echo S=$(pidof sing-box)
lsmod | grep fluxrs || echo NO_FLUXRS
ls -l /dev/fluxrs 2>/dev/null || echo NO_DEV
ls /data/adb/modules/Flux-rs/disable >/dev/null 2>&1 && echo DISABLED || echo ENABLED
ls /data/adb/modules/Flux-rs/kmod 2>/dev/null || echo NO_KMOD_DIR
for p in $(pidof fluxd); do
	echo -n "CMDLINE_$p "
	tr '\0' ' ' < /proc/$p/cmdline
	echo
done
echo UNAME $(uname -r)
