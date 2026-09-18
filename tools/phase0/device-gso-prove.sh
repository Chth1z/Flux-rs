#!/system/bin/sh
# Wait for Active, send a GSO-sized TCP write from uid 2000, compare warnings.
LOG=/data/local/tmp/gso-prove.log
: >"$LOG"
i=0
while [ $i -lt 20 ]; do
	st=$(/data/adb/modules/Flux-rs/bin/fluxd status 2>/dev/null | grep '^state:')
	echo "wait $i $st" >>"$LOG"
	echo "$st" | grep -q Active && break
	sleep 1
	i=$((i + 1))
done
echo ---BASE---
/data/adb/modules/Flux-rs/bin/fluxd status
echo WARN_BEFORE $(dmesg | grep -c skb_warn_bad_offload)
echo ---SEND---
# 64KiB one write: typical TSO/GSO on the LOCAL_OUT path.
if command -v timeout >/dev/null; then
	timeout 4 dd if=/dev/zero bs=65536 count=1 2>/dev/null | timeout 4 toybox nc -w 3 1.1.1.1 443
	echo SEND_RC $?
else
	dd if=/dev/zero bs=65536 count=1 2>/dev/null | toybox nc -w 3 1.1.1.1 443
	echo SEND_RC $?
fi
sleep 1
echo ---AFTER---
/data/adb/modules/Flux-rs/bin/fluxd status
echo WARN_AFTER $(dmesg | grep -c skb_warn_bad_offload)
echo NEW_WARN
dmesg | grep skb_warn_bad_offload | tail -n 5
echo ---ARMED---
grep 'steal armed' /data/adb/flux-rs/service.log | tail -n 3
echo GSO_PROVE_OK
