#!/system/bin/sh
chmod 755 /data/local/tmp/fluxrs-bypass-prove \
	/data/local/tmp/fluxrs-stage-prove \
	/data/local/tmp/fluxrs-finit \
	/data/local/tmp/local-out-bypass-run.sh
for p in $(pidof fluxd); do
	kill "$p" 2>/dev/null || true
done
sleep 1
if pidof fluxd >/dev/null; then
	echo STILL_FLUXD
	exit 1
fi
echo FLUXD_GONE
exec sh /data/local/tmp/local-out-bypass-run.sh
