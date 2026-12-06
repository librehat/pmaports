#!/bin/sh

log() {
	logger -p daemon.info -t firmware "$@"
}

load_error() {
	log "Failed to load $FIRMWARE for $DEVPATH"
	echo "-1" > "/sys$DEVPATH/loading"
}

load_partition() {
	local blockdev="/dev/disk/by-partlabel/$1"

	log "Loading $FIRMWARE from $blockdev"

	if [ ! -e "$blockdev" ]; then
		load_error
		return
	fi

	echo 1 > "/sys$DEVPATH/loading"
	if dd if="$blockdev" of="/sys$DEVPATH/data" bs=512 status=none; then
		echo 0 > "/sys$DEVPATH/loading"
		log "Loading $FIRMWARE complete"
	else
		echo "-1" > "/sys$DEVPATH/loading"
		log "Read error while loading $FIRMWARE from $blockdev"
	fi
}

if [ -e "/sys$DEVPATH/loading" ]; then
	case "$FIRMWARE" in
		sprd/pm_sys.bin)
			load_partition pm_sys
			;;
		*)
			load_error
			;;
	esac
fi
