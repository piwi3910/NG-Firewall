#!/bin/sh
# Asks for a second drive and makes it a mirror of the first one, which the
# installer has just filled. An answer can be on the kernel command line, such as
# kvguard.mirror=sdb.
set -e
# shellcheck source=/dev/null # it is in the installer
. /usr/share/debconf/confmodule
set -x
root=$(sed -n 's|^\(/dev/[^ ]*\) /target .*|\1|p' /proc/mounts | tail -n 1)
first=$(basename "$(dirname "$(readlink -f "/sys/class/block/${root##*/}")")")
drives='' names='' answer=''
for d in $(list-devices disk); do
	name=${d##*/}
	gb=$(($(cat "/sys/class/block/$name/size") / 1953125))
	# Neither the first drive nor the installation medium.
	if [ "$name" = "$first" ] || grep -q "^$d" /proc/mounts || [ "$gb" -lt 16 ]; then continue; fi
	model=$(tr -d ',' <"/sys/class/block/$name/device/model" 2>/dev/null | sed 's/ *$//') || true
	drives="$drives, $d"
	names="$names, $name ($gb GB${model:+ $model})"
done
[ -n "$drives" ] || exit 0
# shellcheck disable=SC2013 # words are what is wanted
for word in $(cat /proc/cmdline); do
	case $word in kvguard.mirror=*) answer=/dev/${word#*=} ;; esac
done
if [ -z "$answer" ]; then
	debconf-loadtemplate kvguard /cdrom/kvguard/mirror.templates
	db_subst kvguard/mirror drives "${drives#, }"
	db_subst kvguard/mirror names "${names#, }"
	db_input critical kvguard/mirror || true
	db_go || true
	db_get kvguard/mirror
	answer=$RET
fi
case $answer in /dev/?*) ;; *) exit 0 ;; esac
anna-install md-modules || true
for m in raid1 vfat; do modprobe "$m" || in-target modprobe "$m"; done
in-target /usr/lib/kvguard/kvguard-update mirror -installing "$answer"
