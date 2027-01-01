#!/bin/bash
# Runs run.py in a virtual machine with the newest installed kernel, for
# machines whose own kernel lacks what the firewall needs.
#   test/e2e/vm.sh [options of run.py]
set -euo pipefail
dir=$(cd "$(dirname "$0")/../.." && pwd)
kernel=${KERNEL:-$(basename "$(find /lib/modules -mindepth 1 -maxdepth 1 -name '*[0-9]*' | sort -V | tail -1)")}
work=$(mktemp -d "$dir/build/vm.XXXXXX")
trap 'rm -rf "$work"' EXIT
cat >"$work/inside" <<INSIDE
#!/bin/bash
mount -t tmpfs tmpfs /run; mkdir -p /run/netns
for m in nft_fwd_netdev nft_dup_netdev cls_flower sch_ingress nf_flow_table nf_flow_table_inet nft_flow_offload ppp_generic pppoe veth 8021q nf_conntrack bridge nft_ct nft_fib_inet nft_reject_inet nft_masq nft_redir nft_tproxy nft_socket tcp_bbr nft_queue nft_hash nfnetlink_queue nft_log nfnetlink_log nf_conntrack_netlink sch_cake ifb act_mirred act_ctinfo act_skbedit cls_fw cls_matchall bonding wireguard xfrm_interface esp4 esp6 tun vrf ip6_tunnel sit ptp_kvm cfg80211 loop ext4; do modprobe \$m || echo "no module \$m"; done
[ -e /dev/ppp ] || mknod /dev/ppp c 108 0
# The test adds a PPPoE account. It must not reach the machine around.
cp -a /etc/ppp /tmp/ppp && mount --bind /tmp/ppp /etc/ppp
mkdir -p /tmp/log && mount --bind /tmp/log /var/log
cd "$dir" && python3 test/e2e/run.py --kvguardd "$dir/build/kvguardd" $*
echo "\$?" >"$work/code"
INSIDE
chmod +x "$work/inside"
# Network cards that stamp packets for PTP, which no virtual machine has.
if [ -d "/lib/modules/$kernel/build" ]; then
	mkdir -p "$work/cards" && cp "$dir"/test/ptp/* "$work/cards/"
	make -s -C "/lib/modules/$kernel/build" M="$work/cards" modules >"$work/cards/log" 2>&1 && cp "$work/cards/cards.ko" "$dir/build/" || tail -5 "$work/cards/log"
fi
kvm=(); [ -w /dev/kvm ] || kvm=(--disable-kvm "--qemu-opts='-cpu max'") # Suricata needs more than the default processor
uname -r; echo "testing on $kernel"
# virtme-ng needs a terminal.
script -qec "vng -r $kernel ${kvm[*]} --cpus $(nproc) --memory 4G --user root --rw --exec '$work/inside'" /dev/null | stdbuf -o0 tr -d '\r'
exit "$(cat "$work/code" 2>/dev/null || echo 1)"
