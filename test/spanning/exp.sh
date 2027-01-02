drops() { awk '{d+=strtonum("0x"$2)} END {print d}' /proc/net/softnet_stat; }
one() {
close=$1 inject=$2
d0=$(drops)
for n in fw0 f1 f2; do ip link del $n 2>/dev/null; done; ip netns del net 2>/dev/null
ip netns add net; ip link add fw0 type bridge; ip link set fw0 up
ip -n net link add sw0 type bridge; ip -n net link set sw0 up
for n in 1 2; do ip link add f$n type veth peer name s$n netns net; ip link set f$n master fw0 up; ip -n net link set s$n master sw0 up; done
[ $inject = no ] || python3 - <<'P'
import socket
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind(("fw0",0))
for _ in range(5000): s.send(b"\xff"*6+b"\x02"+bytes(5)+b"\x88\xb5"+bytes(1000))
P
[ $close = yes ] && for p in f1 f2; do ip link set $p type bridge_slave state 4; done
ip link set fw0 type bridge stp_state 1 forward_delay 400 hello_time 100 max_age 600
sleep 16
a=$(cat /sys/class/net/f1/statistics/rx_packets); sleep 1; b=$(cat /sys/class/net/f1/statistics/rx_packets)
echo "closed first: $close, states $(cat /sys/class/net/f1/brport/state) $(cat /sys/class/net/f2/brport/state), $((b-a)) packets/s"
echo "inject $inject, drops $(($(drops)-d0)), bpdus $(ip -d link show f1 | grep -o 'designated_bridge [^ ]*')"
}
sleep 2; for i in 1 2 3 4; do for inject in no yes; do for c in no yes; do one $c $inject; done; done; done
