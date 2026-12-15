#!/usr/bin/env bash
# 真实端到端测试（Linux network namespaces）：
#   ns1: p2p_server + 客户端 a
#   ns2: 客户端 b
# 验证：打洞连通耗时、双向 ping 0% 丢包、线上数据为密文。
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT
KEY=netns-e2e-secret
NS1=ns1; NS2=ns2; BR=br0
TMP=/tmp/nattc-e2e
mkdir -p $TMP

cleanup() {
    pkill -9 -f "$BIN/p2p_server -p 8800" 2>/dev/null
    pkill -9 -f "$BIN/p2p_client [ab] 10\.0\.0\.[12] 10\.1\.0\.1 8800" 2>/dev/null
    sleep 0.2
    ip netns del $NS1 2>/dev/null
    ip netns del $NS2 2>/dev/null
    ip link del $BR 2>/dev/null
    ip link del veth1h 2>/dev/null
    ip link del veth2h 2>/dev/null
    rm -f /run/netns/$NS1 /run/netns/$NS2
}
trap cleanup EXIT
cleanup

ip netns add $NS1; ip netns add $NS2
ip link add veth1h type veth peer name veth1
ip link add veth2h type veth peer name veth2
ip link add $BR type bridge
ip link set veth1h master $BR; ip link set veth2h master $BR
ip link set veth1 netns $NS1; ip link set veth2 netns $NS2
ip addr add 10.1.0.254/24 dev $BR
ip link set $BR up; ip link set veth1h up; ip link set veth2h up
ip netns exec $NS1 ip addr add 10.1.0.1/24 dev veth1
ip netns exec $NS1 ip link set lo up
ip netns exec $NS1 ip link set veth1 up
ip netns exec $NS2 ip addr add 10.1.0.2/24 dev veth2
ip netns exec $NS2 ip link set lo up
ip netns exec $NS2 ip link set veth2 up

ip netns exec $NS1 $BIN/p2p_server -p 8800 -k "$KEY" --debug > $TMP/srv.log 2>&1 &
sleep 0.3
START=$(date +%s.%N)
ip netns exec $NS1 $BIN/p2p_client a 10.0.0.1 10.1.0.1 8800 -k "$KEY" --debug > $TMP/a.log 2>&1 &
ip netns exec $NS2 $BIN/p2p_client b 10.0.0.2 10.1.0.1 8800 -k "$KEY" --debug > $TMP/b.log 2>&1 &

for i in $(seq 1 200); do
    if grep -q "CONNECTED" $TMP/a.log 2>/dev/null && grep -q "CONNECTED" $TMP/b.log 2>/dev/null; then break; fi
    sleep 0.05
done
END=$(date +%s.%N)
echo "connect time: $(echo "$END - $START" | bc) s"

echo '=== ping ns1 -> 10.0.0.2 ==='
ip netns exec $NS1 ping -c 5 -W 2 10.0.0.2 | tail -3
echo '=== ping ns2 -> 10.0.0.1 ==='
ip netns exec $NS2 ping -c 5 -W 2 10.0.0.1 | tail -3

# 线上密文检查：数据帧 payload 不应以 IPv4 头 0x45 开头
timeout 5 tcpdump -i $BR -nn -c 20 -w $TMP/cap.pcap "udp portrange 30000-65000" >/dev/null 2>&1 &
TCPD=$!
ip netns exec $NS1 ping -f -c 20 -W 1 10.0.0.2 >/dev/null 2>&1
wait $TCPD 2>/dev/null
tcpdump -nn -r $TMP/cap.pcap -xx 2>/dev/null > $TMP/cap.txt
read -r total ip45 <<<"$(awk '
    /0x0000:/ { pkt++ }
    /0x0040:/ { for (i=1;i<=NF;i++) if ($i=="0x0040:") { if (substr($(i+3),1,2)=="45") ip45++ } }
    END { print pkt, ip45+0 }' $TMP/cap.txt)"
echo "captured=$total payload_ipv4=$ip45"

echo '=== a.log (last) ==='; tail -6 $TMP/a.log
echo '=== b.log (last) ==='; tail -6 $TMP/b.log
