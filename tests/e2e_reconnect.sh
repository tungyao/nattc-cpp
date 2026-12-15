#!/usr/bin/env bash
# 断线重连测试：b 被杀掉后重启，a 应重新打洞并恢复数据。
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT
KEY=netns-e2e-secret
NS1=ns1; NS2=ns2; BR=br0
TMP=/tmp/nattc-e2e-r
mkdir -p $TMP
cleanup() {
    pkill -9 -f "$BIN/p2p_server -p 8800" 2>/dev/null
    pkill -9 -f "$BIN/p2p_client [ab] 10\.0\.0\.[12] 10\.1\.0\.1 8800" 2>/dev/null
    sleep 0.2
    ip netns del $NS1 2>/dev/null; ip netns del $NS2 2>/dev/null
    ip link del $BR 2>/dev/null; ip link del veth1h 2>/dev/null; ip link del veth2h 2>/dev/null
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
ip netns exec $NS1 ip link set lo up; ip netns exec $NS1 ip link set veth1 up
ip netns exec $NS2 ip addr add 10.1.0.2/24 dev veth2
ip netns exec $NS2 ip link set lo up; ip netns exec $NS2 ip link set veth2 up

ip netns exec $NS1 $BIN/p2p_server -p 8800 -k "$KEY" > $TMP/srv.log 2>&1 &
sleep 0.3
ip netns exec $NS1 $BIN/p2p_client a 10.0.0.1 10.1.0.1 8800 -k "$KEY" --debug > $TMP/a.log 2>&1 &
ip netns exec $NS2 $BIN/p2p_client b 10.0.0.2 10.1.0.1 8800 -k "$KEY" --debug > $TMP/b.log 2>&1 &
for i in $(seq 1 100); do grep -q CONNECTED $TMP/a.log 2>/dev/null && grep -q CONNECTED $TMP/b.log 2>/dev/null && break; sleep 0.05; done
echo '=== 第一次 ping ==='
ip netns exec $NS1 ping -c 3 -W 2 10.0.0.2 | tail -2

echo '=== 杀掉 b 并重启 ==='
pkill -9 -f "$BIN/p2p_client b 10\.0\.0\.2 10\.1\.0\.1 8800"
sleep 1
ip netns exec $NS2 $BIN/p2p_client b 10.0.0.2 10.1.0.1 8800 -k "$KEY" --debug > $TMP/b2.log 2>&1 &
for i in $(seq 1 200); do grep -q CONNECTED $TMP/b2.log 2>/dev/null && break; sleep 0.05; done
sleep 0.5
echo '=== 重连后 ping ==='
ip netns exec $NS1 ping -c 5 -W 2 10.0.0.2 | tail -3
echo '=== a.log 关键行 ==='
grep -E 'CONNECTED|failure|FULL RESET|re-punch' $TMP/a.log | tail -10
echo '=== b2.log 关键行 ==='
grep -E 'CONNECTED|failure|FULL RESET' $TMP/b2.log | tail -5
