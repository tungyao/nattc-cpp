#!/usr/bin/env bash
# 本机吞吐基准（仅 netns，不触碰正式服务/正式服务器）。
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT
NS1=ns1; NS2=ns2; BR=br0
TMP=/tmp/nattc-bench
mkdir -p $TMP
SPID=""; APID=""; BPID=""
cleanup() {
    for p in $SPID $APID $BPID; do kill -9 "$p" 2>/dev/null; done
    pkill -9 -f "^$BIN/p2p_server -p 8800" 2>/dev/null
    pkill -9 -f "^$BIN/p2p_client [ab] 10\.0\.0\.[12] 10\.1\.0\.1 8800" 2>/dev/null
    sleep 0.1
    ip netns del $NS1 2>/dev/null
    ip netns del $NS2 2>/dev/null
    ip link del $BR 2>/dev/null
    ip link del veth1h 2>/dev/null
    ip link del veth2h 2>/dev/null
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

ip netns exec $NS1 $BIN/p2p_server -p 8800 > $TMP/srv.log 2>&1 &
SPID=$!
sleep 0.3
ip netns exec $NS1 $BIN/p2p_client a 10.0.0.1 10.1.0.1 8800 > $TMP/a.log 2>&1 &
APID=$!
ip netns exec $NS2 $BIN/p2p_client b 10.0.0.2 10.1.0.1 8800 > $TMP/b.log 2>&1 &
BPID=$!
for i in $(seq 1 100); do
    grep -q CONNECTED $TMP/a.log 2>/dev/null && grep -q CONNECTED $TMP/b.log 2>/dev/null && break
    sleep 0.05
done
grep -h CONNECTED $TMP/a.log $TMP/b.log

ticks() { awk '{print $14+$15}' /proc/$1/stat 2>/dev/null || echo 0; }

echo '=== ICMP 延迟 (20 x 56B) ==='
ip netns exec $NS1 ping -c 20 -q 10.0.0.2 2>&1 | tail -2
echo '=== ICMP flood (2000 x 1300B，逐包等回复，受 RTT 限制) ==='
ip netns exec $NS1 ping -f -c 2000 -s 1300 -w 10 -q 10.0.0.2 2>&1 | tail -2

echo '=== TCP 单向 200MB ==='
T0=$(( $(ticks $APID) + $(ticks $BPID) + $(ticks $SPID) ))
A0=$(ticks $APID); B0=$(ticks $BPID)
W0=$(date +%s.%N)
ip netns exec $NS1 python3 -u -c '
import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("10.0.0.1",5201)); s.listen(1)
c,_=s.accept(); n=0; t0=time.time()
while True:
    d=c.recv(65536)
    if not d: break
    n+=len(d)
dt=time.time()-t0
print(f"tcp sink: {n/1e6:.1f} MB in {dt:.2f}s = {n*8/dt/1e6:.1f} Mbps")
' > $TMP/sink.txt 2>&1 &
SINK_PID=$!
sleep 0.3
ip netns exec $NS2 python3 -u -c '
import socket,time
s=socket.create_connection(("10.0.0.1",5201))
data=b"x"*65536; n=0; t0=time.time()
while n < 200*1024*1024:
    s.sendall(data); n+=len(data)
s.shutdown(socket.SHUT_WR)
dt=time.time()-t0
print(f"tcp source: {n/1e6:.1f} MB in {dt:.2f}s = {n*8/dt/1e6:.1f} Mbps")
'
wait $SINK_PID
cat $TMP/sink.txt
T1=$(( $(ticks $APID) + $(ticks $BPID) + $(ticks $SPID) ))
A1=$(ticks $APID); B1=$(ticks $BPID); W1=$(date +%s.%N)
HZ=$(getconf CLK_TCK)
awk -v d=$((T1-T0)) -v hz=$HZ -v w0=$W0 -v w1=$W1 -v a=$((A1-A0)) -v b=$((B1-B0)) 'BEGIN {
    cpu=d/hz; wall=w1-w0;
    printf "=== CPU（TCP 测试期间）：client-a %.2fs, client-b %.2fs, server %.2fs; 合计 %.2fs / 墙钟 %.2fs = %.1f%% 单核 ===\n", a/hz, b/hz, (d-a-b)/hz, cpu, wall, cpu/wall*100;
}'
