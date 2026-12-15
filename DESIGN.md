# NATTC P2P — 全新设计（C++20）

## 1. 目标与约束

- 语言：C++20，无第三方依赖（内部实现 HMAC-SHA256 / XChaCha20-Poly1305）。
- 从零设计协议，不兼容旧 Rust/C 版 wire format。
- 保留现有部署配置：
  - 信令服务器：公网 `<server-ip>`，UDP 端口 `10020`，可用 `-k <secret>` 开启认证（strict 模式）。
  - 客户端：`op` VIP `10.0.0.2`，`gs` VIP `10.0.0.4`；目标系统：Linux（OpenWrt）与 Windows。
  - 纯 P2P（无中继），客户端之间直接 UDP 打洞 + 数据通路。
  - 数据面启用端到端加密（共享密钥 `-k`）。
- 新增策略：登录/链路反复失败时，客户端执行完整清理（清空 peers、关闭并重绑 UDP socket → NAT 端口变化）、重新登录。

## 2. 拓扑与角色

```
[Windows gs] --NAT--> [Internet] --NAT--> [Linux server p2p_server (signaling only)]
[OpenWrt op] --NAT--> [Internet]
```

- `p2p_server`：只做信令（登录、广播、注册），不中继数据；数据一律走客户端之间的直接 UDP。
- 每个客户端：
  1. 通过 UDP 登录信令服务器，携带 `client_id`、`vip`、auth token；
  2. 创建 TUN/wintun 设备，把自己的 VIP 指派到该设备，为已发现的对端 VIP 添加路由（走 TUN）；
  3. 与对端完成打洞（probe），学到对端的真实数据端点（NAT 映射后的源地址）；
  4. 数据面：TUN 收到的 IPv4 包（目的地为对端 VIP）经加密后作为 UDP 数据报文发送给对端数据端点；对端解密后把原始 IP 包写回自己的 TUN；目的地为自己的 VIP 的包回环到本地（写回 TUN），由本地 IP 栈处理（ping 等）。

## 3. 信令协议（所有 UDP 报文共用同一帧）

帧头（6 字节）：

```
u8 version   (0x01 = 控制信令, 0x02 = 数据)
u8 type
u32 payload_len (大端)
payload[payload_len]
```

控制类型：

| type | 方向 | payload |
|---|---|---|
| 0x01 LOGIN | C→S | client_id (u16 len + 字符串), vip (4), token (32 = HMAC-SHA256(secret, client_id\|vip)) |
| 0x02 LOGIN_OK | S→C | client_id (字符串) |
| 0x03 PEER_JOIN | S→C | id (字符串), vip (4), addr (SocketAddr: u32 ip + u16 port) |
| 0x04 PROBE | C→C | from_id (字符串) |

数据报文（version=0x02, type=0x01 DATA）：

```
u32 session_id
u32 seq
u32 len   (ciphertext 长度 = 明文长度 + 16 (Poly1305 tag))
ciphertext[len]   (XChaCha20-Poly1305 密文 || tag)
```

明文 = TUN 读到的原始 IPv4 包（含 IP 头）。

## 4. 打洞（probe，秒级连通）

- 服务器在注册某个客户端后，会向**其他**已注册客户端发送 `PEER_JOIN {id, vip, addr}`；`addr` 是该客户端登录时观察到的源地址（NAT 映射）。
- 每个客户端对每个已知对端 B，向 B 的 `addr` 发送一个 `PROBE {from_id=自己}`。
- 收到 `PROBE` 的客户端：
  - 若 `from_id` 未知，则记录对端 `id` 与数据端点 = 该 probe 的源地址（真实 NAT 映射）；
  - 向该源地址再发一个 `PROBE {from_id=自己}`。
- 这样形成配对：A 发 probe 到 B_adv；B 记 A_data=src(A probe) 并回 probe 到 src(A)；A 收到 B 的 probe，记 B_data=src(B probe)。
- 当 A 和 B 各自记到对方数据端点后，对端对就“已连接”（可交换数据）。重复的 probe/keepalive 可用于检测 NAT 地址变化（若后续收到的 probe 源地址变化，则触发整体重登录）。

## 5. 数据加密

- 每个配对有一个确定性的 `session_id`（由双方 client_id 排序后做 FNV-1a 得到，u32）。
- 密钥：HKDF( 输入 = secret || session_id || idA || idB , info="nattc-p2p-v1" ) 派生 32 字节主密钥。
- 每条数据报文的 nonce = seq（u64，由发送方单调递增），共 24 字节（XChaCha20 使用 96 位 nonce）。
- 明文 = IP 包；密文 = 加密；接收方校验 seq/会话，失败丢弃。

## 6. 客户端状态机与重连

- **连接后静默**：一旦至少一条 P2P 链路建立，客户端不再向服务器发送任何报文
  （无心跳、无周期重登录）。只有在本端没有可用连接、需要服务器协助打洞/重连时
  才重新登录。服务器端 120 秒无消息的条目会被清理，不影响已建立的 P2P 链路。


- 登录状态：发送 LOGIN 后等待 LOGIN_OK；等待超过 `LOGIN_TIMEOUT` 未收到 → 计数失败；连续 3 次失败 → 完整重置（关闭 UDP socket、重绑（新端口）、清空 peers/路由/ARP、重新登录）。
- 对端状态：对端断连（probe 超时 / 数据静默）→ 清理该对端；同一对端连续 3 次失败 → 完整重置。
- 数据静默检测：对端已连接但 8 秒内没有任何数据报文 → 触发对端重置，3 次后整体重置。
- 完整重置后重新登录，所有对端重新打洞。

## 7 目录结构

```
nattc-cpp/
  DESIGN.md
  CMakeLists.txt
  src/
    common.h/.cpp        (SocketAddr, byte utils, string helpers)
    net.h/.cpp           (UDP socket, sendto/recvfrom, poll)
    crypto.h/.cpp        (HMAC-SHA256, XChaCha20-Poly1305, key derivation)
    proto.h/.cpp        (信令/数据报文编解码)
    server.h/.cpp       (信令服务器)
    client.h/.cpp       (客户端主循环、TUN/路由、peer 状态)
    tun_linux.cpp/.h    (Linux TUN via ioctl)
    tun_windows.cpp/.h  (Windows wintun.dll via LoadLibrary)
  bin/
    p2p_server.cpp
    p2p_client.cpp
```

## 8. 构建

- Linux x86_64：`g++ -std=c++20 -O2 src/*.cpp bin/*.cpp -o p2p`
- Linux aarch64：`aarch64-linux-gnu-g++ -std=c++20 -O2 ...`
- Windows x86_64：`x86_64-w64-mingw32-g++ -std=c++20 -O2 ...`（wintun 用运行时 LoadLibrary，无需链接）

## 9. 运行

- 服务器：`p2p_server [-p <port>] [-k <secret>]`
- 客户端：`p2p_client <client_id> <vip> [server_ip] [server_port] [-k <secret>] [--debug]`
