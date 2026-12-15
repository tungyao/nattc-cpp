# NATTC P2P (C++20)

从零重写的 P2P NAT 穿透 VPN：UDP 打洞直连 + XChaCha20-Poly1305 端到端加密，
信令服务器只协助建立连接，数据不经过服务器。设计文档见 [DESIGN.md](DESIGN.md)。

## 特性

- **纯 P2P 直连**：数据面只在客户端之间传输（无中继）。
- **秒级连通**：前 1 秒每 50ms 一轮 probe，双向同时打洞；实测局域网/本机 <100ms。
- **端到端加密**：XChaCha20-Poly1305（RFC 8439 + XChaCha 扩展），密钥由共享密钥与会话 id 派生。
- **连接后静默**：P2P 链路建立后不再向服务器发送心跳或重登录。
- **自动恢复**：对端超时/数据面黑洞 → 单对端重置重打洞；连续 3 次失败 → 完整清理
  （清空 peer、重绑 UDP socket 让 NAT 重新映射端口）并重新登录。
- **防重放**：epoch + 滑动窗口。

## 构建

需要支持 C++20 的工具链。

```sh
make            # Linux x86_64: p2p_server, p2p_client
make aarch64    # OpenWrt / ARM64 静态客户端: p2p_client_aarch64
make windows    # Windows x64 客户端: p2p_client.exe（需 mingw-w64）
```

## 运行

服务器（需要能接收 UDP 的设备）：

```sh
./p2p_server -p 10020 -k 'shared-secret'
```

客户端（Linux 需要 root 创建 TUN）：

```sh
sudo ./p2p_client <client_id> <virtual_ip> <server_ip> <server_port> -k 'shared-secret' [--debug]
```

例：

```sh
# OpenWrt 路由器
/usr/sbin/p2p_client op 10.0.0.2 <server-ip> 10020 -k '<shared-secret>'

# Windows（管理员）
p2p_client.exe gs 10.0.0.4 <server-ip> 10020 -k '<shared-secret>'
```

Windows 需要把 `wintun.dll` 放在 exe 同目录。

## 测试

需要 root：

```sh
sudo ./tests/e2e_netns.sh      # 双向 ping + 线上密文检查
sudo ./tests/e2e_reconnect.sh  # 断线重连
```
