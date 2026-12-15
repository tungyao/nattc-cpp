# NATTC P2P (C++20)

从零重写的 P2P NAT 穿透 VPN：UDP 打洞直连 + XChaCha20-Poly1305 端到端加密，
信令服务器只协助建立连接，数据不经过服务器。设计文档见 [DESIGN.md](DESIGN.md)。

## 特性

- **纯 P2P 直连**：数据面只在客户端之间传输（无中继）。
- **秒级连通**：前 1 秒每 50ms 一轮 probe，双向同时打洞；实测局域网/本机 <100ms。
- **端到端加密**：XChaCha20-Poly1305（RFC 8439 + XChaCha 扩展），密钥由共享密钥与会话 id 派生。
- **连接后静默**：P2P 链路建立后不再向服务器发送心跳或重登录。
- **Windows 原生桌面客户端**：`p2p_gui.exe` 提供连接配置、状态/流量曲线、Peer 列表与详情、事件日志，配置保存在 `%APPDATA%\nattc\client.conf`（共享密钥由 Windows DPAPI 按当前用户加密）。
- **自动恢复**：对端超时/数据面黑洞 → 单对端重置重打洞；连续 3 次失败 → 完整清理
  （清空 peer、重绑 UDP socket 让 NAT 重新映射端口）并重新登录。
- **防重放**：epoch + 滑动窗口。

## 构建

需要支持 C++20 的工具链。

```sh
make            # Linux x86_64: p2p_server, p2p_client
make aarch64    # OpenWrt / ARM64 静态客户端: p2p_client_aarch64
make windows    # Windows x64：p2p_client.exe（命令行）+ p2p_gui.exe（原生桌面）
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

# Windows 命令行（管理员）
p2p_client.exe gs 10.0.0.4 <server-ip> 10020 -k '<shared-secret>'
```

Windows 原生桌面客户端（管理员运行，`wintun.dll` 放在 exe 同目录）：

```sh
p2p_gui.exe
```

首次打开填写 Peer ID、虚拟 IP、服务器 IP/端口和共享密钥；默认服务器填
`127.0.0.1`，端口 `10020`（请按实际部署修改）。配置与旧版 Rust 桌面客户端相同，均为
`%APPDATA%\nattc\client.conf`（密钥 DPAPI 加密），可直接沿用旧配置。

## 测试

需要 root：

```sh
sudo ./tests/e2e_netns.sh      # 双向 ping + 线上密文检查
sudo ./tests/e2e_reconnect.sh  # 断线重连
```
