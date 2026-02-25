# socks5_iot_lite

一个面向 IoT 场景的精简 SOCKS5 代理（纯 C / POSIX）：

- 仅 SOCKS5
- 仅 `CONNECT`
- 仅 IPv4 出站连接（不支持 IPv6；域名仅解析到 IPv4）
- 无 UDP / BIND
- 单用户用户名密码认证（RFC 1929）

## Usage

```bash
./socks5_iot_lite -a 127.0.0.1 -p 1081 -u user -w pass -v
```

参数：

- `-a <ip>`：监听地址（默认 `0.0.0.0`）
- `-p <port>`：监听端口（默认 `1080`）
- `-u <user>`：用户名（默认 `user`）
- `-w <pass>`：密码（默认 `pass`）
- `-d <ip>`：自定义 DNS 服务器（IPv4）
- `-t`：自定义 DNS 使用 TCP（默认 UDP；UDP 返回 TC=1 时自动回退 TCP）
- `-v`：输出更多日志

说明：

- 若未指定 `-d/-t`，程序默认使用系统 DNS（`getaddrinfo`）；当检测到 `/etc/resolv.conf` 没有 `nameserver` 配置时，自动回退到 `1.1.1.1`。

## Test

再启动 SOCKS5：

```bash
./socks5_iot_lite -a 127.0.0.1 -p 1081 -u user -w pass
```

通过代理访问本地 HTTP：

```bash
curl -v -x socks5h://user:pass@127.0.0.1:1081 https://www.cloudflare.com/cdn-cgi/trace
```
