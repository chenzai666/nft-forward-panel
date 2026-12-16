# nft-forward-panel

一个基于 nftables 的端口转发管理脚本，支持交互式菜单和轻量 Web 面板。

## 功能

- 普通 TCP/UDP DNAT 端口转发管理
- DNS 动态转发管理
- Web 面板添加、删除、重载规则
- 规则列表内一键测试目标连通性
- Web 面板登录信息、端口、监听 IP 配置
- 支持为面板申请真实 IP 证书，不生成自签证书
- IP 证书默认安装路径：
  - 证书：`/etc/panel-ssl/nft-ip-cert.crt`
  - 私钥：`/etc/panel-ssl/nft-ip-private.key`
- 通过 acme.sh 自动续期 IP 证书，自动检查 cron/crond，续期后自动重启面板
- 自动生成 nftables 配置
- 可选防火墙端口放行
- 配置备份与诊断菜单

## 使用

```bash
bash <(curl -fsSL "https://raw.githubusercontent.com/chenzai666/nft-forward-panel/main/nft.sh?$(date +%s)" | tr -d '\r')
```

也可以手动下载后执行：

```bash
chmod +x nft.sh
sudo ./nft.sh
```

Web 面板入口在主菜单：

```text
9) Web 面板管理
```

默认面板端口是 `4788`，安装时可以自定义用户名、密码和端口。

## HTTPS / IP 证书

在 Web 面板管理中选择：

```text
5) 配置监听 IP / HTTPS 证书
```

证书和私钥路径直接回车会使用默认路径：

```text
/etc/panel-ssl/nft-ip-cert.crt
/etc/panel-ssl/nft-ip-private.key
```

如果文件不存在，脚本会尝试使用 Let's Encrypt 申请真实 IP 证书。申请 IP 证书要求：

- 使用公网 IPv4，不能使用 `0.0.0.0`、`127.0.0.1` 或内网 IP
- 公网 80 端口能访问到这台服务器
- 系统可以安装并运行 `acme.sh`
- 首次申请和定时续期时如果检测到 nginx 正在运行，脚本会临时停止 nginx 释放 80 端口；无论成功或失败，都会自动恢复 nginx。未运行 nginx 时不会启动它。
- 最近一次有效的证书公网 IP 会保存到 `/etc/nftables.d/panel-cert-ip`，下次申请时直接作为默认值。

如需关闭 HTTPS，证书和私钥路径都输入 `none`。

## 面板访问 IP 白名单（不需要宝塔）

SSH 登录 VPS，运行脚本，选择 **9 → 7**。默认关闭；修改即时生效，重启及更新面板会保留，且不改变转发规则。

- **1）直连**：适用于没有宝塔或 Nginx 的机器，或直接访问 `IP:端口`。按客户端连接的来源 IP 检查，忽略转发头。
- **2）本机 Nginx / 宝塔反代**：仅从本机回环连接读取单个 `X-Real-IP`，其他方式访问后端端口一律返回 403。先在对应 `location` 中确保 `proxy_set_header X-Real-IP $remote_addr;`，不要透传客户端提供的同名头，并关闭代理缓存。若前面还有 CDN 或其他代理，应先在 Nginx 正确配置真实客户端 IP，只信任明确的上游。
- **3）关闭白名单**：恢复默认访问方式，面板仍需要登录。误设后可用 SSH 重新配置，或执行 `sudo /usr/local/bin/nft-forward-panel --access off`。
- **4）删除已有 IP 或网段**：按当前列表精确匹配，可以一次删多条，未删除的条目和模式保持不变。只剩一条时直接确认，无须重输 IP；删除全部条目后自动关闭白名单，访问面板仍需登录。

选择 1 或 2 时只需输入新增的条目：它们会追加到原白名单并自动去重，不覆盖旧条目；访问模式按所选项生效。可输入一个或多个 IP 或 CIDR，例如 `203.0.113.20, 198.51.100.0/24`（请换成浏览器实际出口 IP，不是 VPS 自己的 IP）。也支持 IPv6 来源地址与网段；能否通过 IPv6 直连仍取决于面板的监听配置。保存前请先把自己的入口 IP 加入。未允许的来源无法访问登录页或 API。

## 卸载与清理

从直接连到 VPS 的 SSH 运行脚本，选择 **10「卸载管理」**（现在 **11** 退出）：

1. **只清理本项目**：停用面板和 DNS 同步，移走本项目的开机转发配置，仅删除 `ip port_forward` 和 `ip port_forward_dns`；不关闭系统防火墙、不卸载系统包。
2. **清理本项目并卸载 nftables**：存在其他 nftables 表、自定义主配置、额外持久化文件或正在运行的共享防火墙时会停止。
3. **只卸载 iptables 持久化软件包**：Debian/Ubuntu 对应 `iptables-persistent` / `netfilter-persistent`，RHEL 系对应 `iptables-services`。存在 iptables 规则、非 ACCEPT 默认策略或其他持久化插件时会停止。Arch 没有单独的持久化包，此操作不删除 `iptables`。
4. **清理本项目并卸载两类软件包**：两组检查均通过后才继续。

输入 `Y` 确认卸载，直接回车或输入 `N` 取消。卸载前会把现有配置和运行规则放进 `/root/nft-forward-uninstall.*`（仅 root 可访问），系统包还会由包管理器请你确认。项目清理会停止其转发，但保留面板程序、公告、白名单、证书和未确认归属的旧放行规则；不会清空全局规则集或关闭全局 IP 转发。若当前 SSH 通过本项目转发，请先切换为直连或使用服务商控制台。

## 安全提醒

- 建议只在可信网络、VPN 或防火墙白名单内开放 Web 面板端口。
- 脚本默认不会清空全局 nftables 规则集。
- BBR + fq 网络优化需要手动确认启用。
- 执行前建议先备份现有规则：

```bash
nft list ruleset > /root/nft.rules.backup
iptables-save > /root/iptables.rules.backup
```
