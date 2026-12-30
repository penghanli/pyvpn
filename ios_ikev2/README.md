# iPhone / iPad 原生 IKEv2

朋友安装各自的 `.mobileconfig`，从系统 VPN 开关连接。无需 Mac、Apple 开发者账号或额外 App。
这是同一台 Linux VPS 上的第二个 VPN 服务，不是 pyvpn 协议的 iOS 客户端，也不用 `ios/build_profile.py`。
不读取 pyvpn Token，不改原来的服务、配置、证书或防火墙规则。两者共用系统 IPv4 转发和 VPS 出口。

## 1. 服务器安装一次

- Ubuntu 22.04/24.04 或 Debian 12/13，systemd、Python 3、curl、iproute2、可用的 Linux IPsec/XFRM 和软件源。
  Ubuntu 需启用 Universe。精简容器或受限虚拟机不适用。
- 云防火墙/安全组新增入站 **UDP 500** 和 **UDP 4500**。有固定来源时限制来源 IP；漫游手机需按实际来源范围放行。
  保留 SSH 和原来的 TCP 8443、UDP 8444。不要重置防火墙或关闭原 VPN。
- 仅在没有其他 IPsec 服务的主机运行。安装前会检查占用、网段与配置冲突，检测到已有 strongSwan 会拒绝接管。

以 root 登录 Bash（普通用户先运行 `sudo -i`），执行下面一行，提示时填 **VPS 的公网 IPv4**，不带端口：

```bash
(read -rp 'VPS IPv4: ' ip && f=$(mktemp) && trap 'rm -f "$f"' EXIT && curl -fsSL https://raw.githubusercontent.com/penghanli/pyvpn/802bc7b9f7d937a4097c78229778f2dcca450826/ios_ikev2/pyvpn_ios.py -o "$f" && echo "c3d5b47292dc121bd6f2150cad2acf8a8084316882053410ee663a7ac9870e82  $f" | sha256sum -c - && python3 -I "$f" install "$ip")
```

无法访问 GitHub 时，也可以从可信渠道上传本目录的 `pyvpn_ios.py`，在服务器运行
`python3 -I pyvpn_ios.py install 你的公网IPv4`。首次安装仍需 apt 软件源。
同一地址重复安装只会确保服务已启动，不重签凭据，不作为升级命令。

## 2. 每台设备一份

在服务器上运行，名字只用小写英文开头，后面可有小写英文、数字和短横线，总长不超过 31：

```bash
pyvpn-ios add alice
pyvpn-ios add bob
pyvpn-ios add alice-ipad
```

每次输出文件路径、文件 SHA-256 和仅显示一次的**安装密码**。将密码和文件分开私发。
请勿分享整个目录、上传到公共网盘或让朋友共用同一份凭据。文件包含专用 CA 公钥、加密的个人私钥和 VPN 设置。
管理员在 Windows PowerShell 里下载 Alice 的文件（将地址换成 VPS 的，非默认 SSH 端口加 `-P 端口`）：

```powershell
scp root@你的公网IPv4:/var/lib/pyvpn-ios/profiles/alice.mobileconfig .
Get-FileHash .\alice.mobileconfig -Algorithm SHA256
```

若只有普通 SSH 用户，在该用户的 Linux 会话（不是 root）运行
`(umask 077; sudo cat /var/lib/pyvpn-ios/profiles/alice.mobileconfig > "$HOME/alice.mobileconfig")`，
再用 `scp 用户名@你的公网IPv4:alice.mobileconfig .` 下载。发送后删除中转副本。

## 3. 朋友在 iPhone 上

1. 通过 AirDrop、邮件附件或可信 HTTPS 链接打开文件。如在聊天软件内无法安装，先存储到“文件”再打开。
2. 进入“设置 → 已下载描述文件”，或“通用 → VPN 与设备管理”。确认来源、节点和姓名，点“安装”。
3. 先按系统提示输入手机解锁密码，再在证书密码框输入单独收到的安装密码。
4. 在“设置 → 通用 → VPN 与设备管理 → VPN”选择对应节点并连接。首次检查网页和公网出口。

描述文件本身未签名，不要安装来源不明或校验不符的文件。本方案不要求注册 MDM，
也不要为此打开证书的 HTTPS 完全信任。此版使用 IPv4 全隧道及 MOBIKE，**不等同于受监督设备的始终打开 VPN**。
不要假定私人 iPhone 断线时一定会阻止直连，尤其要在实际 Wi-Fi、蜂窝网络上检查 IPv6 和 DNS。

## 4. 用户和维护

```bash
pyvpn-ios list
pyvpn-ios status
pyvpn-ios revoke alice
```

撤销会移除该身份和服务器端的配置文件，并尝试断开她的会话。对方手机上的文件不会远程删除。
若出现 PENDING，修复服务后重试同一条 revoke 命令。丢失密码或换机时，撤销后再 `pyvpn-ios add alice`，
手机先删除旧描述文件，再安装新文件。重用名称不会重用证书身份。不同节点要在各自服务器上分别生成。

服务端和设备证书有效期各 365 天，专用 CA 为 10 年。到期前运行 `pyvpn-ios renew-server`
续签服务端证书（只重启 strongSwan，现有客户端无需重装）；设备证书到期前逐个撤销重发。
CA、私钥和身份清单位于 `/var/lib/pyvpn-ios`、`/etc/swanctl`，仅作加密备份，切勿外发。

## 可选：按设备缩小认证响应

如果手机一直显示“正在连接”，服务端已验证设备证书，却持续收到相同的 IKE_AUTH 重试，
可对指定设备改用同一 CA 签发的 ECDSA P-256 网关证书。它能缩短认证响应，减少分片，
不保证所有网络都能单包传输。设备证书、密码和描述文件不变，未指定的用户沿用原配置。

```bash
pyvpn-ios compact on alice bob
pyvpn-ios status
```

断开后重新连接测试，确认能实际打开网页。设置持续生效，不会定时恢复。
手动切回原 RSA 网关证书：`pyvpn-ios compact off alice bob`。这两种切换都不重启服务。
撤销账号时同时取消其选择；新账号默认使用 RSA。

## 仅在故障时检查

```bash
systemctl status strongswan.service --no-pager
journalctl -u strongswan.service -n 50 --no-pager
ss -lunp | grep -E ':(500|4500)\b'
iptables-save | grep pyvpn-ios-v1
```

安装器在 systemd 启停时加载和卸载标记为 `pyvpn-ios-v1` 的规则，不清空其他规则。
默认从三个私网池中选择空闲的 /24；只转发已认证 IPsec 客户端到公网，阻断其访问本机和常见私网。
自定义 nftables、UFW、云出站策略仍可能阻止流量。若重载防火墙后规则丢失，或停止旧 pyvpn 后
`pyvpn-ios status` 显示 `forwarding: 0`，用 `systemctl restart strongswan.service` 恢复。
若只想停用苹果服务，运行 `systemctl disable --now strongswan.service`。不会关闭共享 IPv4 转发。

参考：[strongSwan Apple 描述文件](https://docs.strongswan.org/docs/latest/interop/appleIkev2Profile.html)、
[转发与 NAT](https://docs.strongswan.org/docs/latest/howtos/forwarding.html)、
[Apple IKEv2 设置](https://support.apple.com/zh-cn/guide/deployment/dep4ce9487d/web)。
