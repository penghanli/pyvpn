# Shadowrocket 独立入口

同一台 VPS、同一公网出口，另外运行 [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust/releases/tag/v1.25.0)。
不修改 pyvpn 的 TCP 8443、UDP 8444 或 IKEv2 服务，不使用原来的 Token、证书或描述文件。
每个账号独占一个端口、随机密码和 systemd 实例，单独启停、撤销。它不计入 pyvpn 的连接数上限。

## 手机上使用

1. 断开其他 VPN，打开 Shadowrocket，扫描管理员给你的节点二维码。也可以复制个人文本文件中完整的 `ss://` 链接，从剪贴板导入。
2. 选择刚导入的节点。需要所有流量走节点时，将「全局路由」设为「代理」，打开连接开关，按 iOS 提示允许添加 VPN 配置。
3. 用 Safari 打开 [出口 IP 检查](https://checkip.amazonaws.com/)，核对是否为 VPS 的公网 IPv4。

这是应用代理入口，不提供局域网访问或原 pyvpn 的 Windows 断线保护。链接和二维码都含完整密码，勿上传到在线二维码生成器或公开转发。

## 服务器

针对 Debian 12、Python 3.11+、systemd 和 iproute2。支持 x86_64 和 ARM64；在 Debian 12 x86_64 上验证。
要求可访问 GitHub Release，服务器使用公网 DNS。将本目录的脚本传至 VPS，以 root 执行：

```bash
python3 -I pyvpn_shadowrocket.py install <VPS公网IPv4>
pyvpn-shadowrocket add iphone 8388
```

安装器校验固定版本的 SHA-256，只安装服务端程序。按需在云防火墙和主机防火墙放行所选端口的 **TCP 和 UDP**，尽可能限制来源。
不要关闭防火墙或修改现有 VPN 规则。首次添加账号就会启动并设置开机自启。

从个人电脑下载自己的 [SIP002](https://shadowsocks.org/doc/sip002.html) 链接文件，替换主机地址：

```powershell
scp root@<VPS公网IPv4>:/etc/pyvpn-shadowrocket/iphone.txt .
```

## 账号管理

```bash
pyvpn-shadowrocket list
pyvpn-shadowrocket add alice 8389
systemctl status pyvpn-shadowrocket@alice.service --no-pager
pyvpn-shadowrocket revoke alice
```

每次新增账号都要放行对应端口。撤销会停止该实例，删除服务器上的配置和链接文件，不删除已分发的副本。端口不再使用时同步关闭云防火墙规则。

本地回归测试：`python -B -m unittest discover -s shadowrocket -v`。仅用模拟服务，不更改系统。
