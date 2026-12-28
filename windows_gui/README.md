# pyvpn Windows 图形客户端

`pyvpn.exe` 是 Windows 10/11 x64 单文件客户端，内置 Python、pyvpn、依赖和
官方 AMD64 Wintun。目标电脑不需要安装 Python，也不需要联网下载安装组件。

## 使用

1. 双击 `pyvpn.exe`，在 UAC 窗口中允许管理员权限。
2. 点击“添加节点”，填写节点 ID、服务器地址、控制端口、共享 Token 和服务端
   证书 SHA-256 指纹。新节点的本机网卡名称默认为 `LocalNetwork`，也可在节点编辑窗口修改。
3. 选择节点后点击“设为当前”，再点击“连接”。
4. “测速”测试各节点 TCP 控制端口的连接延迟；该数值不是下载带宽。

“已连接”表示已收到服务端加密 UDP 回包。控制心跳暂时延迟时仍可传输数据。默认每 4 秒发送一次
加密保活；连续收不到回包时，先补发探测包、检查路由，再尝试更换本地 UDP 端口，保留原会话。
无需手动点“测速”维持连接。

从 r11 开始，后台路由和 DNS 检查最多等待 30 秒。如果 PowerShell 超时，客户端会记录
`Windows route check inconclusive` 并复查，不会仅凭检查超时修改路由或拆掉网卡。
加密 UDP 回包检测独立运行，不必等这项检查结束。

从 r12 开始，搭配离线服务端 r13 或更新版本，TCP 断开时先用原会话探测加密 UDP。
UDP 仍通就继续传输；若旧端口失效，先换本地 UDP 端口。手动断开时发送经过认证的结束包；
若结束包也丢失，已失去控制连接的会话在最后一次有效 UDP 后按服务端空闲超时清理（默认 60 秒，另加最多 5 秒扫描间隔）。
旧服务端仍需要在 TCP 断开后重新认证。

确需重新认证时，先在原节点快速尝试三次，持续断网时每次失败后等待 5 秒再试。虚拟地址、网关、DNS 和 UDP 端点不变且保护规则有效时，
复用原网卡和路由。若需完整重连，每次尝试前等待 0.5、1、2、3、5 秒，之后最多等待 5 秒。
收到有效回包后重置等待时间。以上只是重试间隔，不包括网络恢复、认证和系统配置耗时。
重连不保证现有下载或应用会话一定不中断。可在界面点击“取消连接”主动停止重试并解除保护。

连接前，图形版会在 Windows 防火墙中创建持久的公网阻断规则：除 VPN 虚拟地址外，所有网络接口仅允许
直连当前节点的服务器 IPv4；其他公网 IPv4 和 IPv6 出站被阻断，发往公网 DNS 的请求也会被阻断。
局域网 DNS 和 DHCP 仍然允许，以便换 Wi-Fi 后重新解析节点域名。重连期间及连接进程意外退出后，规则会继续生效；
不会自动切换节点；出口 IP 是否不变取决于服务端。主动断开时会移除规则；若进程异常退出，可在图形界面点击
“解除保护”。启用保护时，含 `bypass_ips` 的节点不能连接。
保护已启用但 VPN 未连接时，测速会暂时禁用，以免把被本机防火墙拦截误判为节点不可达；
连接后测速将经过当前 VPN。

若 EXE 无法打开且需要恢复公网，请在管理员 PowerShell 执行：

```powershell
Get-NetFirewallRule -PolicyStore PersistentStore -Name 'pyvpn-public-guard-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
```

这只移除 pyvpn 图形版的阻断规则。请勿在仍需保护时运行。防火墙被系统策略关闭、其他软件改写规则、
局域网直连、其他代理或虚拟网卡等情况仍需在目标机器实测；正式依赖它前应测试断线、换网和 IPv6。
`ping` 不通服务器不等于 8443/TCP 和 8444/UDP 不通；伪造本地源 IP 不能让被阻断的服务器变为可达。

改网卡名称仅改变 Windows 本机显示，不会隐藏 Wintun 驱动、进程或网络流量特征，也不能绕过网络封锁。
已有节点保留原网卡名称；若想修改，先断开 VPN，编辑节点的“本机网卡名称”后重连。
原虚拟网卡不会被自动删除。一次连接期间，自动重试固定使用最初解析的服务器 IPv4，不跟随域名变更。
若服务器迁移，请手动断开再连接。固定入口不等于固定出口；需要固定公网 IP 时，服务端必须使用固定公网地址或固定 SNAT。
客户端定期核查生效的保护规则，发现缺失时尝试修复。管理员禁用防火墙或外部删除规则时不能保证阻断。

节点、客户端 ID 和日志默认保存在 EXE 同目录的 `pyvpn-data`。如果 EXE 放在已安装的
Windows 离线包根目录，程序会优先复用
`pyvpn-client\config\servers.json`，因此原命令行脚本和 GUI 可以使用同一组
节点。也可通过 `PYVPN_GUI_DATA_DIR` 指定数据目录，或通过
`PYVPN_PROFILE_FILE` 指定现有 `servers.json`。

关闭界面时，如果 VPN 仍在运行，程序会先询问并正常断开。Token 不会显示在
节点列表中，但会以明文保存在本机 `servers.json`；不要转发 `pyvpn-data` 或
节点文件。程序会尽量把新建数据目录的权限限制给 Windows 管理员和 SYSTEM。
连接始终校验节点配置中的证书指纹。重装或更新 EXE 时保留 `pyvpn-data`，
即可沿用节点；客户端 ID 在本机保持稳定，但复制整个数据目录到另一台 Windows 机器时会派生不同 ID，
以免两台设备互相踢掉连接。

点击“查看日志”可打开数据目录。`client.log` 记录连接尝试，
`client.err.log` 记录重连原因和错误；日志按会话追加，达到 5 MiB 后在下次连接时
轮转为 `.1` 备份。排查故障时保留日志并记录出现问题的时间，转发前检查其中的
服务器地址和本机网络信息，勿转发 `servers.json` 或 Token。

## 连接故障

旧版在“无法启用断线保护”中报告 `New-NetFirewallRule` 地址前缀无效（`0x80070057`）时，
请退出旧程序，保留 `pyvpn-data` 并替换为 r10 或更新的 EXE。无需关闭 IPv6、防火墙或重新部署服务端。

如果显示“已连接”但网页打不开，在管理员 PowerShell 中检查：

```powershell
Find-NetRoute -RemoteIPAddress 1.1.1.1
Test-NetConnection 1.1.1.1 -Port 443
Resolve-DnsName www.microsoft.com
```

同时查看 EXE 旁 `pyvpn-data\client.err.log`；如果复用了离线客户端配置，
日志位于 `pyvpn-client\config\client.err.log`。请勿发送 `servers.json` 或 Token。
“测速”只测试节点的 TCP 控制端口，不能判断 UDP 数据通道是否畅通。
若某个应用提示 `ECONNRESET`，还应检查该应用是否单独设置了 HTTP/HTTPS 代理。

## 构建

在 Windows x64、Python 3.12 环境中运行：

```powershell
python -m pip install -r offline_release\build-requirements.txt
python windows_gui\build.py
```

输出位于 `windows_gui\dist`：

- `pyvpn.exe`
- `pyvpn.exe.sha256`
- `pyvpn-windows-x64-0.1.0-r12.zip`

构建脚本固定并校验 Wintun 0.14.1 官方压缩包，使用 PyInstaller
`--onefile --windowed --uac-admin`。当前构建没有 Authenticode 商业代码签名；
向客户分发前应使用公司的代码签名证书签名，并重新生成 SHA-256。
