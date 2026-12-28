# pyvpn 与 iPhone 描述文件

这里提供的是**节点配置生成器**，不是 iOS 安装包。当前项目没有可安装的签名 iPhone App。
Mac 桌面版依赖 utun 和管理员权限；`macos/PacketTunnelProvider.swift` 只是一个尚未转发数据的示例，
不能用它接管手机的默认路由。

## 软件怎么装

- **朋友试用**：实现下述 iOS 客户端后，用 Xcode 签名归档，上传 App Store Connect，
  通过 [TestFlight 外部测试](https://developer.apple.com/help/app-store-connect/test-a-beta-version/invite-external-testers)
  提交审核并分享邀请。用户用 TestFlight 安装 App，在 App 内添加节点、批准 VPN 配置即可，不需要注册设备管理。
  上架 VPN 应用还需核对 [App Review 5.4](https://developer.apple.com/cn/app-store/review/guidelines/#vpn-apps)。
- **公司受管设备**：经授权安装公司 MDM 的[注册描述文件](https://support.apple.com/zh-cn/guide/deployment/depc0aadd3fe/web)，
  由管理系统另行[分发符合资格的签名 App](https://support.apple.com/zh-cn/guide/deployment/depce7cefc4d/web)，
  再下发节点配置。不要用企业内部分发给公司外的朋友。
- 描述文件添加的网页图标只是入口。VPN 设置、MDM 注册、App 安装是三件不同的事。
  pyvpn 不是系统内置的 IKEv2，仅安装 VPN 设置不能实现自定义协议。

## 生成单个节点的测试配置

用 Python 3 运行，示例中的地址、指纹和两个标识均为占位值。必须换成正式签名的 App 与扩展标识，
以及服务端证书的 SHA-256 指纹。生成器不覆盖已有文件。

```text
python ios/build_profile.py --app-id com.example.pyvpn --extension-id com.example.pyvpn.PacketTunnel --host 192.0.2.1 --port 8443 --fingerprint sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --output node.mobileconfig
```

输出是未签名的 [VPN 描述文件](https://developer.apple.com/documentation/devicemanagement/vpn)，
只含一个手动启动的 IPv4 节点。它不包含 Token、根证书、管理权限或 App 下载指令。
管理员应在可信渠道核对地址和指纹，签名或通过可信 MDM 下发；不要让用户安装来源未知的描述文件。
当前仅验证了 plist 结构和输入校验，未在 iPhone 实机验证。

## 需要实现的 iOS 部分

1. Xcode 创建 iOS App 和 [Packet Tunnel 扩展](https://developer.apple.com/documentation/networkextension/packet-tunnel-provider)，
   配置 Network Extensions 权限与共享 Keychain 访问组。App 保存节点，Token 单独在手机录入并存入 Keychain。
2. App 内配置时用 `NETunnelProviderManager`；读取受管配置时将 `VendorConfig` 的
   `serverHost`、`controlPort`、`certFingerprint` 与 Keychain 中对应凭据关联。凭据缺失时拒绝启动。
3. 扩展先校验 TLS 证书指纹，再发 hello，按 accept 返回的虚拟地址、DNS、MTU、UDP 端点和会话密钥建立隧道。
   复用 pyvpn 数据帧格式、ChaCha20-Poly1305 和防重放窗口，收发 `packetFlow`。
   仅当双方协商了 `udp-continuity-v1` 才允许失去 TCP 后继续使用原会话。
4. 在真机核对 IPv4、IPv6、DNS、锁屏、Wi-Fi 与蜂窝切换、服务端重启、主动断开及凭据撤销。
   桌面版防火墙规则不能替代 iOS 的断线保护测试。
