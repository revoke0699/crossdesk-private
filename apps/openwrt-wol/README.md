# CrossDesk 网络唤醒（OpenWrt 插件）

关机的电脑不在线，CrossDesk 无法直接连接它。这个插件装在电脑所在局域网的 OpenWrt 路由器上，常驻连接你自建的 CrossDesk 服务器；桌面客户端点击“唤醒”后，请求经服务器转给路由器，由路由器在内网广播魔术包（Magic Packet）开机。

```text
CrossDesk 客户端 ──wol_wake──▶ 自建 crossdesk-server ──▶ OpenWrt 插件 ──魔术包──▶ 目标电脑
```

- 路由器主动向外连接服务器，不需要公网 IP、DDNS 或端口转发。
- 请求用“唤醒密钥”做 HMAC-SHA256 签名，由路由器验签。密钥只保存在客户端和路由器上，不经过服务器；服务器只负责转发和限流。
- 路由器拒绝时间偏差超过 5 分钟或重复的请求，并可限定允许唤醒的 MAC 地址。

## 前提

- 自建的 [crossdesk-server](https://github.com/kunkundi/crossdesk-server)，版本需包含 `wol_wake` 转发。官方公共服务器不提供此功能。
- 目标电脑已在 BIOS/UEFI 和网卡驱动中开启 Wake-on-LAN，并通过网线接入路由器所在的二层网络。
- 路由器时间准确（OpenWrt 默认启用 NTP）。

## 安装

在任意装有 Go 1.22+ 的电脑上打包，无需 OpenWrt SDK：

```sh
cd apps/openwrt-wol
scripts/build-ipk.sh aarch64_generic arm64          # 多数较新的 ARM 路由器
scripts/build-ipk.sh x86_64 amd64                   # x86 软路由
scripts/build-ipk.sh mipsel_24kc mipsle GOMIPS=softfloat
scripts/build-ipk.sh arm_cortex-a7_neon-vfpv4 arm GOARM=7
```

第一个参数是路由器的包架构，用 `opkg print-architecture` 查看。生成的两个包位于 `dist/`，上传到路由器后安装：

```sh
opkg install crossdesk-wol_*.ipk luci-app-crossdesk-wol_*.ipk
```

也可以把 `openwrt/crossdesk-wol` 和 `openwrt/luci-app-crossdesk-wol` 放进 OpenWrt SDK 的 `package/` 目录按常规方式编译。使用 apk 包管理器的 OpenWrt 版本（25.x 起）请走 SDK 方式。

## 配置路由器

打开 LuCI **服务 → CrossDesk WOL**：

1. 填写**服务器地址**和**信令端口**（默认 `9099`）。
2. 服务器使用自签证书时，把服务器的 `crossdesk.cn_root.crt` 上传到路由器（如 `/etc/crossdesk-wol/root.crt`）并填入**服务器根证书**。
3. 勾选**启用**，保存并应用。
4. 状态显示“在线”后，记下页面上的 **Agent ID** 和**唤醒密钥**。密钥在安装时随机生成，可以改成自己的（至少 8 个字符）。

可选：**接口**限定在哪些网络上广播（默认 `br-lan`）；**允许的 MAC 地址**留空表示不限制。

不用 LuCI 时：

```sh
uci set crossdesk-wol.main.server='desk.example.com'
uci set crossdesk-wol.main.enabled='1'
uci commit crossdesk-wol
/etc/init.d/crossdesk-wol restart
cat /var/run/crossdesk-wol.json      # agent_id 与在线状态
uci get crossdesk-wol.main.key       # 唤醒密钥
```

## 在客户端唤醒

1. 桌面客户端连接到同一台自建服务器。
2. 在“近期连接”的设备卡片上点击电源图标（或菜单里的“唤醒”）。
3. 填写目标电脑的 **MAC 地址**、路由器的 **唤醒器 ID** 和**唤醒密钥**，点击“唤醒”。设置按设备保存，下次直接点“唤醒”即可；新设备会自动带出上次使用的唤醒器 ID 和密钥。

iPhone / iPad 客户端：在近期连接的设备卡片上点“⋯”或长按，选择“网络唤醒”，填写的内容相同，密钥保存在钥匙串中。

“已发送”表示路由器已广播魔术包，电脑启动并上线通常还需几十秒。

| 提示 | 处理 |
| --- | --- |
| 唤醒器不在线 | 检查路由器上的服务状态、服务器地址和证书；确认客户端与路由器连的是同一台服务器 |
| 唤醒密钥不正确 | 密钥或唤醒器 ID 与路由器页面不一致 |
| 时间不一致 | 校准本机或路由器的时间 |
| 该 MAC 不在允许列表 | 在路由器的允许列表中加入该 MAC，或清空列表 |
| 已发送但未开机 | 在路由器上运行 `crossdesk-wol -wake aa:bb:cc:dd:ee:ff -interfaces br-lan` 直接测试；仍无效说明是电脑的 WOL 设置或网线问题 |

## 开发

```sh
cd apps/openwrt-wol/agent
go vet ./... && go test ./...
```

协议：插件用 Ed25519 设备密钥按普通设备的方式登录信令服务器，随后发送 `{"type":"wol_agent"}` 登记。唤醒请求为

```json
{"type":"wol_wake","request_id":"…","agent_id":"123456789","mac":"aa:bb:cc:dd:ee:ff","ts":1700000000,"nonce":"<32 hex>","auth":"<hex HMAC-SHA256>"}
```

`auth` 以唤醒密钥对 `crossdesk.wol.v1\n<agent_id>\n<mac>\n<ts>\n<nonce>` 签名。插件回复 `wol_result`（`status` 为 `ok` 或 `failed`，失败时带 `error_code`）。
