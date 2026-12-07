# 独立开发候选交付验收

## 2026-12-07 独立 VPS 验收

环境为非 GCP 的 Ubuntu 24.04.5 LTS，内核 6.8.0-151-generic，AMD64，systemd。测试前仅有 SSH 和系统网络服务监听。测试机已由提供者删除。下表依据删除前取得的结果。开发分支的运行时固定到 `3e095b9f1bacd769d5ed02a1f82026a4ed190c8b`。

| 项目 | 验收结果与边界 |
| --- | --- |
| 公开安装入口 | 在交互式 SSH 终端运行 README 中的 main 命令，选 1，安装当时固定的 `e6580f3`。选择自签证书、生成凭据、启动代理和门户，通过安装后检查。再次安装被拒绝。 |
| 重启 | 实际重启后 boot ID 改变。代理及门户均为 active。证书私钥、门户凭据文件及客户端元数据与重启前逐字节一致。 |
| 代理通信 | Hysteria 2 完成真实 QUIC 双向传输、错误鉴权拒绝及在线统计。GOST 的 SOCKS5、HTTP、HTTPS，Xray 的 Reality、VMess-WS-TLS、VLESS Encryption，以及 AnyTLS、TUIC 均通过本机真实客户端与受控目标之间的数据面检查。AnyTLS、TUIC 另验证撤销客户后拒绝访问。各协议使用不同的安装或配置入口。 |
| 管理面板及 API | 真实 Chrome 检查全部七个页签、桌面和窄屏、登录退出、搜索筛选、创建与删除客户、连接弹窗和二维码、删除确认、配额修改与恢复及控制台错误。真实 HTTP 请求验证会话撤销、拒绝匿名管理、冲突用户、停用、续期及启用。没有外部商城联调。 |
| 通用限额 | 在网页和 HTTP 管理接口校准测试用量到阈值，确认真实核心停止。取消重置后保留停用原因，确认重置后核心恢复。网卡读取失败导致重复累计的问题已修复并有行为回归。未覆盖真实 WAN 自然累计到阈值后的跨重启恢复。 |
| GCP | 非 GCP 环境可正常运行。Chrome 检查保护操作不可用且未显示虚构用量。独立网络命名空间中，真实 nftables 对 IPv4、IPv6 匹配包分别增加计数，非匹配包不增加。测试地址和前缀为夹具。严格模式计原始 TX，可选估算不能证明 Google 免费产品或账单结果。 |
| 签名维护 | 在公开入口安装的节点上用一次性测试密钥分别签署两个真实源码版本，升级到 `4992bad`，再回滚。两次均检查维护门禁、已释放服务的真实连接，以及凭据、证书和配置一致性。 |
| 加密恢复 | 在修复后的运行时上创建快照，加密、解密并逐文件比较内容与权限。恢复受控损坏的配置，验证未完成事务阻止退出维护，执行恢复和确认后重新通过 QUIC 传输。外部证书文件不在此快照的保护范围。 |
| 卸载与重装 | 首次卸载后遗留签名维护的 systemd 配置，导致新机门禁拒绝重装。修复后实机复测卸载、新机检查、安装已有证书、实际握手。保留私有操作锁。确认交互测试在相应提示出现后接受自动生成的 API Key，可完成全新安装。 |
| AWG | 在该测试机核对原始二进制候选清单，并使用测试签名验收 AMD64 的 2.x 和 3.x。两条协议线均完成安装、peer 管理、本机输入防护规则检查、隔离网络真实握手、双向 32 KiB 数据交换、转发、规则回收及卸载。 |
| 出站路由和 WARP | 真实 Hysteria 客户端通过指定 HTTP 出口完成双向传输，分别验证全局和按域名选择出口。已验证固定版本 wireproxy 在隔离网络内通过 IPv4 和 IPv6 的实际 SOCKS5 传输。未接入 Cloudflare 公网 WARP。 |

真实浏览器截图取自输入凭据前的登录页：[桌面](acceptance-images/desktop-login.png) · [移动](acceptance-images/mobile-login.png)。

### 发布前仍需核对

- 节点绑定的公网地址、动态地址变更与全部协议的本机访问边界。现有静态 CIDR 拒绝规则和 AWG 接口规则各有适用范围。
- GCP 网卡永久改名后的保账本迁移、真实 GCP 月界和 DST、Google 云实际计费。网段估算、回归夹具及非 GCP 实机数据分别记录。
- 未取得域名 DNS、公网 IPv6 默认路由及外部商城，未验证公网 ACME、原生公网 IPv6 和商城联调。多源公网 IP 限制、每种协议逐项经 UI 安装与启停、BBR 生效及所有管理接口错误路径未完成实机覆盖。
- 本次签名操作使用开发测试信任。生产签名与正式发行需由维护者审核。以下各节为此前提交的历史记录。

本页记录实际验收结果，区别于计划。安装入口只适用于经授权的全新隔离测试主机。没有自动发布、合并或生产部署。

## 历史验收版本

固定独立候选提交：`724961c3e8d1d6b0964376fc95facca632d754e2`，版本 `0.1.0.dev0`。
入口与主页修复提交：`f50e8522f510f83e692b9197568b7f71122b62c3`。

| 验收 | 实际结果 |
| --- | --- |
| [全量回归](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47621030900) | 2941 项运行，2 项跳过，其余通过 |
| [GCP 专项及原生计数](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47621030887) | 192 项专项、6 项安装回归、真实隔离 IPv4/IPv6 出站匹配及非匹配计数，通过 |
| [隔离签名生命周期](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47621028234) | 6 个作业通过，原生 AMD64/ARM64，安装、升级、回滚、真实本地协议通信及门户验收 |
| [默认分支回归](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47651953602) | 通过 |
| [独立安装入口](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47651953555) | 首页摘要、离线暂存、篡改拒绝、实际在线安装、安装源码核对、真实 QUIC 双向传输、错误鉴权、回环 ACL、重复安装拒绝均通过 |

## 历史候选的入口与摘要

该历史版本的 install-gcp.sh 从本仓库下载固定候选提交，校验 manifest 和 bundle，并调用既有独立安装监督器。默认仅暂存；实际安装必须同时传入 --apply-fresh --isolated-host。入口的短期测试签名不是正式发行信任链。生产发行使用另行保管的所有者签名密钥及独立公钥指纹，参见 operator-install.md。

候选包由 [构建产物](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47621030887/artifacts/15975063568) 提供（GitHub Actions 有保留期限）；固定源码仍可重建，安装入口不依赖该临时产物。

- manifest.json SHA-256: `88edaa5d714a4ff37a9671b12d0b86b3621d3343b7a8d69cc8f0bcf07bf4715b`
- bundle.zip SHA-256: `9bfd353695aa3601b93565f0eb88c6588e06666d3385a2ee612f2130c90b98a0`
- install-gcp.sh SHA-256: `f9c6b44f8baae59ef2ba5809a99621bff57918030e3022460190146079cf8270`

## 功能范围与限制

独立节点管理、本机配额保护和 Google 服务网络估算，不使用 Google OAuth、服务账户 token、Billing API 或 BigQuery。默认全部原始 TX 计入限额；可选 Google 网络估算不是逐产品免费流量或账单级证明。Google Cloud 客户 IP 段不列入估算。没有有效计量证据的新区间不扣减。旧离线账单工具不是交付条件，不再扩大此范围。

真实 GCP 主机、实际云计费结果、外部 WARP 公网出口、真实断电及双主机迁移仍未被上述测试覆盖。不能据此承诺免计费或全部生产场景可靠。无需为这些未授权环境创建资源；不将可选账单管理列为发布前置功能。

当前整合提交保留前述已验证运行时与入口代码，合并默认分支文档与测试。整合提交本身需以新 CI 的实际结果为准。正式主分支合并及生产发行签名由所有者审批；不以 CI 通过替代发布授权。


## 最新候选与快捷入口（2026-12-06）

包含归属及面板文案修正的固定候选 `e6580f3fccce4b72e223e7f532a52a2e1a2bef4b` 已通过 [完整回归](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47662763446)、[GCP 专项](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47662763253) 与 [签名生命周期](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47662758281)。[实际构建产物](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47662763253/artifacts/15993132286) 已在独立环境核对 ZIP 摘要、manifest、全部 30 个文件。当前固定候选 manifest SHA-256 为 `450cc12dabcc44a9bf30e571f1859c6008999766b83edaabe6d07e80bc86e625`，bundle SHA-256 为 `5a89b6afb51901c23e7c715eaab6802fceeba8b06428269412250306232f1e2f`。

默认分支 `d763fea52c06f9bb4f0614e5fc0b61192f322936` 将入口简化为交互式单行命令，内置固定候选校验与显式安装选择，未改变运行时安全门禁。新增入口真实安装测试尚待该提交 CI 结果；此前成功的入口验收使用旧的候选与显式安装参数。未来只有运行时候选经过实际验收后才更新固定提交；不因文档整合产生无限重建或重复切换入口。快捷命令依赖入口的 HTTPS/仓库信任，独立摘要核验仍可选。生产发行、真实 GCP 主机和实际计费仍未验收。
