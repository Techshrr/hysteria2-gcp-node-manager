# Hysteria 2 GCP Node Manager

> **独立研发状态：尚未发布。** 本项目基于 MIT 上游独立研发，目标是完整保留多协议、用户管理、证书、API 等能力并增加 GCP 专属流量与费用保护。GCP 本机原始 TX 保护已接入面板、认证 API 与后台熔断线程，但不等同于账单 SKU 分类或账单账户剩余额度；独立签名新机安装、静止态代码升级及回滚已通过隔离主机验收，仍未达到正式发布条件。独立节点从本地已验签的 AWG 候选包安装二进制。禁止在生产节点安装、刷新或升级开发版本。

[![GitHub License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu-success.svg)](#)
[![Hysteria Version](https://img.shields.io/badge/Hysteria-v2.x-orange.svg)](https://v2.hysteria.network/)

基于 **Hysteria 2** 官方服务端的独立节点管理项目，保留上游 Web 控制台、多用户管理与集群接入，针对高丢包与 UDP QoS 环境做了优化。

## 安装（仅限全新隔离测试机）

支持 Debian / Ubuntu systemd 环境。需预装 Git、Python 3、OpenSSL、curl 与 sha256sum。若缺少，在测试机上通过系统包管理器安装。以下入口会从 **Techshrr/hysteria2-gcp-node-manager** 获取固定提交，验证候选包摘要及每个文件，并使用既有签名安装监督器。

以 root 登录明确授权的全新隔离测试机，在交互终端执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Techshrr/hysteria2-gcp-node-manager/main/install-gcp.sh)
```

进入菜单后选择 1 安装、2 校验暂存、0 退出。没有交互终端时默认仅校验暂存，不自动安装。脚本内部固定候选提交和包摘要，核验所有文件后才交给安装监督器。已有节点拒绝覆盖安装；不得用于生产节点。临时本机测试签名不是正式发布签名。

快捷命令依赖 HTTPS 和当前仓库入口的可信度，并不独立认证下载的入口脚本。需要核验入口本身时，请先下载并与独立可信渠道取得的 SHA-256 比较，再执行。当前入口 SHA-256：

`0ef8ed9080bdc35cf937383df2704561e7f5096f80f56d3ba5628bedc50fba7c`

自动化隔离安装需显式传入 `--apply-fresh --isolated-host`；只校验可传 `--stage-only`。无需 Google 账号授权。

开发分支入口固定到 `013d69ee34189e03e9f0cae9a53c4cd8b659e264`。该入口脚本的 SHA-256 为 `a61e8b0d4d074031185ef549cd0f565686bca9dda510ed99c5ceb2f4a8099b48`。上面的 main 命令仍安装以下公开版本。

### 固定源码与验收

- 独立版本：[e6580f3fccce4b72e223e7f532a52a2e1a2bef4b](https://github.com/Techshrr/hysteria2-gcp-node-manager/tree/e6580f3fccce4b72e223e7f532a52a2e1a2bef4b)
- [完整功能与技术说明](https://github.com/Techshrr/hysteria2-gcp-node-manager/blob/e6580f3fccce4b72e223e7f532a52a2e1a2bef4b/README.md)
- [独立签名安装与维护交接](https://github.com/Techshrr/hysteria2-gcp-node-manager/blob/e6580f3fccce4b72e223e7f532a52a2e1a2bef4b/docs/operator-install.md)
- [GCP 专项及候选构建](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47662763253)
- [全量回归](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47662763446)
- [隔离实机生命周期](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47662758281)

若已下载该次构建的候选 ZIP，将其中 manifest.json 与 bundle.zip 放入同一私有目录，并向已校验的 install-gcp.sh 传入 --candidate-dir /实际目录，可完全离线完成校验和暂存。

[查看交付验收与尚存限制](docs/acceptance.md)

## GCP 本机流量保护（无需 Google 账号授权）

1. 在自己的 Google Cloud 控制台自行核实实例的外部网络等级为 Standard；不要向本系统提交任何 Google 密码、OAuth 令牌、服务账号密钥或账单资料。
2. 登录节点管理面板，在 GCP 保护卡片点击「识别实例并确认 Standard Tier」。系统仅查询本机非敏感实例 metadata，并记录管理员确认；这不是 Google 实时验证。
3. 选用全部当前默认出口物理网卡，保存所需额度（默认 195 GiB）。累计原始 TX，按照太平洋时区的月份计量；正常周期或提高额度时由原有保护策略恢复，保留其他停用原因。
4. 默认出口只改了名称时，在本次启动内通过面板确认迁移。迁移保留本月用量，改名期间的原始 TX 全部计入限额。无法核实连续性时保持保护性停服。操作条件见[网卡改名说明](docs/operator-install.md#默认出口网卡改名)。

不使用 Google OAuth、Compute API、Billing API、BigQuery，不读取服务账号 token。旧版网络等级记录保留为本机历史记录，不自动重新验证。管理员须自行核实实际网络等级变化；本机保护不是实际账单或跨项目额度保证。离线 SKU 工具仅保留为旧版兼容的独立命令行工具，不进入门户或保护流程，亦不是交付前置条件。

### Google 服务网络流量的可选估算扣减

默认仍使用原始物理网卡 TX 上限；不默认把任何 Google IP 或 ASN 当成明确免费流量。Google 的 [VM-to-Google service 定价](https://cloud.google.com/vpc/network-pricing#vm-to-google-service) 指定若干免费产品，而 [官方 IP 范围说明](https://cloud.google.com/vpc/docs/configure-private-google-access#ip-addr-defaults) 说明 goog.json 减去 cloud.json 仅是 Google 服务网络的 IP 范围，不是逐个免费产品或计费 SKU 的清单。

有意接受网络级估算的管理员可在面板明确勾选「估算排除 Google 服务网络流量」。系统只下载 Google 公开 IPv4/IPv6 清单，排除客户云 IP 段，通过独立 nftables netdev 出站计数器和原始网卡 TX 增量计量。无需 Google 登录、服务账号、账单授权、流量内容检查或修改现有路由；不对未知、过期、重置、计量范围不一致的区间扣减。WARP 隧道外层和普通用户返回流量不按内层 Google 域名豁免。估算不证明实际费用为零，不能作为账单保证。选择严格模式仍计入全部原始 TX。

估算模式需要 Linux 5.16+ 的 netdev egress 支持及 nft 命令；不可用时新增区间全部计入限额。公开清单最多使用 24 小时，独立计数器为非持久化、仅计数的内核对象；关闭模式后不使用该计数器，也不再启动新的清单刷新，已有被动计数表可能留存至重启。新估算状态使用 schema 3，旧版只接受 schema 2；回滚到不支持此状态的版本时启动保护将拒绝不兼容账本，不自动清零。真实账单及实际 GCP 主机网络行为尚未验收。

## 完整功能概览

| 模块 | 当前功能与限制 |
| :--- | :--- |
| 主协议及备用通道 | Hysteria 2（QUIC、Salamander、端口跳跃）、Xray VLESS-Reality / VMess-WS-TLS / VLESS Encryption、sing-box AnyTLS / TUIC v5；各协议支持情况以安装核心及配置为准。 |
| 用户与订阅 | 多用户、到期时间、限额、在线 IP 管理、启停和专属分享；支持 URI、Clash/Mihomo 与 sing-box 配置。AnyTLS 不提供逐用户流量计量或在线 IP 名额统计，不能仅凭 AnyTLS 用户流量触发个人额度。整机物理出口计量仍可覆盖其出站流量。 |
| 扩展入站 | GOST SOCKS5 / HTTP / HTTPS，AmneziaWG 2/3 用户态 VPN 与 peer 管理。 |
| 出站路由 | WARP 可选域名分流；支持自定义 SOCKS5、HTTP/HTTPS、直连、全局出口或按域名分流、出口连通性探测与直连地址族选择。HTTP 出站不支持 UDP；探测结果不证明所有代理的实际路由，不保证平台解锁或账号安全。 |
| 通用节点限额 | 支持物理出口 TX、双向网卡流量或用户流量合计，月度（可选时区及重置时刻）或累计周期，手动校准、超额熔断及恢复；与 GCP 限额及外部控制器停用原因独立。 |
| GCP 专属保护 | 默认 195 GiB，本机实例身份识别、人工确认 Standard Tier、太平洋时间月份、原始 TX 计量、异常停服和可选 Google 服务网络估算扣减。无需 Google 账号或服务账号权限；估算并非已证实的逐产品免费用量。 |
| 证书与网络 | 自签、指定证书、本地证书及域名 ACME 证书；支持证书状态、到期提醒、自愈机制和 BBR 管理。证书签发、网络调优与实际效果取决于主机及配置。 |
| Web 与运维 | 核心安装状态/版本及服务管理、客户端配置、REST API、兼容外部管理控制台、健康检测；独立签名节点不支持旧版门户六文件在线更新。 |
| 发布与恢复 | 固定提交、完整包校验、签名新机安装、受控维护升级/回退、业务数据私有快照、加密导出及受限配置恢复和客户迁移工具。不是完整主机备份或自动跨实例迁移。 |

独立入口支持 Debian / Ubuntu systemd；Ubuntu 24.04 原生 AMD64 / ARM64 已通过签名生命周期测试，ARMv7 仅有部分依赖/命令的模拟验收，不能视为完整原生节点支持。实际 GCP、公网 WARP 及真实主机断电恢复仍未验证。

## 完整签名发行与维护（开发阶段）

操作人员请参阅 [独立安装与签名交接](docs/operator-install.md)。此文档使用现有签名入口，不依赖上游一键安装脚本或 Google 账户授权。

**本项目已有独立测试安装入口，但尚无可用于生产的一键安装命令。** 仓库已公开，但独立发布仍不得依赖未验签的 raw/CDN 地址；不使用上游安装入口，不把长期 GitHub 写权限令牌放在节点上。

独立发布设计：固定提交构建 ZIP 和清单，使用离线签名密钥签署清单；节点从独立可信渠道获得验证器、公钥及其固定指纹，先验签，再逐文件验 SHA-256。只在完整验收后的正式发布流程中执行安装或升级。

### AWG 二进制开发候选包

AWG 构建工作流固定已审阅的上游提交；开发分支修改该工作流时或手动仅构建时，生成 Actions Artifact `UNSIGNED-awg-candidates-<commit>`（两条协议线 × 三种架构、SHA256SUMS，保留 7 天）。不会自动发布 Release。它仍是未签名开发候选包。历史原生 AMD64/ARM64 AWG 候选已验证签名安装、本地双向隧道与转发规则；ARMv7 仅模拟命令验收，正式签名及生产网络仍未验收。独立产品节点使用已验签的本地 AWG 候选包，拒绝回退到旧在线下载。公开仓库的 Actions Artifact 不应被当成私密存储，禁止将开发候选包直接用于生产安装。

### 未签名候选包与独立交接

GCP foundation 工作流在同仓库开发分支 PR 测试通过后，单独检出确切 PR head（而非合并测试提交），重复构建并上传仅含 `manifest.json` 与 `bundle.zip` 的 `UNSIGNED-development-candidate-<commit>` Actions Artifact（保留 7 天）。也可在该开发分支手动运行。仓库公开，Artifact 不是私密存储。不是 GitHub Release，也不代表其它工作流已通过。不会上传任何密钥、签名或节点数据。

发布人员应在**另行获取且已经审阅的可信源码副本**中执行 `python3 -m gcp_node.release_build --repo . --commit <已审阅的完整SHA> --version 0.1.0.dev0 --review-dir <仅含上述两个文件的私有目录>`。该命令从可信 Git 对象重新构建并逐字节比较两份文件；拒绝额外文件、不同版本、不同提交和篡改。不执行下载内容、不签名、不安装。候选包自身的清单摘要不是身份凭证。只有人工独立审核全部验收结果并获批准后，才能考虑离线签名与受控分发；本开发阶段禁止生产安装。

开发者可使用 `python3 -m gcp_node.release_stage --help` 查看已实现的本地签名包暂存接口。该接口只验证及暂存，不启动安装、不修改系统服务。另有 `python3 -m gcp_node.release_install --help` 实验性全新节点入口：默认仅暂存，显式 `--apply-fresh` 才由独立监督器执行已验签的本地安装器并进行安装后检查，拒绝已有节点（包括已知核心二进制及 systemd 单元）并禁止门户/控制脚本缺失时回退网络源码。已安装 GCP 运行时的节点会拒绝旧版 Web / 终端六文件在线更新，防止跨版本混装；这是防止跨版本混装的安全门禁。官方核心更新路径保持独立。真实隔离主机签名安装已通过验收，但尚无正式签名密钥或正式安装包，禁止生产使用。详见 [架构说明](docs/architecture/gcp-accounting-foundation.md)。

另提供离线签名包版本目录 `python3 -m gcp_node.release_catalog --help`：支持显式版本选择、并发冲突拒绝与重新验签回退。此处的选择仅代表离线发布目录，**不等于运行节点已升级**，不会修改系统服务或业务数据。

新增 `gcp_node.release_update.PortalUpdate` 静止态签名代码更新事务（研发 API）：对比签名旧版、共享操作锁、恢复日志、离线验证与失败回退，不修改业务数据。已接入隔离测试限定的 systemd 维护窗口及启动门禁；禁止在未经验收的生产节点上调用。

维护窗口新增 `python3 -m gcp_node.release_update --help`（独立可信暂存目录、显式隔离测试主机限定）：持续 systemd 启动门禁、已知自有服务停止、签名代码更新/恢复、离线导入验证。完成后只解除维护标志，不自动启动代理或重置配额；需另行核查流量停用状态及真实服务健康。已在 GitHub-hosted 隔离主机执行真实 systemd 安装、代码升级、回滚、恢复及目标端客户迁移测试；实际双节点切换、真实 VM 重启与正式发布仍未完成，禁止生产使用。

下方原版命令参数、菜单和 API 保留为兼容性研发参考，**不是当前开发版本的部署说明**。

### 安装参数（独立候选）

以下环境变量由独立安装监督器按允许列表传给本地安装器。若需指定域名证书，在已验证的独立入口前设置 `HY2_CERT_TYPE=3`、`HY2_DOMAIN` 和 `HY2_EMAIL`，不得直接以原版安装命令绕过签名入口。

| 环境变量 | 说明 |
| :--- | :--- |
| `HY2_PORT` | UDP 监听端口，留空自动选取 |
| `HY2_PASSWORD` | 机主账号密码，留空自动生成 |
| `HY2_CERT_TYPE` | `1` 自签 / `2` 指定证书文件（交互选择；免交互用下面的 `HY2_CUSTOM_CERT_FILE`）/ `3` 域名申请 Let's Encrypt / `4` 扫描本机已有证书 |
| `HY2_DOMAIN` | 域名（SNI），`HY2_CERT_TYPE=3` 时必填 |
| `HY2_EMAIL` | Let's Encrypt 通知邮箱 |
| `HY2_CUSTOM_CERT_FILE` + `HY2_CUSTOM_KEY_FILE` | 免交互使用已有证书：两个文件都要可读、未过期且互相配对；域名取 `HY2_DOMAIN`，缺省用公网 IP |
| `HY2_CUSTOM_INSECURE` | 配合上一项：证书不被客户端信任（如自签）时设 `1`，订阅里会带上跳过校验 |
| `HY2_CF_TOKEN` | 80 / 443 被占时改用 DNS API 签发：Cloudflare API Token（推荐，需该域名的 DNS 编辑权限） |
| `HY2_CF_KEY` + `HY2_CF_EMAIL` | 同上，Cloudflare Global API Key 写法 |
| `HY2_ALICLOUD_KEY` + `HY2_ALICLOUD_SECRET` | 同上，阿里云 AccessKey（两项都要） |
| `HY2_DP_TOKEN` | 同上，DuckDNS Token |
| `HY2_LOG_LEVEL` | Hysteria 日志级别：`debug` / `info`（默认）/ `warn` / `error` |

监督器固定设置 `HY2_PRODUCT_BUNDLE_ONLY` 为 1、`HY2_NODE_MODE` 为 2、`HY2_PRESERVE_PORTAL` 为 1。已有节点会在安装前检查中被拒绝覆盖。底层维护脚本另有 `HY2_REGEN_SELF_SIGNED`（重新生成自签证书）及 `HY2_ALLOW_CUSTOM_CORE_REPLACE`（允许替换自定义核心）开关，独立安装入口不转发这两个变量。

### 用域名申请证书

证书方式选 `3` 前，先把域名 A 记录指向本机，并在云安全组放行 **TCP 80** 和安装结束时显示的**订阅端口**。脚本会先校验 DNS 解析，不指向本机时默认中止。

80 端口已被 **Nginx** 占用时会自动借 Nginx 签发：该域名已有站点就用 acme.sh 的 `--nginx` 模式（不改动原配置），没有则新增一份独立的验证配置；Nginx 现有配置有错时不会动它，签发失败会撤掉新增的配置。借 Nginx 走不通或被其它程序占用时，会尝试用 acme.sh 的 DNS API 签发（需提供 DNS 服务商凭据）。

## 📋 管理

在已验签的本地完整安装包中运行管理脚本可查看菜单。签名维护、覆盖安装及卸载须遵守相应授权与门禁：

```
  1. 重新安装 Hysteria 2          9. 启动服务
  2. 更新 Hysteria 2 核心         10. 停止服务
  3. 查看信息页地址和登录凭据      11. 重启服务
  4. 重新修改配置                 12. 查看实时日志
  5. 安装 WARP 出口               13. 彻底卸载
  6. 安装 GOST 入站代理            14. 刷新信息页与订阅
  7. 安装 AmneziaWG               15. 重启门户
  8. AmneziaWG 管理               16. 显示接入 Teyir 控制台的信息
  0. 退出
```

已安装时第 1 / 4 项默认**沿用现有门户**，用户与控制台接入不受影响。

运行下表命令前，进入与节点已安装版本一致的源码目录。公开入口的临时暂存目录可能在重启时清理。以本页 main 命令安装的版本为例：

```bash
git clone https://github.com/Techshrr/hysteria2-gcp-node-manager.git ~/hy2-manager
git -C ~/hy2-manager checkout --detach e6580f3fccce4b72e223e7f532a52a2e1a2bef4b
cd ~/hy2-manager
```

常用命令：

| 命令 | 功能 |
| :--- | :--- |
| `bash install.sh install` | 免交互安装 / 重装（参数见上方「免交互安装」的环境变量；已装机时默认沿用现有门户与证书） |
| `bash install.sh info` | 显示信息页地址与登录凭据 |
| `bash install.sh refresh-page` | 刷新信息页与订阅，不改配置 |
| `bash install.sh status` / `restart` | 查看 Hysteria 2 与门户的运行状态（任一不在运行时退出码非零，可直接用于监控）/ 重启 Hysteria 2 |
| `bash install.sh update` | 更新 Hysteria 2 核心 |
| `bash install.sh gost-install` | 免交互安装或更新 GOST 入站代理引擎（SOCKS5 / HTTP / HTTPS） |
| `bash install.sh uninstall` | 彻底卸载 |
| `bash install.sh awg-install --line 3 --endpoint vpn.example.com --client phone` | 免交互安装 AmneziaWG |
| `bash install.sh awg-menu` / `awg-status` / `awg-update` / `awg-uninstall` | AmneziaWG 管理 |
| `bash install.sh awg <子命令>` | 直接调用底层工具 `hy2-awgctl`，如 `bash install.sh awg peer-list --json`；会重启服务的 `install` / `update` / `resync` 在流量超额停用期间会被拒绝 |

AmneziaWG 的底层工具是 `hy2-awgctl`（`peer-add`、`peer-del`、`qr`、`client-conf`、`update --line 2` 等）。注意：AWG 端口不能落在 20000-40000（会被端口跳跃规则劫持），默认从 50000-59000 选取；切换 2.x / 3.x 协议线会让已发放的客户端配置全部失效。

## 📲 客户端

安装结束会显示私密信息页地址和登录凭据，登录后可以：

- 扫码或复制 `hysteria2://` 链接（v2rayN、NekoBox、Shadowrocket 等）；
- 复制 Clash.Meta / Mihomo 订阅地址，或下载 sing-box 配置；
- 在「多用户管理」里给每个用户生成专属分享链接（免登录，只能看自己的配置）。

## 🔗 接入 Teyir 控制台

接入需要门户地址、门户用户名 / 密码、API Key，可从以下任一处获取：菜单「显示接入 Teyir 控制台的信息」、网页里的接入卡片，或节点上运行 `panel-join.py`：

```bash
# 从经过验证的独立发布包中取得 panel-join.py（尚未发布）
python3 panel-join.py                    # 只打印
PANEL_ADMIN_TOKEN=<JWT> python3 panel-join.py --register --panel https://你的控制台地址
```

### REST API

请求头 `Authorization: Bearer <API Key>`，请求体 JSON，每秒最多 50 次。

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| POST | `/api/v1/users/create` | 开户（同名则更新） |
| POST | `/api/v1/users/update` | 改密码 / 到期 / IP 限制 / 状态 |
| POST | `/api/v1/users/renew` | 续期、加流量 |
| POST | `/api/v1/users/set_status` | 启用 / 停用 |
| POST | `/api/v1/users/delete` | 注销 |
| POST | `/api/v1/users/ip-deny` | 跨节点设备上限：下发超额 IP（整份替换，带有效期） |
| GET / POST | `/api/v1/users/list` | 全部用户及用量 |
| GET | `/api/v1/users/get/<user_id>` | 单个用户 |
| GET / POST | `/api/v1/proxy-services/list`、`add`、`delete` | GOST 入站代理 |
| GET | `/api/v1/node/meta`、`node/traffic` | 节点参数、网卡累计流量 |
| POST | `/api/v1/node/suspend` | 整机超额停用 / 恢复 |
| GET | `/api/v1/capabilities`、`speedtest` | 节点能力、三网延迟 |
| GET | `/api/v1/unlock-check` | 节点本机检测流媒体 / AI 服务解锁情况 |
| GET | `/api/health` | 存活探针（无需鉴权） |

> 各协议的启停（Reality / VMess / VLESS Encryption / AnyTLS）与核心安装都在**网页控制台**里，
> 走 Basic / 会话鉴权，不在上表的 Bearer 通道内。`capabilities` 会返回各协议是否安装、是否启用。

撤销类操作要确认旧连接已断开才返回成功，做不到时返回 503 并在后台重试。

## ⚙️ 文件位置

| 路径 | 内容 |
| :--- | :--- |
| `/etc/hysteria/config.yaml` | Hysteria 2 服务端配置 |
| `/etc/hysteria/client_meta.json` | 域名、端口、密码、证书信任方式 |
| `/etc/hysteria/portal*.py`、`usage-meter-*.py` | 门户程序（6 个兼容门户文件；独立版本需完整签名维护更新） |
| `/etc/hysteria/portal.json` | 用户、协议配置、计量数据（0600） |
| `/etc/hysteria/portal-access.json` | 门户地址、登录凭据、API Key |
| `/etc/hysteria/gcp-node-manager.json` | 本机 GCP 保护配置（启用时） |
| `/etc/hysteria/gcp-node-manager-state/` | 私有 GCP 计量账本及锁文件；禁止隐式清零 |
| `/etc/hysteria/xray.json` | Reality / VMess / VLESS Encryption |
| `/etc/hysteria/anytls.json` | AnyTLS（sing-box） |
| `/etc/hysteria/tuic.json` | TUIC v5（sing-box） |
| `/etc/hysteria/gost.yml` | GOST 代理 |
| `/etc/wireguard/` | WARP（wgcf / wireproxy） |
| `/etc/amnezia/amneziawg/` | AmneziaWG |

## 🔒 安全说明

- 门户只监听 `127.0.0.1`，由 Hysteria 在订阅端口上做 HTTPS 转发；门户同时是 Hysteria 的鉴权后端，门户停了用户就连不上。
- 页面路径与登录密码都是 256-bit 随机值（凭据文件丢失后自动重建的密码也一样）；会话 cookie 为 `HttpOnly`、`SameSite=Strict`，经 HTTPS 访问时带 `Secure`（运维用 `ssh -L` 以 HTTP 直连门户时不带，否则浏览器会丢弃它、登录后反复跳回登录页）。
- 网页、API、`/auth`、登录使用独立的限流机制；受管代理配置具有回环、私有网络及云元数据访问防护，具体协议与边界以实际测试为准。
- 独立包使用固定源码、摘要及独立签名；第三方核心或依赖按各自获取机制核验，固定摘要与签名不等同于独立源代码安全审计。
- GitHub 匿名 API 每 IP 每小时 60 次；同一台机器上其它程序也在调用时，面板的版本检测与更新会失败。可把一个**无任何权限的** GitHub token 写入 `/etc/hysteria/github-token`（权限 0600），面板与安装脚本只在访问 `api.github.com` 时带上它，额度提高到每小时 5000 次。

## 🧰 辅助脚本

| 脚本 | 用途 |
| :--- | :--- |
| `panel-join.py` | 打印或登记接入 Teyir 控制台的信息 |
| `fix_cert_chain.sh` | 修复只有叶证书导致的 `x509: certificate signed by unknown authority` |
| `alpine2debian.sh` | 把 Alpine 救援环境刷成 Debian 12 |
| `reinstall-debian13.sh` | 从 Alpine 救援环境重装 Debian 13 |

> ⚠️ 两个重装脚本会清空整块系统盘。本脚本依赖 systemd，不支持 OpenRC 的 Alpine。

## 🛠️ 开发

```bash
bash -n install.sh
HY2_CORE_OPERATION_LOCK=/tmp/hy2-core.lock python3 -m unittest discover -s tests -p 'test_*.py'
```

改代码前请先读 [AGENTS.md](AGENTS.md)。

## 📄 许可证

[MIT License](LICENSE) · [项目归属与第三方声明](NOTICE.md)

### 实验性升级恢复门禁

`leave` 先持久化代理 hold 再解除门户维护；`resume-portal` 只恢复原先活跃的门户并检查本地 HTTP `/api/health`；失败停止门户并保留 hold，可重新进入维护。`release-proxies` 仅在明确无本地/GCP 配额或停用状态、门户健康且签名版本匹配时解除 hold，不启动代理。GCP 单一配额的保护性放行已另有 `release-gcp-proxies`；多重停用原因的维护放行仍保守拒绝。隔离 systemd 已通过相关验收，生产环境尚未验证。

### 业务数据本机快照（实验性）

维护状态下 `snapshot-data` 对签名旧版源码及固定业务数据文件进行核验并写入独立私有目录；`verify-data` 使用另行保存的清单 SHA-256 检查内容；`stage-data` 仅恢复到新建私有暂存目录。保留用户、配置、现有 GCP 账本，不覆盖运行节点。快照包含敏感明文，禁止外传；外部证书、AWG/WARP、系统服务与防火墙等不在此范围，不能作为完整主机备份或跨实例迁移使用。

### 加密业务快照（实验性）

`encrypt-data` 使用独立核验的 RSA 接收方证书（建议至少 3072 位）及 OpenSSL CMS AuthEnvelopedData（AES-256-GCM、RSA-OAEP SHA-256）加密已有快照；`decrypt-data` 仅验证并恢复到新建 0700 目录。密钥须独立保存，未加密 PEM 私钥仅允许 0600 权限；不通过命令参数传递密钥内容。证书、密文及清单 SHA-256 必须经独立可信渠道保存，公钥加密本身不证明发送者身份。原始明文快照不会自动删除，解密后仍需保护明文；不是完整主机迁移，也不允许覆盖活动数据或重置配额。

离线 `verify-data`、`stage-data`、`encrypt-data`、`decrypt-data` 无需已安装节点、root 或发布签名私钥，可在干净的 Linux 主机上由可信工具独立执行；仍必须使用私有目录及经独立核验的输入。节点维护/快照操作继续要求隔离主机确认与发布签名公钥。

### 独立签名安装验收（实验性）

`release_install --apply-fresh` 由独立监督器执行，安装前重新验证完整暂存源码、检查 systemd 管理器及已有服务冲突；安装后核验已安装门户/GCP 源码、关键数据权限、独立导入、两个自有服务及本机 `/api/health`。私有暂存目录保存 `.install-receipt.json`（0600、不记录凭据）；失败或中断保留现场，不声称完整主机回滚。健康检查通过不代表真实代理连接、所有协议或 GCP 计费已验收。仅限授权隔离主机。

### 旧版离线 SKU 工具（非核心、无需授权）

`python3 -m gcp_node.reconcile --help` 提供独立离线账户用量核算。按账号、项目、SKU 与计价单位聚合正用量及负调整，支持项目为空的账号级用量；使用独立审阅的 SKU ID 清单、CSV/策略 SHA-256、Pacific 用量月份、覆盖范围、导出水位与新鲜度。默认保守合计 200 GiB / 账号 / 月，未知 SKU、负调整、不完整范围、过期报告或无 Standard 证据时不输出余量估计。输出明确是人工报告估计，不是 Google 已认证的账单或真实剩余额度。不会修改本机 195 GiB 保护、不自动创建导出或查询 BigQuery。参见架构说明中的输入格式。

可显式增加 `--publish-directory /etc/hysteria`，以节点目录所有者权限将完整人工报告原子替换到私有文件 `gcp-account-report.json`。当前门户不再读取或展示该报告。此独立兼容工具不会改变本机保护配置、账本、熔断或恢复；无须为正常使用导入任何账单数据。

### GCP 配额启用节点的保护性放行（实验性）

新 `release-gcp-proxies` 入口仅在门户健康、没有本地通用配额或其它停用原因、GCP 配额保持启用时执行。重新验证本机 GCP 实例身份及已记录的 Standard Tier，继续原账本计量，不建立新基线；为自有代理服务加载独立持久化启动检查，预读当前 TX、连续性及本机网络等级记录。任何失败保留代理 hold，成功仅解除 hold 并列出之前活动的代理，不自动启动服务。旧签名版本缺少启动检查时拒绝此操作；现有 guard 在回退到不支持版本时会阻止代理启动，须在隔离环境验证相应恢复流程。日常本机配额的正常周期与提高限额恢复、多重停用原因隔离已有行为测试；维护状态下通用配额或多重停用仍保守拒绝自动放行，真实 GCP 验收尚未完成。

### 签名回退与 GCP 启动门禁兼容

维护状态下选定签名版本不支持新启动检查时，仅在明确无停用原因、无启用的本地/GCP 配额、且不存在账本缺失配置的异常时，才移除确认为本项目所有的旧门禁。启用或不确定状态保留维护标志，拒绝放行。GCP 启动检查还要求持久化采样不超过 30 秒，避免只凭实时计数推定后台计量正常。隔离 systemd 的健康、超限、缺失配置门禁已通过相关 CI；仍不等同于真实 GCP 主机验收。

### 受限配置恢复事务（仅隔离测试节点）

新增 `restore-config` / `recover-config` / `commit-config`，以两个独立核验的同版本快照分别作为当前节点的 CAS 回滚副本和目标副本，在持续维护状态下恢复 `config.yaml` 与本地证书对（仅允许这三个文件变化，文件集合与权限必须相同）。完整门户、用户、计量、账单、辅助协议配置必须字节一致，拒绝回滚这些数据。复用签名更新恢复日志，普通异常回退，进程中断后用原始两个快照显式恢复，未知外部修改不覆盖。写入成功仍保留恢复日志与维护状态；必须独立检查目标主机的配置、证书、端点及依赖后，显式 `commit-config --confirm-host-review` 确认审核，或执行 `recover-config`。确认仅为操作者声明，工具不会声称实际配置验证通过。此接口不是完整跨主机迁移；跨主机的端点、证书、用户导入、计量连续性及排他切换尚需实现和验收。

### 跨主机客户迁移预备（实验性离线候选）

`python3 -m gcp_node.release_update prepare-customer-migration --help` 接收两个经独立摘要验证、发布标识相同的私有快照，生成新的候选快照。保留目标管理凭据、端点、现有管理员计量及源客户原始记录、累计用量和有符号调整；不移植源实例身份与原始计量游标。仅支持目标无现有客户、快照内未配置辅助协议、无启用或不确定整机配额且无 GCP 账本的场景。对重复密码、未完成撤销、客户计量不一致等情况拒绝处理。旧版仅记录已用流量的用户以历史调整保留，不虚构实测值。源快照仍须保留；未知的迁移前计量尾部会明确记录缺口。输出包含敏感明文，需使用已有加密备份机制保护。工具不证明源主机停机或最终用量，部分快照也不证明所有外部协议未启用；离线生成阶段不修改运行节点，原 `restore-config` 继续拒绝用户数据变化。跨实例 GCP 账本迁移、多协议配置、排他切换和真实迁移验收未完成。ACME CI 端口测试现使用操作系统动态分配端口，保留真实占用与空闲断言。

### 隔离目标节点客户数据写入事务

新增 `apply-customer-migration`、`recover-customer-migration` 与 `commit-customer-migration`。使用准备阶段输出的 `migration_at`、源/目标/候选三份独立固定摘要快照以及所选签名发布，重新推导候选并精确核对全部文件。只允许在已维护停服、无辅助服务的目标节点写入私有 `portal.json`；目标 CAS 快照必须完全一致。申请与提交均须独立确认源端已隔离（`--confirm-source-isolated`），提交另须 `--confirm-target-review`。写入保留持久日志和启动门禁；可使用同一输入恢复原始目标数据。提交后仍保留维护，不自动启动服务。确认是操作者声明，非远程停机证明；源端未采样尾部、GCP 跨实例账本与实际切换均未验证。仅限授权隔离测试节点。

### 实机签名安装、升级与回退验收

新增 GitHub-hosted Ubuntu 24.04 临时机器端到端工作流 `Isolated signed node lifecycle`。以固定上一版源码及当前不可变提交构建两个真实发布包，使用一次性测试签名密钥，运行实际签名安装器和 systemd 服务，逐阶段验证真实 Hysteria QUIC 鉴权、无效/转发鉴权拒绝、代理访问测试节点回环地址拒绝、升级与回退后的配置及管理凭据一致。测试仅连接本机，安装前创建独立外部入站隔离规则，不上传含凭据的原始日志；允许正常第三方核心/依赖下载。无生产节点、无云 API、无正式签名或部署。当前已验证 AMD64/ARM64 签名生命周期以及实际隔离协议流量；结果见 docs/acceptance.md。真实 GCP 额度与跨主机切换仍未验证。

签名维护同时校验并阻止产品自有证书自愈服务运行，防止定时器或证书目录事件在代码/数据事务中触发写入；不改变 timer/path 启用状态，拒绝外来服务或 drop-in。


### WARP 中断恢复证据检查（研发工具）

若安装中断并保留 `.warp-runtime.*`，不得直接删除目录、重新安装或卸载。先停止相关安装操作并保留现场，使用独立审阅的源码副本中的 `python3 tools/inspect_warp_recovery.py <私有恢复目录>` 检查。工具要求调用者拥有 0700 目录及安全的单链接文件，检查固定记录、备份权限和摘要、原始单元状态；不输出配置内容，不调用 systemd，不恢复或删除文件。记录没有独立签名，内部一致不等于来源真实或当前服务状态正常，仍需人工独立核对。该工具属于研发源码，不随当前签名安装包分发。


### WARP 模块独立依赖、通信验证与中断恢复（开发阶段）

独立签名节点固定 wgcf v2.3.1、wireproxy v1.1.3 的来源提交、六个架构资产的大小及 SHA-256；wireproxy 官方仓库现为 windtf/wireproxy（原 whyvl/wireproxy 的同一 GitHub 仓库）。这些摘要随产品签名源码交付，不接受在线 latest 元数据替换。可预先将本架构的两个官方资产放入 root 控制的 `/etc/hysteria/warp-dependencies/`，若目录存在则仅使用其中的文件；缺失或篡改直接拒绝。未预置时仅下载固定标签资产。验证完整归档、ELF 架构与现有可执行文件字节；不会自动替换不匹配的旧版或管理员自有二进制。固定摘要不等同于上游源代码独立复现、漏洞审计或上游签名证明。

安装只有在通过本机 SOCKS5、强制禁用 NO_PROXY 绕行的 HTTPS Cloudflare trace 明确返回唯一的 `warp=on` 或 `warp=plus` 后才继续。普通 HTTP 成功不算 WARP 出口验收。CI 使用两台本机隔离网络命名空间中的真实 wireproxy 对端测试双栈流量，不使用生产账号、不进行 Cloudflare 注册，因此不能代替真实 Cloudflare 出口实测。

异常中断时不得直接删除恢复目录。可信独立源码中的 `python3 tools/recover_warp.py` 默认只检查待恢复操作类型；在明确授权的隔离主机中，停止其他维护操作、核对现场后，可显式运行 `sudo python3 tools/recover_warp.py --apply-rollback --isolated-host --reviewed-evidence`。执行器持有核心共享锁，按保留记录回滚未提交的依赖发布、凭据硬链接、运行时配置/单元或新格式旧出站迁移；已提交依赖只完成清理。恢复证据改名保存在私有目录，禁止外传或直接清除。不处理归属不明、旧格式无完整记录、多事务并存、原始失败状态或外部修改的文件；不会撤销远端 wgcf 注册。恢复工具在独立审阅的研发源码中提供，当前仍不随既有签名产品包分发；不启用无人值守开机恢复，不允许生产安装或运行恢复测试。隔离系统的中断恢复与本地双栈传输已有验收；真实公网 WARP、断电和无人值守恢复仍未验证。


### 跨架构验收矩阵（开发阶段）

在现有 GitHub Actions 工作流增加 Ubuntu 24.04 原生 ARM64 验收：真实签名节点安装、升级、回退、门户 HTTP 管理、真实 Hysteria 连接，以及两套 WARP 配置的独立双栈本地隧道；AWG 2/3 复用同一构建的签名测试候选包，执行原生 ARM64 服务、双向传输、保护规则及回滚。原 AMD64 测试保留。ARMv7 新增 QEMU Cortex-A15 用户态命令、AWG 密钥生成/推导与固定 WARP 依赖可执行性检查，不能替代原生 ARMv7 主机的内核、systemd、完整节点和网络验收。所有结果以 Actions 实际日志为准。无生产签名、发布或外部 WARP 注册；QEMU 仅为 CI 依赖，不进入节点运行环境。


### Web 管理与签名发布边界验收

现有真实浏览器验收扩展至全部七个管理页签、客户搜索和状态筛选、节点额度设置与校准、真实核心熔断、清零取消及确认恢复，以及未验证 GCP 状态下的禁用操作。签名节点版本页明确要求完整签名发布包，不再将旧版六文件更新显示为可用更新；修复强制刷新版本请求的查询参数路由。真实 HTTP 另验证直接调用旧版门户更新和未验证 GCP 启用均被拒绝且不改变签名文件、GCP 配置或账本。当前隔离浏览器及 HTTP 测试已通过，具体证据见 docs/acceptance.md；未连接真实 GCP，未正式发行产品。
