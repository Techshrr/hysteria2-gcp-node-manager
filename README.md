# Hysteria 2 GCP Node Manager

基于 MIT 上游独立研发的多协议节点管理器，增加无需 Google 账号授权的 GCP 本机出站流量保护。

> **当前可安装的是独立开发候选版 0.1.0.dev0。** 已通过 AMD64 / ARM64 隔离安装、升级、回滚与协议验收。本页入口固定为本仓库的独立版本，不会调用原作者的一键安装脚本。正式生产发行和真实 GCP 主机验收尚未完成。

## 安装（仅限全新隔离测试机）

支持 Debian / Ubuntu systemd 环境。需预装 Git、Python 3、OpenSSL、curl 与 sha256sum。若缺少，在测试机上通过系统包管理器安装。以下入口会从 **Techshrr/hysteria2-gcp-node-manager** 获取固定提交，验证候选包摘要及每个文件，并使用既有签名安装监督器。

以 root 在明确授权的全新隔离测试机执行：

```bash
installer=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/Techshrr/hysteria2-gcp-node-manager/main/install-gcp.sh -o "$installer" && printf '%s  %s\n' 'f9c6b44f8baae59ef2ba5809a99621bff57918030e3022460190146079cf8270' "$installer" | sha256sum -c - && bash "$installer" --apply-fresh --isolated-host
```

若仅检查和暂存，去掉末尾的两个参数即可；默认不会修改系统服务。脚本使用本机临时测试签名，不是所有者的正式发行签名，不保留测试私钥。已存在的节点拒绝覆盖安装。不得用于生产节点。

### 固定源码与验收

- 独立版本：[724961c3e8d1d6b0964376fc95facca632d754e2](https://github.com/Techshrr/hysteria2-gcp-node-manager/tree/724961c3e8d1d6b0964376fc95facca632d754e2)
- [完整功能与技术说明](https://github.com/Techshrr/hysteria2-gcp-node-manager/blob/724961c3e8d1d6b0964376fc95facca632d754e2/README.md)
- [独立签名安装与维护交接](https://github.com/Techshrr/hysteria2-gcp-node-manager/blob/724961c3e8d1d6b0964376fc95facca632d754e2/docs/operator-install.md)
- [GCP 专项及候选构建](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47621030887)
- [全量回归](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47621030900)
- [隔离实机生命周期](https://github.com/Techshrr/hysteria2-gcp-node-manager/actions/runs/47621028234)

若已下载该次构建的候选 ZIP，将其中 manifest.json 与 bundle.zip 放入同一私有目录，并向已校验的 install-gcp.sh 传入 --candidate-dir /实际目录，可完全离线完成校验和暂存。

## 功能

保留 Hysteria 2、Xray、sing-box、GOST、WARP、AmneziaWG、多用户、证书、订阅、Web 管理与 API。GCP 保护按本机物理出口流量计量，支持周期额度、熔断及恢复；可选择 Google 服务网络估算扣减（不是账单级免费证明）。不需要 Google OAuth、服务账号、账单授权。

## 源码状态

默认分支其余源码仍为历史基线，**不要直接运行本分支旧的 install.sh**。独立开发源码在 feat/gcp-accounting-foundation，安装入口只使用上方固定提交及摘要。未经明确批准不自动合并开发分支或发布生产版本。原始 MIT 许可证及上游署名保留，协议核心依赖使用各自独立来源。

[MIT License](LICENSE)

## 命令参数与管理参考

以下是完整安装包中本地 install.sh 的兼容命令与参数说明，仅供已校验候选包和隔离测试节点参考。不得直接运行默认分支旧安装器；独立新机安装必须使用上方 install-gcp.sh。签名节点不允许旧版门户在线更新；升级与回滚遵循独立签名维护文档。卸载与重装是破坏性操作，须明确授权。独立安装监督器仅传递受支持的安装环境变量，不开放任意内部开关。

### 安装参数（本地已验证安装包）

| 环境变量 | 说明 |
| :--- | :--- |
| `HY2_PORT` | UDP 监听端口，留空自动选取 |
| `HY2_PASSWORD` | 机主账号密码，留空自动生成 |
| `HY2_CERT_TYPE` | `1` 自签 / `2` 指定证书文件（交互选择；免交互用下面的 `HY2_CUSTOM_CERT_FILE`）/ `3` 域名申请 Let's Encrypt / `4` 扫描本机已有证书 |
| `HY2_DOMAIN` | 域名（SNI），`HY2_CERT_TYPE=3` 时必填 |
| `HY2_EMAIL` | Let's Encrypt 通知邮箱 |
| `HY2_PRESERVE_PORTAL` | 已装过时是否沿用门户（凭据、API Key、用户）：`1` 默认保留，`0` 重建 |
| `HY2_CUSTOM_CERT_FILE` + `HY2_CUSTOM_KEY_FILE` | 免交互使用已有证书：两个文件都要可读、未过期且互相配对；域名取 `HY2_DOMAIN`，缺省用公网 IP |
| `HY2_CUSTOM_INSECURE` | 配合上一项：证书不被客户端信任（如自签）时设 `1`，订阅里会带上跳过校验 |
| `HY2_CF_TOKEN` | 80 / 443 被占时改用 DNS API 签发：Cloudflare API Token（推荐，需该域名的 DNS 编辑权限） |
| `HY2_CF_KEY` + `HY2_CF_EMAIL` | 同上，Cloudflare Global API Key 写法 |
| `HY2_ALICLOUD_KEY` + `HY2_ALICLOUD_SECRET` | 同上，阿里云 AccessKey（两项都要） |
| `HY2_DP_TOKEN` | 同上，DuckDNS Token |
| `HY2_REGEN_SELF_SIGNED` | `1` 强制重新生成自签证书（默认沿用现有证书，pin 不变，已发放的链接不失效） |
| `HY2_LOG_LEVEL` | Hysteria 日志级别：`debug` / `info`（默认）/ `warn` / `error` |
| `HY2_ALLOW_CUSTOM_CORE_REPLACE` | `1` 允许用官方核心覆盖当前的定制核心（默认拒绝，避免丢掉定制补丁） |
| `HY2_NODE_MODE` | 只接受留空或 `2`（商城版）；单机私密模式已移除 |

### 用域名申请证书

证书方式选 `3` 前，先把域名 A 记录指向本机，并在云安全组放行 **TCP 80** 和安装结束时显示的**订阅端口**。脚本会先校验 DNS 解析，不指向本机时默认中止。

80 端口已被 **Nginx** 占用时会自动借 Nginx 签发：该域名已有站点就用 acme.sh 的 `--nginx` 模式（不改动原配置），没有则新增一份独立的验证配置；Nginx 现有配置有错时不会动它，签发失败会撤掉新增的配置。借 Nginx 走不通或被其它程序占用时，会尝试用 acme.sh 的 DNS API 签发（需提供 DNS 服务商凭据）。

## 📋 管理

再次执行脚本即可打开管理菜单：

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

常用命令：

| 命令 | 功能 |
| :--- | :--- |
| `bash install.sh install` | 免交互安装 / 重装（参数见上方「免交互安装」的环境变量；已装机时默认沿用现有门户与证书） |
| `bash install.sh info` | 显示信息页地址与登录凭据 |
| `bash install.sh refresh-page` | 刷新信息页与订阅，不改配置 |
| `bash install.sh status` / `restart` | 查看 Hysteria 2 与门户的运行状态（任一不在运行时退出码非零，可直接用于监控）/ 重启 Hysteria 2 |
| `bash install.sh update` | 更新 Hysteria 2 核心 |
| `bash install.sh uninstall` | 彻底卸载 |
| `bash install.sh awg-install --line 3 --endpoint vpn.example.com --client phone` | 免交互安装 AmneziaWG |
| `bash install.sh awg-menu` / `awg-status` / `awg-update` / `awg-uninstall` | AmneziaWG 管理 |
| `bash install.sh awg <子命令>` | 直接调用底层工具 `hy2-awgctl`，如 `bash install.sh awg peer-list --json`；会重启服务的 `install` / `update` / `resync` 在流量超额停用期间会被拒绝 |

AmneziaWG 的底层工具是 `hy2-awgctl`（`peer-add`、`peer-del`、`qr`、`client-conf`、`update --line 2` 等）。注意：AWG 端口不能落在 20000-40000（会被端口跳跃规则劫持），默认从 50000-59000 选取；切换 2.x / 3.x 协议线会让已发放的客户端配置全部失效。
