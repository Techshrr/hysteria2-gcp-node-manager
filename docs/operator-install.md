# 独立安装与签名交接（当前开发候选）

本页只使用本项目的独立签名安装入口。尚无已授权的正式发布密钥或正式发行包。以下操作仅限经授权的独立测试机，不得对现有生产机运行。不需要 Google 账号登录、OAuth、服务账号密钥或账单 API。

在全新测试机上安装当前固定候选，请使用 [README 的一行安装命令](../README.md#安装仅限全新隔离测试机)。下列签名交接步骤用于维护者独立核对候选包、演练签名升级与回滚。

## 1. 准备可信源码和候选包

在独立 Linux 工作站准备通过人工审阅的完整 Git 源码；由独立渠道确认完整提交 SHA。下载与该 SHA 对应的 Actions unsigned development candidate，放入私有目录，只保留 manifest.json 和 bundle.zip。不要执行候选包中的代码，也不要用候选包提供的验证器建立信任。

从可信源码目录运行（将 COMMIT 与 CANDIDATE 替换为实际值）：

```bash
umask 077
python3 -m gcp_node.release_build --repo . \
  --commit "$COMMIT" --version 0.1.0.dev0 --review-dir "$CANDIDATE"
```

比较失败立即停止。CI 通过不替代独立审阅。

## 2. 本人离线签名

仅在授权审阅后，由操作者在自己的离线受控机器创建或使用自己的 Ed25519 密钥。不把私钥上传至 GitHub、节点或聊天工具。示例仅用于一次性开发验收：

```bash
umask 077
mkdir -m 700 ./test-signing
openssl genpkey -algorithm ED25519 -out ./test-signing/private.pem
openssl pkey -in ./test-signing/private.pem -pubout -outform DER \
  -out ./test-signing/public.der
openssl pkeyutl -sign -rawin -inkey ./test-signing/private.pem \
  -in "$CANDIDATE/manifest.json" -out ./test-signing/manifest.sig
sha256sum ./test-signing/public.der
```

私钥留在离线工作站。通过独立可信渠道将公钥指纹、审核的 commit 和 version 交给测试机管理员。公钥、签名、manifest、bundle 通过受控渠道分发；不能仅凭下载站提供的指纹建立信任。

## 3. 全新测试主机安装

使用全新 Debian 或 Ubuntu systemd 主机，不在已有节点上运行。当前原生签名生命周期 CI 环境为 Ubuntu 24.04 AMD64/ARM64；其他系统及真实公网环境不可视为已验收。准备可信验证源码（独立获得，不是从未经验证的候选 ZIP 执行），以 root 进入该目录。将文件路径设为实际私有绝对路径，通过独立可信渠道核对公钥指纹。

```bash
umask 077
install -d -m 700 /root/hy2-stage
python3 -m gcp_node.release_install \
  --manifest "$MANIFEST" --archive "$BUNDLE" --signature "$SIGNATURE" \
  --public-key "$PUBLIC_KEY" --key-sha256 "$KEY_SHA256" \
  --version 0.1.0.dev0 --parent /root/hy2-stage
```

默认只验签和暂存，不会安装。确认签名、版本、主机与网络边界后，在相同命令末尾明确加 `--apply-fresh` 执行。可按 README 的环境变量选择已有证书、自签测试证书或域名证书；签发域名证书时须自行配置 DNS 与必要入站规则。不要在命令历史、日志或截图中暴露密码或 DNS API token。

安装入口检查已存在的服务及文件，拒绝在既有节点覆盖安装。检查私有 installation receipt，并独立核对服务状态、面板 HTTPS、实际授权客户端通信、错误鉴权拒绝、计量和回滚。健康探针不等同于公网协议验收。失败保留证据，不直接删除 /etc/hysteria 或重跑覆盖。

Hysteria 核心依赖 nftables、cgroup v2 和内核本地路由查询。启动时加载出站规则，加载失败会阻止核心启动。运行中新增或删除的本机非回环 IPv4、IPv6 地址随内核路由即时生效；原有代理 ACL 继续保护回环和内网。仅在云平台边缘做 NAT、没有分配给本机的公网地址，需要在云网络侧另行核实。若管理员清空整个 nftables 规则集，需重启 Hysteria 以重建其规则。

## 4. GCP 本机保护

在个人 Google Cloud 控制台自行确认当前实例使用 Standard Tier。面板内仅进行本机身份检查与管理员确认，默认 195 GiB，覆盖全部默认物理出口接口。可调整额度而不清除已有账本。正常月份切换可恢复仅因 GCP 超额暂停的服务；其他停用原因仍然有效。重启、接口变动或计量不确定时保持安全停服，管理员确认后才显式重置。该额度不是实际 Google 账单余额，不承诺免计费。

默认只计原始 TX。可选的 Google 服务网络估算扣减必须在面板明确选择；它依据公开 IP 清单差集与本机出站计数，而不是官方确认的逐产品免费流量。计数不可用时新增区间全部计入；参见 README 的限制与回滚说明。

### 默认出口网卡改名

如计划永久更改接口名，请在原账本已有有效采样后，于同一次系统启动内完成接口改名、恢复全部默认路由并确认迁移，再安排重启。发现配置与实际出口不一致时，保护线程会暂停代理。

1. 登录管理面板，查看 GCP 保护卡片中已配置和实际检测到的默认出口。核对新旧列表，确认变动仅为改名。
2. 选择迁移出口网卡并确认。系统核对实例身份、启动标识、全部出口的接口索引、时间与 TX 计数。操作中断时，恢复相同的出口后再次确认原迁移。
3. 等待下一次成功采样，核对累计 TX、限额及停用状态。采样从改名前的游标继续。改名区间不扣减 Google 服务网络估算，已有的不确定状态和其他停用原因保留。

首次发现改名时若已经重启、更换了网卡或计数器倒退，旧游标无法证明连续性。此时保留配置和账本排查。重置会改变账本，不能代替改名迁移。

## 5. 维护与回滚

使用独立已审核的 `gcp_node.release_update --help`，保留前后两个已验签版本及独立加密备份。维护顺序为 enter → apply 或 recover → leave → resume-portal → 适用的 release-proxies / release-gcp-proxies。每一步都检查返回值；任何失败停止后续操作，保留维护标志和恢复记录。此流程仅用于已授权隔离主机，不能覆盖不确定的配额、停用原因或外部修改；不要手工删除 hold 或绕过 systemd 启动检查。解除 hold 不自动启动代理，需核对策略及原有活动服务后再独立验证。

现有签名安装器、维护、离线备份和候选包为开发交接组件；不存在自动生产部署或由项目维护者代管的用户签名私钥。AWG 使用独立签名候选及控制器信任配置，参见 README 和架构说明。正式发行需由所有者确认签名信任与目标环境验收。
