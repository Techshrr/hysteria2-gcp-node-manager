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
