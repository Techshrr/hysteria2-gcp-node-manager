# 独立开发候选交付验收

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
