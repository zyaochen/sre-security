# SRE-Security

我写的一本面向 SRE 的安全与韧性工程电子书，用来把从工程密码学与全网 PKI/TLS、零信任工作负载身份与动态机密、Linux 内核最小特权与 eBPF 入侵检测、Kubernetes 准入防死锁与软件供应链签名，直到 GPU 机密计算与 AI Agent 安全沙箱的知识串成一套可排障、可复算、不自锁的工程体系。全书贯穿四个核心维度：信任根与身份、最小权限与隔离、供应链与变更可信、检测响应与防自锁；与讲可靠性闭环的 [SRE-RunBook](https://zyaochen.github.io/sre-runbook/)、讲通信网络的 [SRE-Network](https://zyaochen.github.io/sre-network/)、讲单机与集群内核的 [SRE-System](https://zyaochen.github.io/sre-system/)、讲有状态存储的 [SRE-Data](https://zyaochen.github.io/sre-data/)、讲遥测诊断的 [SRE-Observability](https://zyaochen.github.io/sre-observability/)、讲运行时控制器的 [SRE-Control](https://zyaochen.github.io/sre-control/) 和讲机房设施与硬件机群的 [SRE-Facility](https://zyaochen.github.io/sre-facility/) 共同组成八卷 SRE 工程书系。每篇末尾附一份可直接照做的加固/排障清单；最后两篇是索引卷：SEC-21 汇总全书清单与安全故障案例库，SEC-22 汇总七组安全工程公式与标准库复算脚本。

正文在 [`book/`](book/README.md)，从总览 SEC-00 读起；各篇末尾有上一篇、目录、下一篇的链接。

在线阅读：<https://zyaochen.github.io/sre-security/>，带侧边目录、全文搜索、深浅色切换和公式渲染。它由 `mkdocs.yml` 从 `book/` 生成，推送到 `main` 后自动发布；本地预览：`pip install -r docs-site/requirements.txt && mkdocs serve`。

## SRE 系列十二书

本书是十二卷 SRE 工程电子书系列的安全与韧性卷，各卷分工如下：

- [SRE-RunBook](https://zyaochen.github.io/sre-runbook/)（可靠性目标、度量、事故、变更与 Agent 闭环）
- [SRE-Network](https://zyaochen.github.io/sre-network/)（协议栈、Clos 机房、骨干多活、云原生 eBPF 与万卡 RDMA 网络）
- [SRE-System](https://zyaochen.github.io/sre-system/)（Linux 内核、NUMA/KVM 虚拟化、容器运行时、K8s 混部与 AI 节点系统）
- [SRE-Data](https://zyaochen.github.io/sre-data/)（B+Tree/LSM 引擎、Raft/etcd 共识、数据库多活、缓存/流存储与 AI 数据底座）
- **[SRE-Security](https://zyaochen.github.io/sre-security/)**（本仓：PKI/mTLS 证书防雪崩、零信任与 KMS/Vault、内核 eBPF 安全、供应链与 GPU 机密计算）
- [SRE-Observability](https://zyaochen.github.io/sre-observability/)（直方图与 OTel 采集背压、TSDB 高基数治理、列式日志/尾部采样、持续剖析与 FinOps）
- [SRE-Control](https://zyaochen.github.io/sre-control/)（限流、弃载、重试、熔断、自动扩缩、配置推送、渐进发布、功率封顶与全局切流的运行时控制）
- [SRE-Facility](https://zyaochen.github.io/sre-facility/)（供电链、UPS 与柴发、制冷与热余量、物理故障域、硬件故障率与维修闭环）
- [SRE-AI Infra](https://zyaochen.github.io/sre-ai-infra/)（GPU 算力池化、万卡训练容错与检查点、在线推理显存与投机解码、模型网关与 Agent 运维治理）
- [SRE-Runtime](https://zyaochen.github.io/sre-runtime/)（JVM/Go/Python/Node.js 内存与 GC、进程内并发舱壁、客户端 SDK、消息幂等与活体取证）
- [SRE-Platform](https://zyaochen.github.io/sre-platform/)（IaC 状态与漂移、CI/CD 自依赖、GitOps 多集群、压测 FinOps、混沌工程与区域级冷启动）
- [SRE-Edge](https://zyaochen.github.io/sre-edge/)（全球 Anycast/DNS/多 CDN 调度、多级缓存护源、边缘计算与抗 DDoS、移动端弱网/离线韧性与 95 计费 FinOps）

## 目录结构

| 路径 | 内容 |
|---|---|
| `book/README.md` | SEC-00 总览：全书五层四维地图、22 篇清单、按线上安全与可用性症状跳读路径 |
| `book/NN-slug.md` | 第 NN 篇正文，文件名编号与标题里的 `SEC-NN` 一致 |
| `book/assets/NN-slug/fig-KK.svg` | 配图 SVG（规划共 200 张），提交在仓库中，直接可用 |
| `figures/NN-slug/KK.json` | 配图 spec：只写一句判断标题、要素、数字与来源，几何版式由排版引擎生成 |
| `book.json` | 篇号前缀、阶段名与门禁阈值，由 `tools/check_book.py` 读取；检查脚本、配图构建、站点钩子和 CI 与我的其他书稿仓库共用同一份 |
| `tools/check_book.py` | 全书门禁检查：标题格式、内联引用与参考文献一一对应、配图标题对账、Runbook 清单、篇幅与禁用词 |
| `tools/build_figures.py` | 从 spec 生成 SVG；`--check` 校验已提交的 SVG 是否与 spec 一致 |
| `tools/arith.py` | 复算书里的七组安全算术（生日碰撞与后量子握手、TLS/OCSP/KMS 轮换、JWT/SPIFFE/Vault 租约、贝叶斯误报与 eBPF 预算、准入可用性与修复窗口、WAF ReDoS 与令牌桶、GPU TEE 与多租户配额），仅依赖 Python 标准库 |
| `mkdocs.yml`、`docs-site/` | 在线阅读站配置、构建钩子与锁定依赖，与我的其他书稿仓库共用 |

## 怎么检查

```bash
python3 -m unittest discover -s tools         # check_book 与 arith 单测
python3 -m unittest discover -s docs-site     # MkDocs 构建钩子单测
python3 tools/check_book.py --all             # 全部 23 份 Markdown 门禁检查
python3 tools/arith.py birthday 96 4294967296 # 复算示例：96 位 AES-GCM Nonce 在 2^32 次加密下的碰撞概率
```

CI 在每次推送与 PR 上运行 `ruff`、单测、`check_book.py --all`，并用 `mkdocs build --strict` 构建在线版。

## 限制

- **事实只用公开来源**：密码与安全标准（NIST FIPS / SP 800、IETF RFC、W3C WebAuthn、SPIFFE、SLSA）、IEEE S&P / USENIX Security / CCS / NDSS 论文、Linux 内核与 Kubernetes 官方文档，以及各家公开的安全故障复盘，不包含任何特定雇主或私有系统的未公开信息。所有案例小节标题均按统一口径标注来源类型：`【公开事故】`（运营方一手复盘）、`【公开事故·媒体报道】`（媒体或监管/执法文件）、`【厂商公告】`（厂商安全公告或官方工程实践）、`【公开事件·审计报告】`（独立测试/社区缺陷调查）、`【示意】`（按公开机制构造的推演）。
- **聚焦防御工程与系统韧性**：所有机制拆解服务于安全加固、入侵检测、爆炸半径收敛与防控制面自锁，不提供针对真实目标的攻击载荷。
- **算例为理论模型与示意参数**：可由 `tools/arith.py` 复算，正文写明前提条件与失效边界，不替代真实生产流量压测。
- **Runbook 命令上线前需演练**：证书替换、KMS 轮换、SELinux/Seccomp 强制拦截、Kubernetes 准入 `failurePolicy: Fail` 与 WAF 阻断规则一旦配错会直接引发大面积断流，生产变更前请先在灰度环境核验。
- **配图排版引擎未随本仓开源**：渲染好的 SVG 已全部提交在 `book/assets/` 下，克隆即可离线阅读。

## 许可

[MIT](LICENSE)。正文引用的标准文档、论文与公开技术报告，版权归原作者所有。
