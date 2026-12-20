# SRE-Security

我写的一本面向 SRE 的安全与韧性工程电子书，用来把从工程密码学与全网 PKI/TLS、零信任工作负载身份与动态机密、Linux 内核最小特权与 eBPF 入侵检测、Kubernetes 准入防死锁与软件供应链签名、勒索不可变保险库与洁净室恢复，直到 GPU 机密计算、AI Agent 安全沙箱与多 Agent 零信任证据链防欺骗的知识串成一套可排障、可复算、不自锁的工程体系。全书贯穿四个核心维度：信任根与身份、最小权限与隔离、供应链与变更可信、检测响应与防自锁，是十二卷 SRE 工程书系中的安全与韧性卷（全套分工见下文）。每篇末尾附一份可直接照做的加固/排障清单；两篇索引卷分别是 SEC-21（全书清单与安全故障案例库）和 SEC-22（七组基础与勒索韧性扩展公式及标准库复算脚本）。

正文在 [`book/`](book/README.md)，从总览 SEC-00 读起；各篇末尾有上一篇、目录、下一篇的链接。

在线阅读：<https://zyaochen.github.io/sre-security/>，带侧边目录、全文搜索、深浅色切换和公式渲染。它由 `mkdocs.yml` 从 `book/` 生成，推送到 `main` 后自动发布；本地预览：`pip install -r docs-site/requirements.txt && mkdocs serve`。

交互游乐场：<https://zyaochen.github.io/sre-security/playground/>，纯浏览器绘制的手绘风格交互演示，把凭据信息熵与穷举、TLS 握手风暴 CPU、证书轮换窗自动化、OCSP Stapling 源站盾、JWT TTL 安全对负载、KMS 包络加密水位、RBAC 组合爆炸、多 Agent 提示词蠕虫 R0 传播与签名证据链隔离（SEC-24）等八个安全问题做成可拖参数、可回放的实验，另有时间剧场当全书结构总览；附通关徽章与单幅图导出。入口与电子书一致：免装依赖、深浅色初始化、分享链接直达具体实验。

## SRE 系列十二书

本书是十二卷 SRE 工程电子书系列的安全与韧性卷，各卷分工如下：

- [SRE-RunBook](https://zyaochen.github.io/sre-runbook/)（可靠性目标、度量、事故、变更与 Agent 完整链路）
- [SRE-Network](https://zyaochen.github.io/sre-network/)（协议栈、Clos 机房、骨干多活、云原生 eBPF 与万卡 RDMA 网络）
- [SRE-System](https://zyaochen.github.io/sre-system/)（Linux 内核、NUMA/KVM 虚拟化、容器运行时、K8s 混部与 AI 节点系统）
- [SRE-Data](https://zyaochen.github.io/sre-data/)（B+Tree/LSM 引擎、Raft/etcd 共识、数据库多活、缓存/流存储与 AI 数据基础设施）
- **[SRE-Security](https://zyaochen.github.io/sre-security/)**（本仓：PKI/mTLS 证书防雪崩、零信任与 KMS/Vault、内核 eBPF 安全、供应链与 GPU 机密计算）
- [SRE-Observability](https://zyaochen.github.io/sre-observability/)（直方图与 OTel 采集背压、TSDB 高基数治理、列式日志/尾部采样、持续剖析与 FinOps）
- [SRE-Control](https://zyaochen.github.io/sre-control/)（限流、弃载、重试、熔断、自动扩缩、配置推送、渐进发布、功率封顶与全局切流的运行时控制）
- [SRE-Facility](https://zyaochen.github.io/sre-facility/)（供电链、UPS 与柴发、制冷与热余量、物理故障域、硬件故障率与维修完整链路）
- [SRE-AI Infra](https://zyaochen.github.io/sre-ai-infra/)（GPU 算力池化、万卡训练容错与检查点、在线推理显存与投机解码、模型网关与 Agent 运维治理）
- [SRE-Runtime](https://zyaochen.github.io/sre-runtime/)（JVM/Go/Python/Node.js 内存与 GC、进程内并发舱壁、客户端 SDK、消息幂等与在线真实取证）
- [SRE-Platform](https://zyaochen.github.io/sre-platform/)（IaC 状态与漂移、CI/CD 自依赖、GitOps 多集群、压测 FinOps、混沌工程与区域级冷启动）
- [SRE-Edge](https://zyaochen.github.io/sre-edge/)（全球 Anycast/DNS/多 CDN 调度、多级缓存护源、边缘计算与抗 DDoS、移动端弱网/离线韧性与 95 计费 FinOps）

延伸编外体系（4 卷独立手绘插画专著，不写值班 Runbook，与十二卷正传互补互链）：

- [分布式算法演进录](https://zyaochen.github.io/distributed-algorithms/)：1978–2026 分布式共识、复制、事务与形式化验证算法的理论推演、企业魔改与仿真
- [世界级生产事故解剖录](https://zyaochen.github.io/outage-anatomy/)：22 起跨层公开生产大停机的逐分钟全栈解剖、级联分类学与 12 书反查表
- [SRE 架构评审与故障推演](https://zyaochen.github.io/sre-review-drills/)：覆盖全部 12 层的 50 道生产级开放推演题、快速量级估算与三档评估标尺
- [可靠性形式化验证与故障仿真](https://zyaochen.github.io/reliability-verification/)：9 套 CI 实跑 TLA+ 双配置反例与 10 个纯标准库离散事件仿真相变实验
- [生产故障现场取证与排障实录](https://zyaochen.github.io/sre-debugging-labs/)：18 起六大故障域现场破案实录、干扰假线索证伪与确定性取证引擎 `tools/forensics.py`

## 目录结构

| 路径 | 内容 |
|---|---|
| `book/README.md` | SEC-00 总览：全书五层四维地图、24 篇清单（22 篇正文 + 2 篇索引）、按线上安全与可用性症状跳读路径 |
| `book/NN-slug.md` | 第 NN 篇正文，文件名编号与标题里的 `SEC-NN` 一致 |
| `book/assets/NN-slug/fig-KK.svg` | 配图 SVG（共 217 张），提交在仓库中，直接可用 |
| `figures/NN-slug/KK.json` | 配图 spec：只写一句判断标题、要素、数字与来源，几何版式由排版引擎生成 |
| `book.json` | 篇号前缀、阶段名与校验机制阈值，由 `tools/check_book.py` 读取；检查脚本、配图构建、站点钩子和 CI 与我的其他书稿仓库共用同一份 |
| `tools/check_book.py` | 全书校验检查：标题格式、内联引用与参考文献一一对应、配图标题对账、Runbook 清单、篇幅与禁用词 |
| `tools/build_figures.py` | 从 spec 生成 SVG；`--check` 校验已提交的 SVG 是否与 spec 一致 |
| `tools/arith.py` | 复算书里的安全工程算术（22 个子命令，覆盖生日碰撞与后量子握手、TLS/OCSP/KMS 轮换、JWT/SPIFFE/Vault 租约、贝叶斯误报与 eBPF 预算、准入可用性与修复窗口、WAF ReDoS 与令牌桶、GPU TEE 与多租户配额，以及 SEC-23 的 WORM 留存与洁净室二分 RTO），仅依赖 Python 标准库 |
| `calc/NN.py` | 22 篇正文逐章独立算例脚本（`calc/01.py`–`calc/20.py`、`calc/23.py` 与 `calc/24.py`，每篇覆盖 4–5 个正文定量模型），纯 Python 标准库，支持无参报告、`--selftest` 严格断言与 `--json` 输出 |
| `mkdocs.yml`、`docs-site/` | 在线阅读站配置、构建钩子与锁定依赖，与我的其他书稿仓库共用 |

## 怎么检查

```bash
python3 -m unittest discover -s tools         # check_book 与 arith 单测
python3 -m unittest discover -s docs-site     # MkDocs 构建钩子单测
python3 tools/check_book.py --all             # 全部 25 份 Markdown 校验检查
python3 tools/arith.py birthday 96 4294967296 # 复算示例：96 位 AES-GCM Nonce 在 2^32 次加密下的碰撞概率
for f in calc/[0-9][0-9].py; do python3 "$f" --selftest; done # 全量 22 篇逐章算例脚本断言复验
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
