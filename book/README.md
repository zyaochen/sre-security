# SEC-00｜索引｜SRE-Security：地图、篇目与阅读路径

> 🎯 **这本书解决什么问题**：SRE 面对的安全与可用性拉锯横跨五个世代——底层密码原语的 Nonce 复用、OCSP 吊销雪崩、全网证书过期与 KMS 冷启动限流自锁，身份层的 JWKS 缓存击穿、长周期静态密钥泄漏与 Vault 封存租约风暴，单机 Linux 内核的 User Namespace 提权、Seccomp 误杀与 eBPF 入侵检测性能失控，云原生集群里一行 `failurePolicy: Fail` 准入 Webhook 锁死整个 API Server、开源依赖投毒与边缘 WAF 正则回溯（ReDoS）打满全球 CPU，直到 AI 基础设施里的 GPU 机密计算带宽折损、Pickle 恶意权重加载、间接提示词注入与多租户长上下文刷爆。本书把这五层防线串成一套既防失守、更防安全控制面反噬生产可用性的 SRE 工程体系，每篇配齐底层机制、定量算例、故障复盘和一份可直接照做的加固排障清单。
>
> 使用方式：想系统建立安全与韧性基础设施，从 SEC-01（01–05 密码与证书层）按顺序读；带着线上告警、合规整改或架构评审问题来的，直接按下面的症状路径跳读，或先翻 SEC-21（安全与韧性 Runbook 总表与安全故障案例库）和 SEC-22（七组安全工程算术公式与复算脚本）。文中公开数据核对于 2026 年 12 月。

## 一句话主张

从密码学原语与全网 PKI 证书，到零信任工作负载身份、Linux 内核 eBPF 防线、Kubernetes 准入与软件供应链，再到 GPU 机密计算与 AI Agent 沙箱，安全基础设施换了五轮，SRE 始终死守四个安全与韧性维度：锚信任根与身份（谁在发起调用、信任根落哪、凭据过期或泄露怎样不波及全局）、锁最小权限与隔离（单进程或单容器失守后爆炸半径封在哪道内核或硬件边界内）、验供应链与变更可信（制品、镜像与安全规则怎样签名验真且灰度放行不误杀）、保检测响应与防自锁（入侵几秒检出，轮换、封禁与准入故障时怎样防止安全控制面反噬生产可用性）。

![安全基础设施换了五轮，SRE 始终死守四个安全与韧性维度](assets/00-overview/fig-01.svg)

| 维度 | 回答的核心问题 | 典型指标与工具 | 首次重点展开 |
|---|---|---|---|
| 信任根与身份 | 调用方是谁、信任链锚在哪颗离线根或硬件模块、短周期证书与令牌怎样轮换且不断流 | Nonce 碰撞界 $`2^{32}`$、0-RTT 重放窗口、OCSP Stapling 命中率、ACME 续期水线、JWKS 缓存、SPIFFE SVID TTL | SEC-01、SEC-03、SEC-04、SEC-06、SEC-07 |
| 最小权限与隔离 | 进程、容器、租户或 AI 工具失守后，内核、策略引擎与硬件 TEE 把爆炸半径封死在哪一层 | Linux Capabilities、`no_new_privs`、SELinux/Seccomp/Landlock、OPA P99 延迟、TDX/SEV-SNP/GPU TEE、微虚机出口白名单 | SEC-08、SEC-10、SEC-11、SEC-18、SEC-20 |
| 供应链与变更可信 | 源码、构建制品、容器镜像、模型权重与边缘 WAF 规则怎样验签防毒且灰度放行不误杀 | SLSA 构建等级、Sigstore 透明日志、SBOM 覆盖率、`safetensors` 校验、CEL 准入耗时、WAF 线性自动机 | SEC-15、SEC-16、SEC-17、SEC-19 |
| 检测响应与防自锁 | 入侵几秒内被内核或不可篡改审计捕获、误报如何收敛，吊销、封存与准入异常时怎样防自锁 | LSM-BPF 钩子耗时、贝叶斯告警精确率（PPV）、Vault 租约 QPS、WORM 留存容量、Webhook 超时熔断余量 | SEC-05、SEC-09、SEC-12、SEC-13、SEC-15 |

## 篇目

全书共 24 篇（22 篇正文分密码与证书 01–05 共 5 篇、身份与机密 06–09 共 4 篇、主机与内核 10–13 共 4 篇、云原生与供应链 14–17 与 23 共 5 篇、AI 安全与韧性 18–20 与 24 共 4 篇五层，外加 SEC-21、SEC-22 两篇索引卷），合计约 83 万字符、217 张配图（含总览 2 张、SEC-01–23 各 9 张与 SEC-24 8 张）。每篇末尾附一份可检验的 Runbook 清单，24 篇共 288 项检查（其中正文 22 篇为 264 项），SEC-21 按应急响应与加固验收顺序重排并汇总了 22 起安全与控制面故障案例；SEC-22 收录核心安全工程公式与勒索韧性扩展模型，配套标准库脚本 `tools/arith.py`（22 个子命令）与 `calc/01.py`–`calc/20.py`、`calc/23.py`、`calc/24.py` 可逐条复算。

| # | 层 | 篇目 | 图 | 字符 |
|---|---|---|---|---|
| 01 | 密码与证书 | [工程密码学基础设施：AEAD 对称加密、非对称签名、熵池枯竭、Nonce 复用与后量子混合协商](./01-crypto-primitives-pitfalls.md) | 9 | 3.4 万 |
| 02 | 密码与证书 | [TLS 1.3 与双向 mTLS 工程：握手时延与 CPU 开销、Session Ticket 轮换、0-RTT 重放与密码套件治理](./02-tls-mtls-handshake.md) | 9 | 3.1 万 |
| 03 | 密码与证书 | [内部 PKI 与吊销雪崩：根与中间 CA 离线分层、证书透明度、CRL 膨胀与 OCSP 软硬失败风暴](./03-pki-ca-revocation.md) | 9 | 3.3 万 |
| 04 | 密码与证书 | [全自动证书生命周期：ACME/cert-manager 续期水线、双证书平滑轮换、时钟偏置与过期事故复盘](./04-cert-rotation-outages.md) | 9 | 3.2 万 |
| 05 | 密码与证书 | [硬件安全模块与信封加密：HSM/KMS 密钥分层、DEK/KEK 轮换算术、解密限流与冷启动自锁防护](./05-kms-hsm-envelope.md) | 9 | 3.0 万 |
| 06 | 身份与机密 | [认证协议与令牌风控：OAuth 2.1/OIDC、JWT 无状态吊销悖论、JWKS 缓存击穿与 FIDO2 硬件鉴权](./06-authn-oidc-token.md) | 9 | 3.4 万 |
| 07 | 身份与机密 | [零信任网络与工作负载身份：BeyondCorp 去边界架构、SPIFFE/SPIRE 短周期签发与跨集群身份联邦](./07-spiffe-zero-trust.md) | 9 | 3.3 万 |
| 08 | 身份与机密 | [细粒度授权与策略引擎：RBAC/ABAC/Zanzibar 关系模型、云 IAM 提权路径收敛与 OPA 评估延迟治理](./08-iam-rbac-policy.md) | 9 | 3.4 万 |
| 09 | 身份与机密 | [动态凭据与机密管理高可用：静态密钥清零、Vault Raft 封存解封、租约续期风暴与泄露秒级轮换](./09-secrets-vault-ha.md) | 9 | 3.4 万 |
| 10 | 主机与内核 | [Linux 权限模型与最小特权：User Namespace 映射、SUID 提权面、Capabilities 拆解与 no_new_privs](./10-linux-dac-capabilities.md) | 9 | 3.1 万 |
| 11 | 主机与内核 | [强制访问控制与系统调用过滤：SELinux/AppArmor 标签隔离、Seccomp-BPF 白名单与 Landlock 沙箱](./11-lsm-selinux-seccomp.md) | 9 | 3.2 万 |
| 12 | 主机与内核 | [eBPF 运行时入侵检测与阻断：kprobe TOCTOU 绕过、LSM-BPF 同步拦截、Tetragon/Falco 性能预算与降噪](./12-ebpf-runtime-detection.md) | 9 | 3.4 万 |
| 13 | 主机与内核 | [生产运维访问与不可篡改审计：SSH CA 短期证书、JIT 临时提权、会话录屏与 WORM 审计防擦除](./13-bastion-ssh-audit.md) | 9 | 3.4 万 |
| 14 | 云原生与供应链 | [Kubernetes 控制面安全加固：API Server 认证鉴权链、etcd 静态加密、Pod 安全标准与元数据 SSRF 封堵](./14-k8s-controlplane-security.md) | 9 | 3.1 万 |
| 15 | 云原生与供应链 | [准入控制保护机制与防死锁设计：CEL 原生准入、Kyverno/Gatekeeper failurePolicy 抉择与集群自锁复盘](./15-admission-webhook-resilience.md) | 9 | 3.4 万 |
| 16 | 云原生与供应链 | [软件供应链安全：依赖投毒路径、SLSA 构建等级、SBOM 漏洞定界、Sigstore 无密钥签名与部署验签](./16-supply-chain-slsa-sigstore.md) | 9 | 3.3 万 |
| 17 | 云原生与供应链 | [应用边界防护与规则安全变更：WAF 正则回溯（ReDoS）打满 CPU、令牌桶限流、机器人对抗与规则灰度熔断](./17-waf-bot-edge-guardrails.md) | 9 | 3.3 万 |
| 23 | 云原生与供应链 | [破坏性攻击与合规韧性：勒索不可变保险库、洁净室恢复与数据主权治理](./23-cyber-resilience-clean-room-compliance.md) | 9 | 3.8 万 |
| 18 | AI 安全与韧性 | [机密计算与可信执行环境：Intel TDX / AMD SEV-SNP 内存加密、远程证明与 NVIDIA GPU TEE 性能边界](./18-confidential-computing-gpu.md) | 9 | 3.0 万 |
| 19 | AI 安全与韧性 | [模型供应链与权重防泄漏：Pickle 反序列化远程执行、safetensors 校验、训练网隔离与权重加密加载](./19-model-supply-weight-security.md) | 9 | 3.4 万 |
| 20 | AI 安全与韧性 | [AI 推理网关与 Agent 执行保护机制：间接提示词注入、工具最小权限、微虚机出口白名单与多租户防刷爆](./20-agent-sandbox-llm-guardrails.md) | 9 | 3.4 万 |
| 24 | AI 安全与韧性 | [多 Agent 零信任证据链与抗欺骗：遥测签名凭证、跨 Agent 污点传播隔离与拜占庭降权](./24-multi-agent-zero-trust-provenance.md) | 8 | 4.3 万 |
| 21 | 索引 | [安全与韧性 Runbook 总表与安全故障案例库](./21-security-runbook-index.md) | 9 | 4.3 万 |
| 22 | 索引 | [安全工程算术速查：七组公式、适用条件与复算脚本](./22-security-arithmetic.md) | 9 | 4.2 万 |

## 阅读路径

![按线上安全与可用性症状五分钟定位到对应篇目与清单](assets/00-overview/fig-02.svg)

| 你手上的问题 | 先读 | 再读 |
|---|---|---|
| 接入网关 TLS 握手 CPU 上升、想开 0-RTT 或评估后量子混合密钥（X25519+ML-KEM）分片开销 | SEC-01、SEC-02 | SEC-22 第 1–2 章 |
| 证书突然过期引发全站断流、OCSP 查询超时拖垮客户端，或要搭内部离线根与中间 CA | SEC-03、SEC-04 | SEC-07、SEC-21 |
| 大规模滚动重启时触碰云 KMS 限流导致服务集体起不来，或准备设计 DEK/KEK 信封加密 | SEC-05 | SEC-09、SEC-14 |
| JWT 令牌泄漏无法立刻吊销、未知 `kid` 压垮 IdP JWKS 接口，或在落地 SPIFFE/SPIRE 零信任 | SEC-06、SEC-07 | SEC-08、SEC-22 第 3 章 |
| 云 IAM 角色权限膨胀难收敛、OPA Sidecar 拖慢接口 P99，或 Vault 动态数据库租约引发锁表风暴 | SEC-08、SEC-09 | SEC-14、SEC-21 |
| 容器需要摘除 `CAP_SYS_ADMIN`、排查 User Namespace 内核提权面，或上线 Seccomp/SELinux 怕误杀 | SEC-10、SEC-11 | SEC-12、SEC-20 |
| 部署 Falco/Tetragon 后节点 CPU 超标、告警海量误报看不过来，或要改造 SSH CA 堡垒机与 WORM 审计 | SEC-12、SEC-13 | SEC-22 第 4 章 |
| Kubernetes 准入 Webhook 超时把整个集群锁死、etcd 密钥明文裸奔，或要防云元数据 169.254.169.254 SSRF | SEC-14、SEC-15 | SEC-16、SEC-21 |
| 开源依赖或 CI 构建链遭遇投毒告警、要落地 SLSA + Sigstore 验签，或一条 WAF 正则把边缘代理 CPU 打到 100% | SEC-16、SEC-17 | SEC-15、SEC-22 第 5–6 章 |
| 评估勒索加密与域控/KMS 失陷下的 WORM 不可变保险库留存、洁净室二分法 RTO，或破解不可变备份与 GDPR 删除权及数据主权冲突 | SEC-23 | SEC-05、SEC-13、SEC-22 第 8 章 |
| 评估 H100/B200 GPU TEE 机密计算损耗、排查恶意 Pickle 模型文件，或给代码执行 Agent 加沙箱与多租户配额保护机制 | SEC-18、SEC-19、SEC-20 | SEC-22 第 7 章 |
| 排查多 Agent 运维网跨节点提示词蠕虫、遥测造假、多跳污点穿透与拜占庭休眠刷分，落地 TAP 签名凭证、IFC 洁净室与反射 SPRT 自动隔离 | SEC-24 | SEC-20、SEC-07、SEC-08、SEC-12 |
| 值班遇到疑似入侵、凭据外泄或安全组件引发生产雪崩，需要在五分钟内止血并保全证据链 | SEC-21 | 对应篇目的最后一章 |

## 与我其他系列的分工

十二本 SRE 系列加上底层 GPU/推理仓库按职责正交切分，互不重复造轮子：

| 系列 | 在这里（`SRE-Security`） | 在别处 |
|---|---|---|
| SRE 系列总览 | 本书（<https://zyaochen.github.io/sre-security/>）负责密码信任根、零信任身份、内核最小权限、供应链验签、入侵检测与安全控制面防自锁 | 与下列十一本兄弟书共同构成完整的 SRE 工程知识网 |
| [SRE-RunBook](https://zyaochen.github.io/sre-runbook/) | 只落到证书轮换校验机制、准入熔断、应急吊销与安全事件止血控制环 | SLO 错误预算、On-call 值班、无责复盘、通用变更制度与跨地域容灾演练 |
| [SRE-Network](https://zyaochen.github.io/sre-network/) | 专讲 TLS/mTLS 密码学开销、SPIFFE 东西向认证、L7 WAF ReDoS 与出口白名单 | L2–L4 协议栈、Clos/BGP 路由、跨洋骨干、CNI 转发、L3/L4 SYN Proxy 与万卡 RDMA 网络 |
| [SRE-System](https://zyaochen.github.io/sre-system/) | 专攻 UserNS/Capabilities 提权面、LSM/Seccomp 策略、LSM-BPF 阻断与 CPU/GPU TEE 证明 | CPU 调度、虚拟内存回收、VFS/NVMe I/O、NUMA/KVM 双层页表与通用微虚机运行时性能 |
| [SRE-Data](https://zyaochen.github.io/sre-data/) | 只讲信封加密 DEK/KEK、Vault Raft 封存解封、动态数据库租约 DDL 风暴与 WORM 防擦除 | B-Tree/LSM 存储引擎、事务隔离级别、共识复制、缓存/消息队列高可用与备份恢复演练 |
| [SRE-Observability](https://zyaochen.github.io/sre-observability/) | 专讲安全告警贝叶斯基率谬误、入侵遥测降噪与不可篡改取证审计链 | 指标高基数治理、结构化日志存储、分布式追踪采样、eBPF 持续性能剖析与通用告警路由 |
| [SRE-Control](https://zyaochen.github.io/sre-control/) | SEC-15、SEC-17 只讲准入 Webhook 与 WAF 规则自身的变更保护机制和防自锁 | 限流、弃载、重试、熔断、自动扩缩、配置推送、渐进发布、功率封顶与全局切流的运行时控制 |
| [SRE-Facility](https://zyaochen.github.io/sre-facility/) | SEC-10、SEC-13 只讲主机最小权限与生产运维访问审计 | 供电链、UPS 与柴发、制冷与热余量、物理故障域、硬件故障率与维修完整链路 |
| [SRE-AI Infra](https://zyaochen.github.io/sre-ai-infra/) | SEC-18–20 聚焦 GPU TEE、模型供应链验签与 Agent 安全隔离边界 | GPU 池化调度、万卡训练容错、在线推理显存、模型网关与 AI 单位经济学 |
| [SRE-Runtime](https://zyaochen.github.io/sre-runtime/) | SEC-17 只讲边缘 WAF 正则保护机制与传递依赖供应链签名 | 应用进程内内存/GC、并发舱壁、客户端 SDK、消息幂等与单进程取证 |
| [SRE-Platform](https://zyaochen.github.io/sre-platform/) | SEC-14–16 聚焦密钥加密、准入 Webhook 与制品验签 | IaC 状态与漂移、CI/CD 自依赖、GitOps 多集群、压测 FinOps 与区域级冷启动 |
| [SRE-Edge](https://zyaochen.github.io/sre-edge/) | SEC-04、SEC-12 讲证书信任根与内核隔离基础设施 | 全球 Anycast/多 CDN 调度、边缘 WAF/线速抗 DDoS、Cache Key 防毒化与端侧长尾安全韧性 |
| [从 0 开始 GPU 优化](https://zyaochen.github.io/zero-to-gpu/)、[从 0 开始 vLLM](https://zyaochen.github.io/zero-to-vllm/) | SEC-18 至 SEC-20 专讲 GPU TEE 硬件边界、权重防毒防泄、提示词注入与多租户防刷爆 | CUDA 核函数、Tensor Core、NCCL 通信原语与 vLLM PagedAttention 调度器实现 |
| [SRE 编外体系五卷](https://zyaochen.github.io/#sre-ext) | 本书聚焦密码信任根、零信任身份、供应链与安全控制面防自锁的线上 Runbook | [分布式算法演进录](https://zyaochen.github.io/distributed-algorithms/)、[世界级生产事故解剖录](https://zyaochen.github.io/outage-anatomy/)、[SRE 架构评审与故障推演](https://zyaochen.github.io/sre-review-drills/)、[可靠性形式化验证与故障仿真](https://zyaochen.github.io/reliability-verification/)、[生产故障现场取证与排障实录](https://zyaochen.github.io/sre-debugging-labs/) |

## 限制

- **事实与数字全部来自公开资料**：密码学与安全规范（NIST FIPS / SP 800、IETF RFC、W3C WebAuthn、SPIFFE、SLSA）、IEEE S&P / USENIX Security / CCS / NDSS 论文、Linux 内核与 Kubernetes 官方文档，以及公开发布的安全事故复盘；每处事实带内联引用，可直接核查。各篇案例章节多数按公开文档描述的机制构造，场景与数字为示意，章首注明哪些是公开事故。
- **严守防御与韧性边界**：本书聚焦架构防线、最小权限收敛、检测定界与防止安全机制引发生产故障，不提供针对真实系统的渗透利用载荷。
- **算例是理论模型与示意参数**：可由仓库内的 `tools/arith.py` 逐条复算，正文写明适用前提与失效边界，不替代目标软硬件环境上的真实压测。
- **加固与阻断命令上线前需先开审计模式灰度**：涉及证书吊销、KMS 密钥禁用、PAM/SSH 策略、SELinux `Enforcing`、Seccomp 拦截、Kubernetes `ValidatingAdmissionPolicy` / Webhook `Fail` 模式与 WAF 阻断规则的写操作，请务必先在测试与 Audit/Dry-Run 模式下验证无误杀后再切强制阻断。
