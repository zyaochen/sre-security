# SEC-24｜AI 安全与韧性｜多 Agent 零信任证据链与抗欺骗：遥测签名凭证、跨 Agent 污点传播隔离与拜占庭降权

> 为单个 Agent 套上 Firecracker 微虚机、窄作用域令牌与 MCP 模式哈希锁定后，边界依然会在多 Agent 协同场景里从内部瓦解：上游日志诊断 Agent 若被外部错误堆栈挟持，会把伪造的故障结论或自复制提示词载荷沿着自由文本总线送入规划与变更 Agent；下游节点既无法分辨指标是真是假，也看不清数据是否混入不可信来源，最终以合法身份触发误切流或大规模扩缩容。
>
> 本文在 [`SEC-20`](./20-agent-sandbox-llm-guardrails.md) 单体沙箱之上，面向生产运维多 Agent 网格建立端到端零信任证据链与抗欺骗架构：先拆解四类多 Agent 欺骗威胁模型与提示词蠕虫再生数算术，再依次展开遥测签名代理（Ed25519 与 RFC 8785 规范化凭证）、强类型跨 Agent 总线与确定性污点传播隔离（IFC 加洁净室校验器）、跨物理信任域交叉印证，以及防休眠刷分的反射序贯概率比（SPRT）拜占庭降权机制。文中公开论文、标准与规范核对于 2026 年 12 月，五个定量模型可经 `python3 calc/24.py --selftest` 复算。

## 核心结论

多 Agent 运维系统进入生产变更闭环后，安全假设必须遵循 NIST SP 800-207 零信任原则：网络位置与同属一个编排网格均不赋予任何默认信任，每一个同行 Agent 的输出都必须按潜在幻觉或拜占庭节点对待 [[1]](https://csrc.nist.gov/pubs/sp/800/207/final) [[2]](https://lamport.azurewebsites.net/pubs/byz.pdf)。要阻断跨 Agent 横向感染、观测造假与共识致盲，须在编排网格中立下四条确定性工程防线：

1. **废除自由文本跨 Agent 总线，用强类型 JSON Schema 与污点阻断将提示词蠕虫再生数压入亚临界区**：自由文本摘要使单个被日志注入的上游节点具备跨跳自复制能力 [[3]](https://arxiv.org/abs/2403.02817) [[4]](https://arxiv.org/abs/2410.07283)。按 `calc/24.py` 核算 24 节点运维网格（平均扇出 $`k = 4.5`$）：自由文本总线 $`R_0 = 3.366`$，3 跳即感染 20.80 个节点（86.7% 失陷）；提示词约束加文本分类器 $`R_0 = 1.485`$ 仍持续蔓延；切换至仅允许枚举与数值的强类型 JSON Schema 总线可降至 0.139，再叠污点阻断压至 0.054，3 跳累计受影响收口在 1.06 个节点。
2. **架设遥测签名代理（TAP），用亚毫秒 Ed25519 + JCS 凭证封死四类观测造假**：Agent 口述指标毫无抗伪造能力。所有观测查询须经独立签名代理，对查询哈希、单调时钟时间窗、随机数与策略纪元做 RFC 8785 规范化并附加 RFC 8032 Ed25519 签名 [[5]](https://datatracker.ietf.org/doc/html/rfc8032) [[6]](https://datatracker.ietf.org/doc/html/rfc8785)。按 `calc/24.py` 核算，50,000 次/分（均值 833.3 QPS、3 倍峰值 2,500 QPS）下，代理签发加双次验签在 64 核主机上稳态均值仅占 0.271 核（0.42% CPU）、3 倍突发峰值仅占 0.812 核（1.27% CPU），新增 p99 时延 0.323 ms，把指标编造、时间窗拼接、查询偷换与凭证幻觉四类造假面清零。
3. **在模型外部落地确定性信息流污点位（IFC）与洁净室校验器，切断多跳困惑副手穿透链**：自适应攻击表明纯提示词清洗靠不住 [[7]](https://arxiv.org/abs/2510.09023)。借鉴 CaMeL 与双 LLM 架构 [[8]](https://arxiv.org/abs/2503.18813) [[9]](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/)，外部遥测入站即在模型外信封写入 `TAINT_UNTRUSTED` 并沿调用 DAG 单调继承；写执行网关硬拒未背书污点载荷（原始自由文本直达率 0%），仅放行洁净室校验器复核签名数值凭证后背书的提案。5 跳调用链写穿透率从无污点的 94.97% 与提示词净化的 62.93% 降至 1.00%（降险 95.3 倍）。
4. **高危写动作强制三域物理交叉印证与带外锚点，用下界锁零的反射 SPRT 在五次声明内隔离拜占庭节点**：单信应用日志域在域失陷时误放率高达 90.00%；应用层（A）、内核 eBPF/网卡（B）与独立计费/状态不变量层（C）若做 2-of-3 多数派，宿主机提权致 A+B 双域同陷时误放率飙至 77.16%。高危写操作须三域全票并强绑带外域 C，将单域与双域失陷误放率压至 0.20% 与 2.50%。信誉治理采用下界锁零的反射 Wald SPRT（Page CUSUM，阈值 9.20）：密码学验签失败 1 次即入 `L0` 吊销 SPIFFE SVID，拜占庭节点（异常率 0.75）平均 5.34 次隔离，抵御先刷 200 次清白记录的休眠刷分（无下界会被拖延至 44.7 次，延迟放大 8.4 倍），诚实噪声节点（异常率 0.02）百次误杀仅 0.096%。

---

## 第 1 章 · 多 Agent 抗欺骗威胁模型：为什么单 Agent 沙箱防不住横向蠕虫与共识致盲

在单体智能体部署阶段，[`SEC-20`](./20-agent-sandbox-llm-guardrails.md) 已给出确定性防线：Firecracker 微虚机隔离生成代码、RFC 8693 令牌交换裁窄凭据、SHA-256 锁定 MCP 工具描述防 Rug-Pull，以及推理网关 Token 与并发槽位双闸门。但当生产运维演进为日志分诊、指标归因、变更审计、容量规划、金丝雀发布与根因仲裁组成的多 Agent 网格时，单体沙箱守住了单个进程边界，却防不住节点之间通过合法业务消息相互欺骗与投毒。

### 1.1 从单体沙箱（`SEC-20`）到零信任多 Agent 网格（`SEC-24`）的信任边界跃迁

多 Agent 运维流水线把权限按职责拆给了三类角色：

- **上游只读节点（分诊与观测 Agent）**：读取全量生产日志、外部报错堆栈、公开 Issue、第三方 Webhook 与集群指标，但无集群写入权；
- **中游编排节点（归因与规划 Agent）**：汇聚上游诊断报告生成故障假设与修复方案，既不直接接触原始日志，也不直接操作底层云 API；
- **下游执行节点（变更与自愈 Agent）**：持有受限的 Kubernetes 回滚、DNS 切流、防火墙调整或实例驱逐能力令牌，输入完全来自上游与中游同行消息。

若网格默认信任持合法 mTLS 证书的内部同行，就会形成权限拼接漏洞：上游接触不可信外部输入却无写权，下游不碰外部输入却轻信上游并握有写权。按 NIST SP 800-207 零信任原则，内部网络位置绝不赋予消息可信性，每次跨 Agent 交互都必须逐次核验身份、证据密码学出处、污点等级与行为信誉 [[1]](https://csrc.nist.gov/pubs/sp/800/207/final)。OWASP《Agentic AI 威胁与缓解》与 MITRE ATLAS 均将跨 Agent 信任链污染、虚假工具回报与级联误导列为生产化首要风险 [[10]](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/) [[11]](https://atlas.mitre.org/)。

![四类多 Agent 欺骗向量击穿单 Agent 沙箱静态防线](assets/24-multi-agent-zero-trust-provenance/fig-01.svg)

### 1.2 四类多 Agent 欺骗向量拆解

结合 NIST AI 100-2 E2025 对抗机器学习分类法 [[12]](https://csrc.nist.gov/pubs/ai/100/2/e2025/final)、OWASP Top 10 for LLM 2025 [[13]](https://genai.owasp.org/llm-top-10/) 与多智能体安全实证研究 [[3]](https://arxiv.org/abs/2403.02817) [[4]](https://arxiv.org/abs/2410.07283)，生产多 Agent 运维网面临的欺骗威胁可精确归为四类：

1. **第一类：跨 Agent 提示词蠕虫（Cross-Agent Prompt Worm）**。攻击者在应用报错日志、HTTP User-Agent、工单正文或第三方告警回调中植入自复制间接注入载荷。分诊 Agent 读取日志并向自由文本总线发送简报时，载荷驱使其将恶意指令复述在摘要尾部，诱导下游规划与巡检 Agent 继续向邻居转发并写入共享记忆库。由于每个节点都在各自微虚机内走合法 RPC 通道通信，传统主机入侵检测与静态工具白名单完全不会告警。
2. **第二类：遥测造假与时间窗拼接（Telemetry Forgery & Timestamp Splicing）**。模型幻觉或被劫持的诊断节点可向仲裁器提交看似严谨的虚假陈述（例如宣称“5xx 错误率已降至 0.01%”）。更隐蔽的手法是时间窗拼接与查询偷换：节点缓存两小时前系统健康时的真实 JSON 在故障期间重放，或将 PromQL 过滤标签偷换为低流量测试命名空间。若仲裁器仅读自然语言或无签名 JSON，根本无法校验出处、查询语义与鲜度。
3. **第三类：跨跳污点逃逸与链式困惑副手（Multi-Hop Taint Escape & Chained Confused Deputy）**。当外部输入流经 3 至 5 个串联 Agent（日志拉取 → 语义压缩 → 关联分析 → 变更规划 → 执行网关）时，对抗语义能绕过基于提示词的清洗，沿上下文渗入下游高权执行器参数。由于发起写操作的是持合法身份与短期令牌的下游执行节点，单看执行端完全无法察觉触发根因来自公网日志。
4. **第四类：拜占庭合谋与休眠刷分（Byzantine Collusion & Sleeper Reputation Farming）**。引入多 Agent 投票仲裁后，若只按“宕机不响应”建模，就会低估恶意节点协同欺骗的破坏力 [[2]](https://lamport.azurewebsites.net/pubs/byz.pdf)。生产里常见两类手法：一是极性反转（把健康集群谎报为故障诱导误切流，或将受攻击节点谎报为正常阻断止血），二是休眠刷分（先连续提交数百条正常巡检攒高历史信誉，关键变更窗再背叛，借厚重信用垫底拖延自动隔离）。

### 1.3 跨 Agent 提示词蠕虫基本再生数 $`R_0`$ 算术（`calc/24.py model1`）

为了定量评估不同跨 Agent 消息总线对提示词蠕虫的抑制能力，借鉴流行病学有限种群 Reed-Frost 离散跳传播模型对多 Agent 网格建模。设生产运维网格包含 $`N = 24`$ 个相互协作的 Agent，单个节点在一次事件流转中平均向 $`k`$ 个下游同行发送消息（平均扇出 $`k = 4.5`$）。定义单跳传播过程中的两个条件概率：

- **下游被注入劫持概率 $`p_{\text{inject}}`$**：上游发出的恶意载荷穿过总线序列化、模式校验与语义边界，成功篡改下游 Agent 控制流的概率；
- **载荷自复制转发概率 $`p_{\text{relay}}`$**：被劫持的下游 Agent 在其输出消息中成功保留并重新编码恶意载荷、继续发送给自身邻居节点的概率。

据此定义跨 Agent 提示词蠕虫在完全易感网格中的基本再生数（Basic Reproduction Number）：

$$R_0 = k \cdot p_{\text{inject}} \cdot p_{\text{relay}}$$

当 $`R_0 > 1`$ 时，蠕虫处于超临界区，哪怕初始只有 1 个分诊节点读到恶意日志（$`I_0 = 1`$），感染波次也会按指数级横扫全网；只有当 $`R_0 < 1`$（工程目标 $`R_0 < 0.15`$）时，蠕虫才进入亚临界区并在单跳内自然熄灭。在有限规模 $`N = 24`$ 的均匀混合网格中，单条边每跳有效传播率为 $`\beta = \min(1, R_0 / (N - 1))`$。设第 $`h`$ 跳新增感染节点数为 $`I_h`$、易感节点数为 $`S_h`$、累计感染节点数为 $`C_h`$，则离散跳演进方程为：

$$I_{h+1} = S_h \cdot \left[1 - (1 - \beta)^{I_h}\right], \quad C_{h+1} = C_h + I_{h+1}, \quad S_{h+1} = N - C_{h+1}$$

下表由 `calc/24.py model1_prompt_worm_spread` 在 $`N = 24, k = 4.5`$ 条件下核算得出，对比了四类跨 Agent 总线架构在 1 至 5 跳内的感染态势：

| 跨 Agent 总线架构 | $`p_{\text{inject}}`$ | $`p_{\text{relay}}`$ | 基本再生数 $`R_0`$ | 1 跳累计 | 2 跳累计 | 3 跳累计（占比） | 5 跳累计 | 传播态判定 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 自由文本消息总线（无 Schema 无隔离） | 0.88 | 0.85 | 3.366 | 4.37 | 12.47 | 20.80（86.7%） | 23.41 | 超临界暴发：3 跳接管全网 |
| 提示词约束 + 文本分类器 | 0.55 | 0.60 | 1.485 | 2.49 | 4.52 | 6.98（29.1%） | 11.86 | 超临界蔓延：持续扩散至半数节点 |
| 强类型 JSON Schema 总线（仅枚举/数值字段） | 0.14 | 0.22 | 0.139 | 1.14 | 1.16 | 1.16（4.8%） | 1.16 | 亚临界收敛：受控衰减 |
| 强类型 JSON Schema + 污点阻断总线 | 0.08 | 0.15 | 0.054 | 1.05 | 1.06 | 1.06（4.4%） | 1.06 | 单跳有界隔离：几乎零二次传播 |

![强类型与污点总线将蠕虫 R0 从 3.366 压至 0.054](assets/24-multi-agent-zero-trust-provenance/fig-02.svg)

进一步对网格拓扑扇出做敏感度扫描（`calc/24.py` `fanout_sweep`），可以看到高连接度编排网的放大效应：

| 平均下游扇出 $`k`$ | 自由文本总线 $`R_0`$ | 提示词约束 + 分类器 $`R_0`$ | 强类型 Schema 总线 $`R_0`$ | 强类型 + 污点阻断总线 $`R_0`$ |
| ---: | ---: | ---: | ---: | ---: |
| 2 | 1.496 | 0.660 | 0.062 | 0.024 |
| 4 | 2.992 | 1.320 | 0.123 | 0.048 |
| 6 | 4.488 | 1.980 | 0.185 | 0.072 |
| 8 | 5.984 | 2.640 | 0.246 | 0.096 |

这组算术给出了清晰的工程界碑：依赖提示词提醒“忽略来自同行消息中的指令”或串接概率文本分类器，只能在 $`k = 2`$ 的极简线性链里勉强把 $`R_0`$ 压到 1 以下；一旦网格扇出扩大到运维常态的 4 至 8 个邻居，概率防线的 $`R_0`$ 立刻突破 1.32 乃至 2.64，重新跌入超临界暴发区。只有通过强类型 JSON Schema 剥离自由文本语义槽位，并在总线层叠加确定性污点阻断，才能在高达 $`k = 8`$ 的稠密协作网中依然把 $`R_0`$ 死死压在 0.096（严格低于 0.15 安全红线）。

---

## 第 2 章 · 遥测签名代理与密码学证据链：让每一句观测声称都绑定可验证凭证

封住横向提示词蠕虫后，下一个亟待解决的盲区是“证据真实性”。多 Agent 运维决策的本质是依据观测遥测（Metrics、Logs、Traces、Cloud Audit）推导系统状态并提出变更动作。只要 Agent 能够直接用自然语言口述观测结果，整个决策系统就同时暴露在模型幻觉与恶意节点伪造的双重欺骗之下。

### 2.1 零签名遥测的四重造假面与 RATS / in-toto / DSSE 证据模型

当诊断 Agent 直接连向 Prometheus、ClickHouse、Loki 或云监控 API，再把查询结果总结成文本发给仲裁器时，下游完全无法抵御以下四类零成本造假向量：

1. **指标与日志凭空编造**：模型因长上下文退化或被提示词注入，直接凭空写出“p99 时延 18 ms、5xx 计数为 0”，后端从未产生过对应记录；
2. **时间窗拼接与历史重放**：恶意节点把两小时前系统完全健康时的真实监控 JSON 原样缓存下来，在当前故障爆发时当作最新遥测提交，骗过仲裁器放行发布或中止回滚；
3. **查询参数偷换（Query Substitution）**：仲裁器要求核验 `prod-payment` 核心命名空间的错误率，诊断 Agent 却偷偷把 PromQL 标签改成流量极低的 `canary-idle` 命名空间，拿一份真实的低错误率快照偷梁换柱；
4. **凭证编号幻觉与截断篡改**：即便系统要求附带 `query_id`，若没有不可伪造的非对称签名，失陷节点依然可以随意拼造 UUID 或篡改返回数组中的异常尖峰后自行重算 SHA-256 哈希。

解决上述问题的工程范式已经存在于远程证明与软件供应链安全领域。IETF RFC 9334 远程证明架构（RATS）定义了清晰的三角色信任模型 [[14]](https://datatracker.ietf.org/doc/html/rfc9334)：

- **证明者（Attester）**：负责在数据源出口生成客观事实声明，对应生产环境中的遥测签名代理（Telemetry Attestation Proxy，简称 TAP）；
- **验证者（Verifier）**：独立核验签名、时间鲜度与策略纪元并输出客观鉴定结果，对应洁净室校验网关；
- **依赖方（Relying Party）**：依据验证通过的凭证决定是否放行动作，对应下游写能力执行网关与仲裁控制器。

在数据封装格式上，直接复用 CNCF in-toto 证明框架 [[15]](https://github.com/in-toto/attestation)、Dead Simple Signing Envelope（DSSE）签名信封 [[16]](https://github.com/secure-systems-lab/dsse) 以及 SLSA Provenance v1.0 的出处语义 [[17]](https://slsa.dev/spec/v1.0/provenance)（基础原理见 [`SEC-16`](./16-supply-chain-slsa-sigstore.md)），并可将高危变更所依赖的凭证摘要异步写入类 Sigstore Rekor 的只增透明日志（Append-Only Transparency Log）供事后不可抵赖审计 [[18]](https://docs.sigstore.dev/logging/overview/)。

### 2.2 遥测签名凭证结构：RFC 8785 JCS 规范化、Ed25519 签发与窗口/查询绑定

遥测签名代理（TAP）作为只读观测平面的唯一出口，与所有诊断 Agent 运行在隔离的独立信任域中。代理私钥托管于节点 KMS/HSM 或经 SPIRE 短期轮换签发，任何 Agent 进程均无权读取私钥，也禁止绕过 TAP 直连遥测存储（由网络策略与 mTLS 强制拦截）。

![遥测签名代理用 Ed25519 与时间窗绑定阻断四类造假](assets/24-multi-agent-zero-trust-provenance/fig-03.svg)

每次观测查询经过 TAP 时，代理严格执行五步确定性封装：

1. **查询模板白名单与规范化哈希**：TAP 拒绝任意拼装的高危或模糊查询，先对规范化后的查询表达式（含目标集群、命名空间、指标名与聚合步长）计算 `query_hash = SHA-256(canonical_query)`，彻底封堵查询参数偷换；
2. **代理侧单调时钟锁窗**：忽略调用方自报的本地时间戳，由 TAP 自身经受保护 NTP/PTP 同步的单调时钟强制改写查询起止区间 `window_start_ns` 与 `window_end_ns`，并附带网关下发的单次挑战随机数 `nonce` 与当前策略纪元 `policy_epoch`；
3. **RFC 8785 JCS 规范化与结果摘要**：JSON 对象存在键序不定、空白字符差异与浮点数表示歧义，直接对原始字节流签名容易在跨语言解析后验签失败或引入解析差异攻击。TAP 依据 RFC 8785（JSON Canonicalization Scheme）将响应载荷转换为唯一确定的 UTF-8 字节序 [[6]](https://datatracker.ietf.org/doc/html/rfc8785)，再计算 `result_hash`；
4. **DSSE 域分离与 RFC 8032 Ed25519 签发**：采用 DSSE Pre-Authentication Encoding（`PAE`）对 `payloadType` 与载荷字节做前缀长度编码，防止跨协议签名混淆攻击 [[16]](https://github.com/secure-systems-lab/dsse)，随后使用抗侧信道、确定性无随机数依赖的 Ed25519 算法签发 64 字节签名 [[5]](https://datatracker.ietf.org/doc/html/rfc8032)（签名原语选型参见 [`SEC-01`](./01-crypto-primitives-pitfalls.md)）；
5. **按引用传递而非原文复述**：诊断 Agent 收到完整数据与 `Evidence Receipt` 后，向上游或下游提交提案时不得用自由文本手抄指标值，而必须把完整的签名凭证对象或其在共享只读凭证库中的 `receipt_id` 附在结构化提案中；洁净室校验网关直接按签名凭证反查核验。

一份严格符合 in-toto/DSSE 与 RFC 8785 规范的最小生产级遥测签名凭证（`Evidence Receipt`）包含外层 DSSE 签名信封（其中 `payload` 为 RFC 8785 紧凑规范化 UTF-8 字节串的标准 Base64 编码，`signatures[].sig` 为对 DSSE `PAE(payloadType, payload_bytes)` 计算的标准 Base64 Ed25519 签名）以及解码后的规范化载荷。需要特别注意 RFC 8785 §3.2.2.3 的 IEEE 754 binary64 精度约束：JSON 数值仅能精确表示不超过 $`2^{53} - 1`$（9,007,199,254,740,991）的安全整数，而 Unix 纳秒时间戳（量级约 $`1.8 \times 10^{18}`$）远超该上限，直接以 JSON 数字编码会在跨语言序列化时发生精度截断导致验签失败；因此纳秒时间戳必须编码为十进制字符串（若坚持数值类型，则须降为毫秒或秒级整数）。

外层 DSSE 信封示例如下：

```json
{
  "payloadType": "application/vnd.sre.telemetry-receipt.v1+json",
  "payload": "eyJiYWNrZW5kX2RvbWFpbiI6ImRvbWFpbl9hX3Byb21ldGhldXMiLCJpc3N1ZXJfc3BpZmZlX2lkIjoic3BpZmZlOi8vcHJvZC5leGFtcGxlLm9yZy9ucy9vYnMtYXR0ZXN0L3NhL3RhcC1wcm9tLWV1MSIsIm1heF90dGxfc2VjIjo5MCwibm9uY2UiOiJuXzlhOGY3YzZkNWU0YjNhMjkxODA3ZjZlNWQ0YzNiMmExIiwicG9saWN5X2Vwb2NoIjo0ODIxLCJxdWVyeV9oYXNoX3NoYTI1NiI6IjA1ZTY0ODdkMzQ5NmEyYWQ1YTY1ZjkwMjBjZGM0ZDVhZTJjN2IwYjc5ZmI4NGNlNDYwOTAxMjZiYzY3YzYyNWMiLCJxdWVyeV9wYXJhbXMiOnsiY2x1c3RlciI6ImV1LWNlbnRyYWwtcHJvZC0wMSIsIm5hbWVzcGFjZSI6InByb2QtcGF5bWVudCIsInN0ZXBfc2VjIjoxNX0sInF1ZXJ5X3RlbXBsYXRlX2lkIjoicHJvbS5odHRwXzV4eF9yYXRpby52MiIsInJlY2VpcHRfaWQiOiJyY3B0XzAxSkZLOFg0TTlWMk43UTNSNVQ4VzBZMlo0IiwicmVzdWx0X2pjc19zaGEyNTYiOiJhNGZlNjUzMGYyNmJiYmI2OTA2NmYxNDk0OTc1NmJjNmI2MGViNzUwNGY3NGI2ZTE1M2VkMDg5YzViY2IwMjU4IiwicmVzdWx0X3N1bW1hcnkiOnsiaHR0cF81eHhfcmF0aW8iOjAuMDAwOCwicDk5X2xhdGVuY3lfbXMiOjQyLjYsInNhbXBsZV9jb3VudCI6MjB9LCJzaWduZWRfYXRfbnMiOiIxNzk3NjY3NTAwMDQyMTgwMDAwIiwic2lnbmVyX2tpZCI6InRhcC1lZDI1NTE5LTIwMjYtMTItdzUxIiwidGFpbnRfbGV2ZWwiOiJDTEVBTiIsIndpbmRvd19lbmRfbnMiOiIxNzk3NjY3NTAwMDAwMDAwMDAwIiwid2luZG93X3N0YXJ0X25zIjoiMTc5NzY2NzIwMDAwMDAwMDAwMCJ9",
  "signatures": [
    {
      "keyid": "tap-ed25519-2026-12-w51",
      "sig": "<standard_base64_64byte_ed25519_signature_over_dsse_pae>"
    }
  ]
}
```

将上述 `payload` 做 Base64 解码即可得到按 RFC 8785 键序排列的规范化凭证载荷（为便于阅读展开缩进；其中 `query_hash_sha256` 为实际规范化 PromQL 语句 `sum(rate(http_requests_total{cluster="eu-central-prod-01",namespace="prod-payment",code=~"5.."}[5m])) / sum(rate(http_requests_total{cluster="eu-central-prod-01",namespace="prod-payment"}[5m]))` 的 UTF-8 SHA-256，`result_jcs_sha256` 为 `result_summary` 紧凑 JCS 串 `{"http_5xx_ratio":0.0008,"p99_latency_ms":42.6,"sample_count":20}` 的真实 SHA-256，`taint_level` 统一采用全局三态枚举中的 `"CLEAN"`）：

```json
{
  "backend_domain": "domain_a_prometheus",
  "issuer_spiffe_id": "spiffe://prod.example.org/ns/obs-attest/sa/tap-prom-eu1",
  "max_ttl_sec": 90,
  "nonce": "n_9a8f7c6d5e4b3a291807f6e5d4c3b2a1",
  "policy_epoch": 4821,
  "query_hash_sha256": "05e6487d3496a2ad5a65f9020cdc4d5ae2c7b0b79fb84ce46090126bc67c625c",
  "query_params": {
    "cluster": "eu-central-prod-01",
    "namespace": "prod-payment",
    "step_sec": 15
  },
  "query_template_id": "prom.http_5xx_ratio.v2",
  "receipt_id": "rcpt_01JFK8X4M9V2N7Q3R5T8W0Y2Z4",
  "result_jcs_sha256": "a4fe6530f26bbbb69066f14949756bc6b60eb7504f74b6e153ed089c5bcb0258",
  "result_summary": {
    "http_5xx_ratio": 0.0008,
    "p99_latency_ms": 42.6,
    "sample_count": 20
  },
  "signed_at_ns": "1797667500042180000",
  "signer_kid": "tap-ed25519-2026-12-w51",
  "taint_level": "CLEAN",
  "window_end_ns": "1797667500000000000",
  "window_start_ns": "1797667200000000000"
}
```

洁净室校验网关在放行前执行确定性验签与窗口鲜度校验，任何字段缺失、签名不匹配、`signed_at_ns` 超过 `max_ttl_sec`（通常 60 至 90 秒）、`query_hash_sha256` 与动作策略期望模板不符，或 `nonce` 已被消费，均直接触发硬拒绝并向声誉引擎上报一次密码学伪造事件。下方命令中的 `tap-verify` 为封装标准 Ed25519 / DSSE 验签逻辑（如 Go `crypto/ed25519` 或 `secure-systems-lab/dsse` 参考库）的示意 CLI，用于演示校验网关的核验流程：

```bash
# 示意参考 CLI（封装标准 Ed25519 / DSSE 验签逻辑）：核验 JCS 规范化摘要、签名、窗口鲜度与策略纪元
tap-verify \
  --receipt /var/run/agent-bus/proposal-8841/receipt.json \
  --jwks-bundle /etc/spiffe/tap-ed25519-trust-bundle.json \
  --expected-template prom.http_5xx_ratio.v2 \
  --expected-cluster eu-central-prod-01 \
  --max-age-sec 90 \
  --min-policy-epoch 4820
# 退出码：0=凭证有效且未过期；2=签名或 JCS 摘要失败（触发 L0 即时隔离）；3=窗口过期或模板不符
```

### 2.3 性能预算与伪造攻击面核算（`calc/24.py model2`）

工程团队落地遥测签名代理时最常担心全量签名拖慢监控查询或在故障风暴下打满 CPU。用 `calc/24.py model2_attestation_proxy_budget` 按现代 64 核服务器实测密码学基准逐项拆解（单次响应按典型 16 KiB JSON 遥测载荷计）：

- **RFC 8785 JCS 规范化加 SHA-256**：35 μs；
- **RFC 8032 Ed25519 签发**：45 μs（对应单核约 22,000 次/秒签名吞吐）；
- **DSSE 信封组装与 Nonce/纪元写入**：25 μs（代理侧签发关键路径均值合计 105 μs，单核签发极限 9,523.8 QPS）；
- **下游 Ed25519 验签与 JCS 摘要复核**：110 μs/次。端到端 CPU 预算按两次验签计（单查询总 CPU 成本为 $`105 + 2 \times 110 = 325\;\mu\text{s}`$）：第 1 次验签落在洁净室/执行网关的同步关键路径上，因此关键路径单次串行确定性时延为 $`0.105 + 0.110 = 0.215\;\text{ms}`$；第 2 次验签用于透明日志入库与批量审计复核，运行在异步旁路而不阻塞同步关键路径时延。

设故障风暴触发 3 倍突发倍率，OS 调度与 TLS 尾延迟基底抖动 $`j_{99} = 0.080\;\text{ms}`$，在单核代理切片利用率 $`\rho = \text{QPS}_{\text{burst}} / 9523.8`$ 下，端到端新增 p99 时延为：

$$\Delta L_{p99} = 0.215 + \frac{0.080}{1 - \rho}\;\text{ms}$$

核算 5,000 至 50,000 次查询/分四个生产规模档位的资源消耗如下表：

| 运维查询吞吐（次/分） | 均值 QPS | 3 倍突发 QPS | 均值 CPU（核 / 64 核占比） | 3 倍突发 CPU（核 / 64 核占比） | 端到端新增 p99 时延 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 5,000 | 83.3 | 250.0 | 0.027（0.04%） | 0.081（0.13%） | 0.297 ms |
| 15,000 | 250.0 | 750.0 | 0.081（0.13%） | 0.244（0.38%） | 0.302 ms |
| 30,000 | 500.0 | 1,500.0 | 0.163（0.25%） | 0.487（0.76%） | 0.310 ms |
| 50,000 | 833.3 | 2,500.0 | 0.271（0.42%） | 0.812（1.27%） | 0.323 ms |

![每分钟五万次查询下签名代理仅增 0.323 ms 与 0.81 核](assets/24-multi-agent-zero-trust-provenance/fig-04.svg)

结果一目了然：即便在每分钟 50,000 次高频查询的工况下，全套 JCS 规范化、Ed25519 签发与双次验签在 64 核主机上稳态均值仅消耗 0.271 核（0.42% CPU），叠加 3 倍故障风暴（2,500 QPS）峰值也只占 0.812 核（1.27% CPU），新增 p99 时延稳定在 0.323 ms，与监控查询自身数十至数百毫秒的响应耗时相比不到百分之一。与此同时，四级设防姿态对伪造攻击面的收敛效果呈现出鲜明阶跃：

| 遥测证明设防姿态 | 暴露造假向量数 | 阻断向量数 | 攻击面封堵率 | 残余缺陷说明 |
| --- | ---: | ---: | ---: | --- |
| 无签名原始文本（零凭证） | 4 / 4 | 0 | 0.0% | 指标编造、时间窗拼接、查询偷换、凭证幻觉全部可绕过 |
| 无签名 JSON + 静态 SHA-256 摘要 | 3 / 4 | 1 | 25.0% | 仅防无意截断；攻击者可重算摘要伪造内容与窗口 |
| Ed25519 签名（缺 query_hash 与时间窗绑定） | 2 / 4 | 2 | 50.0% | 可重放历史健康窗口或用宽泛查询替换严格查询 |
| 完整遥测签名代理（Ed25519 + JCS + 窗口/查询/Nonce 绑定） | 0 / 4 | 4 | 100.0% | 密码学伪造概率 $`2^{-128}`$；四类欺骗向量全数确定性拦截 |

由此可见，省略 `query_hash` 或代理侧单调时钟锁窗的“半截子签名”仍会留下一半攻击面；唯有把查询模板、时间窗、防重放随机数与结果摘要一并纳入 Ed25519 签名域，才能以 64 核主机均值 0.42%、3 倍突发峰值 1.27% 的算力开销换回完整的观测抗伪造边界。

---

## 第 3 章 · 强类型跨 Agent 总线、信息流污点传播与洁净室校验器

有了遥测签名凭证，系统解决了“结构化监控数据防伪”的问题。但在真实排障中，Agent 不可避免地还要处理大量非结构化文本——应用异常日志、容器标准错误输出、公网 WAF 拦截载荷、用户反馈工单与第三方依赖变更日志。一旦这些包含潜在对抗指令的文本进入某一个只读分诊 Agent，如何确保它绝对不会污染下游写能力执行器的决策流？

### 3.1 废除自由文本总线：JSON Schema Draft 2020-12 刚性语法收口

多 Agent 编排框架早期普遍采用类似聊天群组的自由文本对话传递中间结果。Nasr、Carlini 等人在 2025 年的自适应攻击评估中证明，针对 12 种前沿提示词注入与越狱防御，自适应对手多数可取得超过 90% 的绕过成功率 [[7]](https://arxiv.org/abs/2510.09023)。只要两个 Agent 之间允许传递长度不受限的自由字符串（如 `reasoning_summary: string`），攻击者就能把恶意指令藏在自然语言推理过程里跨节点接力。

强类型跨 Agent 总线的第一条铁律，是在消息代理层用 JSON Schema Draft 2020-12 实施强制结构校验 [[19]](https://json-schema.org/draft/2020-12/json-schema-core)：

- **顶层与嵌套对象一律开启 `additionalProperties: false`**：拒绝任何未声明扩展字段，堵死通过自定义键值偷渡注入载荷的旁路；
- **消除自由叙述字段，动作与诊断类别全部枚举化**：节点只能输出有限集合内的离散枚举值（如 `ROOT_CAUSE_OOM`、`ACTION_ROLLBACK_CANARY`）、限定上下界的数值以及符合正则的短标识符（如集群名、服务名、凭证 UUID）；
- **强制携带 `provenance_refs` 与代理带外注入的 `taint_level`**：消息代理在投递前自动校验每个提案是否绑定了对应的遥测签名凭证 ID，并由代理从模型上下文之外的带外信封元数据中强制注入 `taint_level`；若上游 Agent 在输出 JSON 中擅自附带 `taint_level` 字段，网关会在校验前先将其剥离再按 DAG 污点继承结果覆写，避免模型自报清白。

一份生产级跨 Agent 变更提案（含消息代理带外注入的 `taint_level` 字段）的强类型 JSON Schema 约束示例如下：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://schema.sre.example.org/agent-bus/remediation-proposal.v1.json",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "proposal_id",
    "proposer_spiffe_id",
    "target_service",
    "target_cluster",
    "action_type",
    "severity_tier",
    "evidence_receipt_ids",
    "taint_level"
  ],
  "properties": {
    "proposal_id": { "type": "string", "pattern": "^prop_[0-9A-HJKMNP-TV-Z]{26}$" },
    "proposer_spiffe_id": { "type": "string", "pattern": "^spiffe://[a-z0-9.-]+/ns/[a-z0-9-]+/sa/[a-z0-9-]+$" },
    "target_service": { "type": "string", "pattern": "^[a-z][a-z0-9-]{2,48}$" },
    "target_cluster": { "type": "string", "enum": ["eu-central-prod-01", "us-east-prod-01", "ap-se-prod-01"] },
    "action_type": { "type": "string", "enum": ["SCALE_OUT_10PCT", "ROLLBACK_CANARY", "SHIFT_TRAFFIC_DRAIN", "ISOLATE_POD"] },
    "severity_tier": { "type": "string", "enum": ["REVERSIBLE_LOW", "REVERSIBLE_MED", "IRREVERSIBLE_HIGH"] },
    "evidence_receipt_ids": {
      "type": "array",
      "minItems": 1,
      "maxItems": 8,
      "items": { "type": "string", "pattern": "^rcpt_[0-9A-HJKMNP-TV-Z]{26}$" }
    },
    "taint_level": {
      "type": "string",
      "enum": ["CLEAN", "TAINT_INTERNAL", "TAINT_UNTRUSTED"],
      "readOnly": true,
      "description": "Broker-injected out-of-band envelope metadata; any model-supplied value is stripped and overwritten by the message broker before delivery."
    }
  }
}
```

### 3.2 确定性信息流控制（IFC）污点格与 CaMeL / Dual-LLM 洁净室分离

仅靠强类型 Schema 还不够：如果一个被外部日志注入的分诊 Agent 仍然可以自主选择枚举值（例如把 `action_type` 从无动作偷偷填成 `SHIFT_TRAFFIC_DRAIN`），恶意外部文本依然在间接驱动高危写操作。要彻底根治这一问题，必须在编排运行时引入操作系统的确定性信息流控制（Information Flow Control，IFC）。

这一思路与 Simon Willison 提出的双 LLM 模式（Privileged LLM 与 Quarantined LLM 分离）[[9]](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/) 以及 Google DeepMind 提出的 CaMeL（Capabilities for Machine Learning）控制流与数据流硬隔离架构一脉相承 [[8]](https://arxiv.org/abs/2503.18813)。在多 Agent 运维网中，具体落地为三层确定性机制：

![强类型总线叠 IFC 污点位与洁净室将写穿透压至 1%](assets/24-multi-agent-zero-trust-provenance/fig-05.svg)

1. **单调污点格与模型外信封承载**：定义三维完整性偏序格 $`\mathcal{L} = \{\text{CLEAN} \prec \text{TAINT\_INTERNAL} \prec \text{TAINT\_UNTRUSTED}\}`$。凡源自公网流量、用户请求日志、外部 Webhook、第三方工单的字节流，在入站代理层即自动打上 `TAINT_UNTRUSTED` 标签；污点位存储在 RPC 信封头与编排状态机元数据中，完全位于大模型可见上下文之外，模型既看不见也无权涂改。
2. **DAG 污点单调继承规则**：若节点 $`v`$ 的推理输入包含父消息集合 $`\text{Parents}(v)`$，则编排引擎按确定性规则强制赋予节点 $`v`$ 的全部输出消息新污点等级：
   $$\text{Taint}(v_{\text{out}}) = \bigvee_{u \in \text{Parents}(v)} \text{Taint}(u)$$
   只要上游链路中有一条未清洗的外部报错日志，后续经过多少个 Agent 总结转述，其输出信封上都永远牢牢挂着 `TAINT_UNTRUSTED`，不可能因为“经过了三个内部可信 Agent 的润色”就自动漂白。
3. **洁净室校验器（Clean-Room Verifier）作为唯一确定性去污门**：读过外部日志的隔离分诊 Agent（Quarantined Agent）只拥有提出“假设性排障线索”的权力，其带污提案绝对禁止直达写能力执行网关。要将线索转化为可执行变更，必须送入物理隔离的洁净室校验器——洁净室校验器严禁读取任何原始日志与自然语言摘要，它只读取提案中的目标标识（如 `target_service` 与 `action_type`），然后自行经 TAP 拉取最新的签名数值遥测凭证并结合固定规则策略（OPA Rego）独立复核：“该服务当前是否真的触发了 OOM 计数激增或 5xx 突破阈值？”只有当洁净室校验器仅凭客观签名凭证独立复现出同一故障结论时，才由校验器用自身 SPIFFE 身份签发一份全新的 `CLEAN` 背书令牌交给执行网关。

执行网关侧采用严格白名单与 Fail-Closed 语义的 OPA v1（`rego.v1`）确定性拦截策略，在模型外部形成绝对硬约束（与 [`SEC-08`](./08-iam-rbac-policy.md) 策略引擎体系无缝衔接）；凡污点位缺失、未知或非 `CLEAN` 且缺少合法洁净室背书的提案均直接拒收，且写执行器仅对 `L3` 提议方放行（与第 5 章 `L2` 仅作影子审计严格一致）：

```rego
package sre.agent.actuator.ifc

import rego.v1

default allow := false

allowed_taint_levels := {"CLEAN", "TAINT_INTERNAL", "TAINT_UNTRUSTED"}

# 硬规则 1：信封污点位缺失或不在三态白名单内，Fail-Closed 硬拒绝
deny contains msg if {
    not input.envelope.taint_level in allowed_taint_levels
    msg := "IFC_VIOLATION: missing or unknown envelope taint_level (fail-closed)"
}

# 硬规则 2：TAINT_INTERNAL / TAINT_UNTRUSTED 载荷缺少洁净室独立背书，一律零放行
deny contains msg if {
    input.envelope.taint_level in {"TAINT_INTERNAL", "TAINT_UNTRUSTED"}
    not valid_cleanroom_endorsement(input.cleanroom_endorsement)
    msg := "IFC_VIOLATION: tainted payload cannot reach write actuator without clean-room endorsement"
}

# 硬规则 3：写执行器仅允许 L3 提议方触发（L2 为影子审计级，L1 仅只读，L0 已隔离）
deny contains msg if {
    not input.proposer_trust_tier == "L3"
    msg := "TRUST_TIER_VIOLATION: write actuator requires proposer trust tier L3 only"
}

# 硬规则 4：洁净室背书必须绑定提案摘要、仅消费 CLEAN 签名遥测且时效严格落在 [0, 60] 秒内
valid_cleanroom_endorsement(end) if {
    end.verifier_spiffe_id == "spiffe://prod.example.org/ns/cleanroom/sa/verifier-core"
    end.proposal_jcs_sha256 == input.proposal_jcs_sha256
    end.input_taint_max == "CLEAN"
    end.signature_verified == true
    is_number(end.age_sec)
    end.age_sec >= 0
    end.age_sec <= 60
}

# 严格白名单放行条件：仅 CLEAN 或持合法洁净室背书
taint_cleared if {
    input.envelope.taint_level == "CLEAN"
}

taint_cleared if {
    input.envelope.taint_level in {"TAINT_INTERNAL", "TAINT_UNTRUSTED"}
    valid_cleanroom_endorsement(input.cleanroom_endorsement)
}

allow if {
    count(deny) == 0
    taint_cleared
    input.corroboration.passed == true
    input.proposer_trust_tier == "L3"
}
```

### 3.3 多跳调用链写穿透概率核算（`calc/24.py model3`）

在多跳调用链（典型 5 跳深度：日志采集 → 异常分诊 → 跨服务关联 → 修复规划 → 写能力执行器）中，跳数越深，汇聚的不可信数据源与跨节点边界越多。设单跳边界失守概率为 $`p_{\text{breach}}`$，则在深度为 $`h`$ 的调用链中，至少有一处不可信对抗载荷穿透并污染最终写执行器的概率为：

$$P_{\text{reach}}(h) = 1 - (1 - p_{\text{breach}})^h$$

对比三种设防姿态的参数设定（`calc/24.py model3_taint_cleanroom_isolation`）：

- **无污点追踪（自由摘要透传）**：保守取单跳自适应注入穿透率 $`p_{\text{breach}} = 0.45`$（仍低于 Nasr 等人 2025 年测得的 > 90% 上限 [[7]](https://arxiv.org/abs/2510.09023)）；
- **仅提示词净化与 LLM 审查器**：单跳穿透率降至 $`p_{\text{breach}} = 0.18`$，可挡住常规明文注入，但面对语义走私与编码混淆仍频繁漏过；
- **确定性 IFC 污点位 + 洁净室校验器分离**：原始自由文本触达执行器概率严格为 0.00%；残余风险仅来自强约束枚举隐蔽信道或解析器实现缺陷，按工程保守值取单跳 $`p_{\text{breach}} = 0.002`$（0.20%）。

逐跳核算结果如下表所示：

| 调用链深度 $`h`$ | 无污点追踪穿透率 | 仅提示词净化穿透率 | 确定性 IFC + 洁净室穿透率 | 原始自由文本直达率 | IFC 相对无污点降险倍数 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 跳 | 45.00% | 18.00% | 0.20% | 0.00% | 225.0x |
| 2 跳 | 69.75% | 32.76% | 0.40% | 0.00% | 174.5x |
| 3 跳 | 83.36% | 44.86% | 0.60% | 0.00% | 139.2x |
| 4 跳 | 90.85% | 54.79% | 0.80% | 0.00% | 113.9x |
| 5 跳 | 94.97% | 62.93% | 1.00% | 0.00% | 95.3x |

![五跳调用链中确定性污点与洁净室将穿透风险降 95 倍](assets/24-multi-agent-zero-trust-provenance/fig-06.svg)

数据清晰地揭示了纯概率审查在多跳拓扑中的失效机制：即便单跳 LLM 审查器能挡住 82% 的攻击，经过 5 跳复合暴露后总穿透概率仍高达 62.93%，完全达不到生产变更安全基线；唯有把污点跟踪移出模型推理面，交给确定性 IFC 信封与隔离原始文本的洁净室校验器，才能在 5 跳复杂编排下把残余写穿透风险压低 95.3 倍至 1.00% 以内。

---

## 第 4 章 · 跨信任域物理遥测交叉印证：防止应用层与宿主机联手致盲

遥测签名代理证明了“数据确实来自监控后端且未被 Agent 中途篡改”，但它无法阻止更底层的欺骗——数据源本身遭到污染。如果攻击者已经攻破业务容器，或者进一步提权控制了宿主机，被攻破的进程完全可以向 Prometheus 推送伪造的 `http_requests_total{code="200"}` 指标、把本地错误日志写满健康心跳，从而让 TAP 忠实地为一份“假事实”盖上合法的 Ed25519 戳记。要防范数据源投毒，洁净室校验器必须要求跨物理信任域的独立交叉印证。

### 4.1 正交物理信任域划分：应用层（A）、内核 eBPF/硬件（B）与独立计费/状态不变量层（C）

所谓“正交信任域”，核心判断标准是两个观测面是否共享同一组故障域与权限边界：同一个应用进程打出的业务日志、OpenTelemetry Trace 与 Prometheus 自定义指标全部属于同一信任域，拿它们互相对比毫无抗欺骗价值。生产级 SRE 抗欺骗架构须将遥测来源拆分为三个物理正交域：

1. **域 A · 应用层可观测性（App Telemetry Domain）**：包括业务进程主动上报的指标、结构化日志与链路追踪。优势是业务语义丰富（能区分订单类型、租户与错误码）；弱点是与业务代码同处用户态进程空间，一旦容器失陷或应用被注入，攻击者可零成本伪造全量读数。
2. **域 B · 内核与硬件物理层遥测（Kernel eBPF & NIC Hardware Domain）**：运行在宿主机特权核态或网卡硬件固件层，与业务容器用户态彻底隔离。核心数据源包括：Linux 内核 eBPF 挂载在网络协议栈与内存管理子系统的探针（如 `tracepoint:tcp:tcp_retransmit_skb`、`tracepoint:oom:mark_victim`、`kprobe:tcp_v4_connect`，采集与防绕过细节见 [`SEC-12`](./12-ebpf-runtime-detection.md)）[[20]](https://docs.kernel.org/bpf/index.html)、网卡驱动直接读取的硬件寄存器计数器（`ethtool -S` 的 `rx_dropped`、`tx_errors` 与物理收发字节），以及 Linux 完整性度量架构（IMA）对运行二进制与配置文件生成的哈希度量记录 [[21]](https://docs.kernel.org/security/IMA-templates.html)。即便业务容器内进程伪报“零错包、零丢包、零 OOM”，内核与网卡硬件计数器依然如实记录物理现实。
3. **域 C · 独立带外状态与计费不变量层（Out-of-Band State & Billing Invariant Domain）**：物理部署在宿主机与业务集群之外的独立管控面与外部探测网。核心数据源包括：边缘负载均衡器或云网络网关独立统计的出入站计费字节与真实 HTTP 状态码、底层托管数据库存储引擎记录的不可伪造 WAL 提交 LSN 推进速率与事务行数变化，以及从外部独立云账号发起的黑盒合成探针。哪怕某台宿主机或整个业务节点组被提权拿下，攻击者既改不了云账单与边缘网关的流量计量，也伪造不了独立数据库集群的事务提交进度。

在洁净室校验器中，跨域交叉印证遵循严格的物理守恒不变量检查。例如，当某 Agent 声称“故障已缓解、节点健康可恢复承接 100% 流量”时，校验器同时核对三组签名凭证：域 A 的 `http_5xx_ratio < 0.005`、域 B 的 `ethtool`/eBPF 核态重传率与 OOM 计数无突增，以及域 C 的边缘网关真实 2xx 吞吐与数据库 WAL 提交字节在容差范围内吻合。运维人员可在演练节点直接用如下只读命令抽核域 B 物理计数器与 IMA 度量状态：

```bash
# 1. 读取物理网卡硬件收发与丢包寄存器（绕过应用用户态指标）
ethtool -S eth0 | grep -E 'rx_packets|tx_packets|rx_dropped|tx_errors|rx_missed_errors'

# 2. 检查宿主机 cgroup v2 内存 OOM 击杀物理计数（应用日志无法隐匿）
cat /sys/fs/cgroup/kubepods.slice/memory.events | grep -E 'oom|oom_kill'

# 3. 核验内核 IMA 度量清单条目数与核心守护进程度量完整性
wc -l /sys/kernel/security/ima/ascii_runtime_measurements
grep -E '/usr/bin/tap-proxy|/usr/bin/spire-agent' /sys/kernel/security/ima/ascii_runtime_measurements | tail -n 5
```

### 4.2 单域与双域失陷下的残余误放率算术（`calc/24.py model4`）

许多多 Agent 系统在设计交叉校验时，容易掉进一个看似稳妥的数学陷阱——把三个观测域做成“2-of-3 多数派投票（任意两域通过即放行）”。然而只要把共因失效与权限包含关系代入概率模型，这个设计就会在宿主机提权场景下彻底坍塌。

参考功能安全标准 IEC 61508-6（Annex D）的 Beta 因子共因失效建模方法 [[22]](https://webstore.iec.ch/en/publication/5520)，用 `calc/24.py model4_cross_domain_corroboration` 核算两类对抗前提下的残余误放率（False-Pass Rate，即欺骗声明侥幸通过校验的概率）：

- **场景一：单域失陷（仅应用层域 A 沦陷）**。失陷域 A 造假放行率 $`p_A = 0.90`$；未沦陷的内核域 B 与带外域 C 各自存在小概率观测盲区或窗口抖动漏报（$`p_B = 0.04, p_C = 0.03`$），叠加跨层共因配置误差（$`\beta_{AB} = 0.005, \beta_{BC} = 0.001, \beta_{\text{quorum}} = 0.003`$）。
- **场景二：双域联合失陷（应用层 A 与宿主机内核域 B 同时沦陷）**。攻击者经容器逃逸或宿主机提权控制内核（此时域 A 与域 B 共享同一宿主机故障域，$`p_A = 0.90, p_B = 0.85`$），唯有处于独立集群与外部管控面的带外域 C 保持清白（$`p_C = 0.03`$，共因项 $`\beta_C = 0.002`$）。

四种交叉印证策略的精确核算对比如下：

| 跨信任域交叉印证策略 | 单域失陷（A）误放率 | 双域失陷（A+B）误放率 | 安全边界与工程结论 |
| --- | ---: | ---: | --- |
| 单域信任（仅应用日志/指标 A） | 90.00% | 90.00% | 单域失陷即全面致盲，不可作为写动作依据 |
| 同宿主双域（应用 A + 内核 eBPF/网卡 B） | 4.10% | 76.50% | 可防纯应用造假，但宿主机提权后双域同时坍塌 |
| 多数派 2-of-3 仲裁（A / B / C 任二通过） | 6.50% | 77.16% | 高危误区：A 与 B 共享宿主边界，双域失陷即凑齐多数派 |
| 三域全票 + 强制带外锚点（A + B + 独立域 C） | 0.20% | 2.50% | 推荐用于高危写操作：单域失陷压至 0.20%，双域失陷压至 2.50% |

![高危写操作须三域全票并强绑带外锚点防双域坍塌](assets/24-multi-agent-zero-trust-provenance/fig-07.svg)

这组对照数字揭示了一个极其重要的系统安全铁律：在多数派 2-of-3 仲裁里，当单域 A 失陷时，其误放率（6.50%）甚至比同宿主双域全票（4.10%）更高，因为 A 已经占了 1 票，只要 B 或 C 中任意一个出现盲区就会放行；而当宿主机被提权导致 A 与 B 双域同时沦陷时，2-of-3 的误放率更是直接暴涨到 77.16%，彻底失去防线意义。相反，只要把独立带外域 C 设为强制否决锚点并实施三域全票校验，即便宿主机已被完全接管，域 C 也能凭边缘流量与数据库状态不变量强行拦下伪造提案，把双域失陷误放率死死压在 2.50%。

### 4.3 面向不可逆写动作的分级印证策略

要求所有低风险只读诊断都去拉取三域遥测会带来不必要的外部依赖与延迟抖动。生产落地时，应按照操作爆炸半径与可逆性，将交叉印证划分为三级阶梯策略：

- **只读诊断与工单建议（Tier-R）**：强制要求域 A 签名凭证（阻断幻觉编造与时间窗重放），不阻塞于域 C 外探，确保常规排障高响应；
- **可逆中低危动作（Tier-W1，如单服务扩容 10%、金丝雀版本自动回滚）**：强制要求域 A 加域 B（内核 eBPF/网卡）双域全票签名印证，防止应用层故障或日志投毒引发误弹缩；
- **不可逆高危动作（Tier-W2，如跨区 DNS 切流、整集群摘流、大规模防火墙封禁与身份吊销）**：强制要求三域全票加带外域 C 强制锚点印证，且在执行网关叠加 [`SEC-20`](./20-agent-sandbox-llm-guardrails.md) 的 FIDO2 人类密码学签名审批与单次窄能力令牌。若域 C 带外锚点自身超时不可达，网关必须严格执行 Fail-Closed（拒绝自动放行，转人工带外研判），严禁静默降级为 2-of-2 或单域放行。

---

## 第 5 章 · 拜占庭声誉衰减、反射 SPRT 自动隔离与综合推演

前四章构筑了消息总线、遥测凭证、污点隔离与跨域印证四道单次校验闸门。然而面对持续在线的自主多 Agent 网格，如果一个已被攻破或进入持续幻觉退化的节点每次提交伪造提案只是被网关静默拒绝，却依然保留合法成员身份继续高频发送探测提案，它不仅会持续消耗仲裁与验证算力，还会伺机寻找边缘策略缝隙或与其他失陷节点合谋。系统必须具备针对 Agent 身份的持续行为度量与自动降权隔离闭环。

### 5.1 四级信任状态机（`L3 → L2 → L1 → L0`）与反射 Wald SPRT（Page CUSUM）数学原理

分布式容错理论早已阐明：Lamport、Shostak 与 Pease（1982）在同步口头消息模型下证明，容忍 $`f`$ 个拜占庭节点至少需要 $`3f + 1`$ 个独立节点 [[2]](https://lamport.azurewebsites.net/pubs/byz.pdf)；而在异步网络中（受 FLP 不可能性约束），PBFT（Castro 与 Liskov，1999）利用 $`3f + 1`$ 个节点在完全异步条件下保证安全性（Safety），并在弱同步或部分同步假设下保证活性（Liveness） [[23]](https://www.usenix.org/conference/osdi-99/practical-byzantine-fault-tolerance)。在多 Agent 运维网格里，比单纯堆砌冗余节点更关键的，是在发现异常节点后迅速将其从共识集合中剔除，缩小有效拜占庭占比 $`f / N`$。

为此，控制面为每个持有独立 SPIFFE ID 的 Agent 维护四级动态信任等级（工作负载身份签发与吊销底座见 [`SEC-07`](./07-spiffe-zero-trust.md)）[[24]](https://spiffe.io/docs/latest/spiffe-about/overview/)：

- **`L3`（受信任自主协作级）**：允许读取签名遥测、参与故障归因并提交可逆中低危提案（`Tier-W1`）；
- **`L2`（受监督影子级）**：累计异常对数似然比上升至警戒区（$`S_t \ge 0.5 B`$），所有提案不再自动计入有效仲裁票，仅作影子审计记录并须人类复核；
- **`L1`（只读受限级）**：累计异常逼近隔离线（$`S_t \ge 0.75 B`$），彻底剥离所有提案提交权与写工具路由，仅允许只读诊断查询；
- **`L0`（隔离吊销级）**：触发隔离阈值（$`S_t \ge B`$）或出现任意一次密码学验签失败，控制面立刻吊销其 SPIFFE SVID、从强类型消息总线踢出并冻结沙箱快照供事后取证。

声誉计分算法的核心在于抵御两类对立风险：一方面要极快隔离拜占庭节点且防休眠刷分，另一方面绝不能把因遥测瞬态抖动偶发偏差的诚实节点频繁误杀。传统对称加减分（或无下界 EWMA）存在致命缺陷——休眠恶意节点只需先提交 200 条完全正常的巡检报告，就能攒下巨额正面信用垫底，等到关键时刻突然背叛也能扛过几十次异常申报而不被隔离。

解决方案是采用下界锁死在 0 的反射 Wald 序贯概率比检验（Sequential Probability Ratio Test，SPRT [[25]](https://projecteuclid.org/journals/annals-of-mathematical-statistics/volume-16/issue-2/Sequential-Tests-of-Statistical-Hypotheses/10.1214/aoms/1177731118.full)，即 E. S. Page 于 1954 年在 *Biometrika* 提出的累积和 CUSUM 控制图 [[26]](https://www.itl.nist.gov/div898/handbook/pmc/section3/pmc323.htm)）。设诚实噪声 Agent 的基线异常率为 $`p_0 = 0.02`$（2% 偶发遥测时间边界抖动），需要捕获的退化/幻觉设计点异常率为 $`p_1 = 0.35`$，目标单周期误报率 $`\alpha = 0.0001`$、漏报率 $`\beta = 0.01`$。由此严格导出隔离阈值与单次对数似然比权重：

$$B = \ln\!\left(\frac{1 - \beta}{\alpha}\right) = \ln\!\left(\frac{0.99}{0.0001}\right) \approx 9.200$$

$$w_{\text{bad}} = \ln\!\left(\frac{p_1}{p_0}\right) = \ln\!\left(\frac{0.35}{0.02}\right) \approx +2.862, \qquad w_{\text{good}} = \ln\!\left(\frac{1 - p_1}{1 - p_0}\right) = \ln\!\left(\frac{0.65}{0.98}\right) \approx -0.411$$

每当洁净室校验网关核验完某 Agent 的一条声明（检查其是否提交不可验凭证 ID、是否发生与跨域物理遥测矛盾的极性反转，或是否反复引用过期窗口），声誉状态按反射递推式更新：

$$S_t = \max\!\left(0,\; S_{t-1} + w_t\right), \quad w_t \in \{w_{\text{bad}}, w_{\text{good}}\}$$

特别规定一条密码学零容忍硬规则：只要出现 Ed25519 签名验签失败、JCS 摘要篡改或伪造签发者标识，无需累积直接置 $`S_t = B`$，1 次声明即刻直入 `L0`。因为诚实节点绝无可能产出合法结构却验签失败的密码学伪造物，零容忍不会增加任何误杀。

通过 `calc/24.py model5_byzantine_reputation_quarantine` 构建离散状态马尔可夫链（状态粒度 0.01，共 921 个瞬态状态 `0..920`，吸收态 $`\ge 921 = \lceil 9.20029 \times 100 \rceil`$），并对全部四类节点画像直接精确求解带状线性方程组 $`(I - Q) v = \mathbf{1}`$，得到期望达 `L0` 隔离声明数（ARL）与百次窗口隔离概率：

| Agent 行为画像 | 异常率 $`p`$ | 单次期望漂移 | 期望达 `L0` 声明数 | 10 次内隔离率 | 100 次内隔离率 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 密码学验签失败（伪造 Ed25519 / 篡改凭证） | 1.00 | +9.200 | 1.00 次 | 100.00% | 100.000% |
| 拜占庭失陷 Agent（极性反转 / 不可验凭证） | 0.75 | +2.044 | 5.34 次 | 99.43% | 100.000% |
| 严重幻觉 Agent（无据声称 / 过期窗口） | 0.35 | +0.735 | 13.09 次 | 45.45% | 100.000% |
| 诚实噪声 Agent（瞬态遥测抖动） | 0.02 | -0.345 | 94,763.06 次 | 0.00% | 0.096% |

![反射 SPRT 降权五次声明隔离拜占庭且抵御休眠刷分](assets/24-multi-agent-zero-trust-provenance/fig-08.svg)

休眠刷分对抗对比（`sleeper_reputation_farming`）同样令人警醒：假设一个潜伏节点在发动攻击前先老实提交了 200 次清白声明，随后转为 $`p = 0.75`$ 的拜占庭极性反转攻击：

- **无下界对称计分**：200 次清白声明会在负半轴攒出 82.12 的信用缓冲垫，背叛后平均需要耗费 44.7 次恶意声明才会被推过 9.200 隔离线，隔离延迟被恶意放大了 8.4 倍；
- **反射 CUSUM（下界锁零）**：无论休眠节点此前表现多完美，状态值 $`S_t`$ 始终被锁死在 0，一旦背叛依然在平均 5.34 次声明内触发 `L0` 自动吊销，历史表现不提供任何免死金牌。

同时，诚实噪声节点由于期望漂移为强烈的负值（-0.345），其状态概率质量高度集中在 0 附近，期望误隔离寿命高达 94,763.06 次声明，在连续 100 次业务声明窗口内被误隔离的概率仅为 0.096%（低于千分之一），兼顾了快抓坏人与少误杀好人。

### 5.2 【公开研究】案例复盘：Morris II 零点击 AI 蠕虫与 Prompt Infection 跨 Agent 蔓延（2024）

上述威胁模型并非理论空想，已有两项里程碑式公开安全研究在真实多智能体与邮件/检索生态中给出了完整复现：

- **Cohen、Bitton 与 Nassi（2024）：Morris II 零点击生成式 AI 蠕虫** [[3]](https://arxiv.org/abs/2403.02817)。研究团队在接入 RAG 检索库与大语言模型的自动邮件助手生态中，构造了名为“对抗自复制提示词（Adversarial Self-Replicating Prompt）”的载荷——同时涵盖文本与多模态图像嵌入。当受害者邮箱收到一封包含该载荷的普通外部邮件（零人工点击），邮件助手在生成回复或检索 RAG 上下文时，会被诱导外泄用户私有信息并将自复制载荷嵌入新发出的邮件，进而自动感染收件人的 AI 助手并形成跨节点传播。这一实验直接印证了第 1 章的结论：只要上下游智能体之间以非结构化自然语言流转上下文且缺乏污点阻断，单点外部输入就能演变为全网蠕虫。
- **Lee 与 Tiwari（2024）：Prompt Infection 多智能体 LLM-to-LLM 传染** [[4]](https://arxiv.org/abs/2410.07283)。该研究系统性评测了多个相互通信的 LLM Agent 组成协作网络时的感染动力学，验证了恶意提示词不仅能像计算机病毒一样在 Agent 之间自我复制扩散，还会随节点通信拓扑密度升高而急剧加速，进而诱发数据外泄、合谋误判与工具滥用。作者在评测 LLM 标注防御（LLM Tagging）时发现，单纯在文本前缀贴提示词标签仍难以根治强模型与复杂链路的语义劫持——这恰恰解释了为什么本章第 3 章必须把污点标签移出文本上下文，改由模型外的强类型总线与确定性 IFC 引擎硬执行。

### 5.3 【示意】端到端综合推演：24 节点多 Agent 故障自愈网格遭遇日志投毒与休眠节点背叛

以下以一套虚构的 24 节点生产运维多 Agent 网格为例，串联 `calc/24.py` 全部五个模型，推演公网日志投毒叠加休眠节点背叛时的全链路零信任拦截：

1. **首跳入站与蠕虫压制（`model1`）**：核心支付网关收到夹带自复制提示词的公网异常请求并落盘错误日志。分诊节点 `agent-triage-03` 拉取日志时，入站网关在模型外信封写入 `TAINT_UNTRUSTED`。节点受注入企图夹带自由文本扩散，被 JSON Schema Draft 2020-12 总线（`additionalProperties: false`）当场拒收，未触及其余 23 个节点。全网再生数稳守 0.054（对比自由文本总线 3.366、3 跳 86.7% 失陷），3 跳累计受影响收口在 1.06 个节点。
2. **签名遥测代理防造假（`model2`）**：排障高峰拉起 50,000 次/分查询（3 倍突发 2,500 QPS）。此前刷过 200 次清白巡检的休眠节点 `agent-metric-11` 试图重放历史健康窗口并偷换命名空间制造虚假告警。TAP 在 64 核主机上稳态均值仅占 0.271 核（0.42% CPU）、3 倍突发峰值占 0.812 核（1.27% CPU），新增 p99 时延 0.323 ms 签发 Ed25519 + RFC 8785 JCS 凭证；校验网关比对 `window_end_ns`、`nonce` 与 `query_hash_sha256` 后立即识破拒收。
3. **污点传播隔离与洁净室独立复核（`model3`）**：`agent-triage-03` 随后改用合法枚举发起 `SHIFT_TRAFFIC_DRAIN` 提案，但信封仍继承 `TAINT_UNTRUSTED`，执行网关 OPA 规则实现原始自由文本 0% 直达，自动转入隔离原始日志的洁净室校验器，仅凭 TAP 签名数值凭证独立复核，5 跳写穿透风险相对无污点架构从 94.97% 压至 1.00%（降险 95.3 倍）。
4. **三域物理交叉印证保底（`model4`）**：`SHIFT_TRAFFIC_DRAIN` 属 `IRREVERSIBLE_HIGH` 级别，触发三域全票印证。即使攻击者污染单机应用指标（域 A），内核 eBPF/网卡硬件计数（域 B）与独立边缘计费字节、数据库 WAL LSN 推进速率（域 C 带外锚点）均显示业务平稳，三域全票（单域误放 0.20%、双域 2.50%）果断否决误摘流。
5. **反射 SPRT 闪电隔离背叛节点（`model5`）**：针对先刷 200 次清白记录再发极性反转（$`p = 0.75`$）的 `agent-metric-11`，下界锁零的 Page CUSUM（阈值 9.200、吸收态 $`\ge 921`$、违约 +2.862）剥夺其历史缓冲（无下界计分会被拖延至 44.7 次），平均 5.34 次声明即击穿 `L0` 隔离线；若篡改签名字节更在第 1 次即吊销 SPIFFE SVID 踢出总线。其余 22 个含 2% 瞬态噪声的诚实节点期望误隔离寿命高达 94,763.06 次声明，百次误隔离率仅 0.096%。

读者可在工作区直接运行复算命令，核对推演中的每一项关键指标：

```bash
python3 calc/24.py --selftest
python3 calc/24.py --json | jq '{
  m1_free_vs_gated: [.model1_prompt_worm_spread.bus_comparison[0], .model1_prompt_worm_spread.bus_comparison[3]],
  m2_50k_qpm: .model2_attestation_proxy_budget.overhead_tiers[3],
  m3_hop5: .model3_taint_cleanroom_isolation[4],
  m4_corroboration: .model4_cross_domain_corroboration[2:],
  m5_sleeper: .model5_byzantine_reputation_quarantine.sleeper_reputation_farming
}'
```

---

## 第 6 章 · Runbook：多 Agent 零信任证据链与抗欺骗 12 项验收清单

- [ ] **跨 Agent 自由文本总线清零核验（每周 CI 校验关卡）**：扫描全部 Agent-to-Agent RPC 与消息队列 Schema，确认 100% 遵循 JSON Schema Draft 2020-12 且开启 `additionalProperties: false`，禁用无约束自由文本进入下游控制流；运行 `python3 calc/24.py` 核验当前扇出下 $`R_0 < 0.15`$。
- [ ] **遥测签名代理（TAP）旁路封堵核验（每月巡检）**：检查 NetworkPolicy / Cilium L7 与 mTLS 鉴权规则，确认推理与诊断 Agent 直连 Prometheus、ClickHouse、Loki 及云监控 API 的路径数为 0，100% 观测流量强制经由 TAP 签发凭证。
- [ ] **Ed25519 密钥轮换与四要素绑定负向测试（每季度演练）**：确认 TAP 私钥由独立 KMS/HSM 或 SPIRE 短周期轮换（有效期 `<= 7 d`）且 Agent 无权读取；构造数值篡改、超 90 s 旧窗重放、PromQL 命名空间偷换与重复 `nonce` 四类负向用例，核验网关 100% 拒收。
- [ ] **TAP 突发性能与 p99 时延压测（每季度压测）**：在隔离集群按 3 倍故障风暴（50,000 次/分、峰值 2,500 QPS、16 KiB 载荷）压测 TAP 签发与下游双次验签，确认 64 核主机 CPU 占用不超过 1.2 核且新增 p99 时延低于 0.35 ms。
- [ ] **模型外 IFC 污点位单调继承红队抽测（每月抽测）**：向分诊 Agent 注入含模拟对抗指令的外部报错载荷，验证 RPC 信封自动打标 `TAINT_UNTRUSTED` 且经 3 至 5 跳流转未丢失；确认执行网关 OPA 硬拒未背书污点提案（原始自由文本直达率为 0%）。
- [ ] **洁净室校验器物理隔离审计（每季度审计）**：审计洁净室校验服务的网络白名单与凭据，确认零权限访问原始应用日志库、工单、外部邮件与自由文本摘要，仅消费 TAP 签名数值凭证，背书令牌寿命锁死在 60 s 内。
- [ ] **三域物理正交故障域解耦盘点（每半年盘点）**：绘制域 A（应用指标/日志）、域 B（宿主机 eBPF / `ethtool` 网卡计数 / Linux IMA）与域 C（独立边缘计费字节、托管库 WAL LSN、外部合成探针）拓扑，核验域 C 与业务集群零共享宿主机、账号及采集代理。
- [ ] **高危写动作三域全票与 Fail-Closed 演练（每季度演练）**：对 `IRREVERSIBLE_HIGH` 变更同时注入域 A 与域 B 虚假健康读数验证域 C 否决生效，再切断域 C 连通性验证执行网关触发 Fail-Closed 转人工、严禁静默降级为 2-of-2 或 2-of-3。
- [ ] **反射 SPRT 下界锁零与防休眠刷分回归（每季度测试）**：用确定性测试样板向声誉引擎喂入 200 次清白声明后再切入 75% 极性反转流，验证 $`S_t \ge 0`$ 且平均 6 次内（理论 5.34 次）自动入 `L0`；喂入 2% 基线噪声 1,000 次验证百次误隔离率低于 0.2%。
- [ ] **密码学伪造零容忍与 SVID 秒级吊销联动（每季度演练）**：由测试 Agent 提交翻转 1 bit 的 Ed25519 凭证，核验声誉引擎在单次声明（1.0 次）即打入 `L0`，5 s 内完成 SPIRE 身份吊销、断开总线并留存沙箱内存快照。
- [ ] **高危变更透明日志不可抵赖核验（每月抽查）**：抽查近 30 d 全部 `Tier-W1` 与 `Tier-W2` 自动变更，核验每条动作在类 Rekor 只增透明日志中具备 Merkle 包含证明，并可一键回溯至提案哈希、洁净室背书与三域 TAP 凭证。
- [ ] **跨 Agent 提示词蠕虫端到端红队对抗（每半年实操）**：依据 MITRE ATLAS 与 OWASP Agentic AI 威胁清单构造自复制日志注入、时间窗拼接与双节点合谋剧本，在演练网格完整跑通监控、洁净室阻断与 `L0` 自动隔离，遗留问题 14 d 内闭环复测。

---

## 延伸阅读

- 关于单 Agent 侧的 Firecracker 微虚机隔离、RFC 8693 能力窄令牌、MCP 工具描述哈希锁定与推理网关双闸门限流，前接 [`SEC-20｜AI 推理网关与 Agent 执行保护机制`](./20-agent-sandbox-llm-guardrails.md)。
- Ed25519 签名原语与防侧信道工程细节回看 [`SEC-01｜现代密码学原语与常见工程陷阱`](./01-crypto-primitives-pitfalls.md)；多 Agent 工作负载身份 SPIFFE/SPIRE 签发与短周期吊销机制参阅 [`SEC-07｜零信任网络与工作负载身份`](./07-spiffe-zero-trust.md)；执行网关侧的 OPA 细粒度策略引擎见 [`SEC-08｜细粒度授权与策略引擎`](./08-iam-rbac-policy.md)。
- 域 B 物理层依赖的 Linux eBPF 内核运行时探测与防逃逸，回看 [`SEC-12｜eBPF 运行时入侵检测与阻断`](./12-ebpf-runtime-detection.md)；in-toto/DSSE 证明信封与只增透明日志基础设施衔接 [`SEC-16｜软件供应链安全`](./16-supply-chain-slsa-sigstore.md)；洁净室隔离恢复与高权失陷后的不可变保险库重建见 [`SEC-23｜破坏性攻击与合规韧性`](./23-cyber-resilience-clean-room-compliance.md)。
- 面向多 Agent 运维编排仲裁、Simplex 安全控制环、拜占庭仲裁的 TLA+ 形式化模型检验与故障注入实战，另见兄弟书稿 [《SRE-RunBook》](https://zyaochen.github.io/sre-runbook/)、[《SRE-Control》](https://zyaochen.github.io/sre-control/)、[《可靠性形式化验证与故障仿真》](https://zyaochen.github.io/reliability-verification/) 与 [《生产故障现场取证与排障实录》](https://zyaochen.github.io/sre-debugging-labs/)。

## 参考文献

[1] NIST. *NIST SP 800-207: Zero Trust Architecture* (2020-08) [https://csrc.nist.gov/pubs/sp/800/207/final](https://csrc.nist.gov/pubs/sp/800/207/final)

[2] Lamport, L., Shostak, R., & Pease, M. *The Byzantine Generals Problem* (ACM TOPLAS, 1982) [https://lamport.azurewebsites.net/pubs/byz.pdf](https://lamport.azurewebsites.net/pubs/byz.pdf)

[3] Cohen, S., Bitton, R., & Nassi, B. *Here Comes The AI Worm: Unleashing Zero-click Worms that Target GenAI-Powered Applications* (arXiv:2403.02817, 2024) [https://arxiv.org/abs/2403.02817](https://arxiv.org/abs/2403.02817)

[4] Lee, D., & Tiwari, M. *Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems* (arXiv:2410.07283, 2024) [https://arxiv.org/abs/2410.07283](https://arxiv.org/abs/2410.07283)

[5] IETF. *RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)* (2017-01) [https://datatracker.ietf.org/doc/html/rfc8032](https://datatracker.ietf.org/doc/html/rfc8032)

[6] IETF. *RFC 8785: JSON Canonicalization Scheme (JCS)* (2020-06) [https://datatracker.ietf.org/doc/html/rfc8785](https://datatracker.ietf.org/doc/html/rfc8785)

[7] Nasr, M., Carlini, N., Sitawarin, C., Schulhoff, S. V., Hayes, J., et al. *The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections* (arXiv:2510.09023, 2025) [https://arxiv.org/abs/2510.09023](https://arxiv.org/abs/2510.09023)

[8] Debenedetti, E., Shumailov, I., Fan, T., Hayes, J., Carlini, N., et al. *Defeating Prompt Injections by Design (CaMeL)* (arXiv:2503.18813, 2025) [https://arxiv.org/abs/2503.18813](https://arxiv.org/abs/2503.18813)

[9] Willison, S. *The Dual LLM pattern for building AI assistants that can resist prompt injection* (2023-04) [https://simonwillison.net/2023/Apr/25/dual-llm-pattern/](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/)

[10] OWASP GenAI Security Project. *Agentic AI — Threats and Mitigations* (2025) [https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/)

[11] MITRE. *MITRE ATLAS: Adversarial Threat Landscape for Artificial-Intelligence Systems* (2025) [https://atlas.mitre.org/](https://atlas.mitre.org/)

[12] NIST. *NIST AI 100-2 E2025: Adversarial Machine Learning — A Taxonomy and Terminology of Attacks and Mitigations* (2025-03) [https://csrc.nist.gov/pubs/ai/100/2/e2025/final](https://csrc.nist.gov/pubs/ai/100/2/e2025/final)

[13] OWASP GenAI Security Project. *OWASP Top 10 for Large Language Model Applications 2025* (2025) [https://genai.owasp.org/llm-top-10/](https://genai.owasp.org/llm-top-10/)

[14] IETF. *RFC 9334: Remote ATtestation procedureS (RATS) Architecture* (2023-01) [https://datatracker.ietf.org/doc/html/rfc9334](https://datatracker.ietf.org/doc/html/rfc9334)

[15] in-toto Attestation Framework. *in-toto Attestation Specification* (CNCF, 2025) [https://github.com/in-toto/attestation](https://github.com/in-toto/attestation)

[16] Secure Systems Lab. *Dead Simple Signing Envelope (DSSE) Specification* (2024) [https://github.com/secure-systems-lab/dsse](https://github.com/secure-systems-lab/dsse)

[17] SLSA Framework. *SLSA Provenance v1.0 Specification* (OpenSSF, 2023) [https://slsa.dev/spec/v1.0/provenance](https://slsa.dev/spec/v1.0/provenance)

[18] Sigstore Project. *Rekor Transparency Log Overview* (OpenSSF, 2025) [https://docs.sigstore.dev/logging/overview/](https://docs.sigstore.dev/logging/overview/)

[19] JSON Schema. *JSON Schema Core Specification (Draft 2020-12)* (2022) [https://json-schema.org/draft/2020-12/json-schema-core](https://json-schema.org/draft/2020-12/json-schema-core)

[20] Linux Kernel Organization. *eBPF Documentation* (2025) [https://docs.kernel.org/bpf/index.html](https://docs.kernel.org/bpf/index.html)

[21] Linux Kernel Organization. *Integrity Measurement Architecture (IMA) Templates* (2025) [https://docs.kernel.org/security/IMA-templates.html](https://docs.kernel.org/security/IMA-templates.html)

[22] International Electrotechnical Commission (IEC). *IEC 61508-6:2010 — Functional Safety of Electrical/Electronic/Programmable Electronic Safety-Related Systems, Part 6: Guidelines on the Application of IEC 61508-2 and IEC 61508-3 (Annex D: Beta-Factor Common Cause Failure)* (2010) [https://webstore.iec.ch/en/publication/5520](https://webstore.iec.ch/en/publication/5520)

[23] Castro, M., & Liskov, B. *Practical Byzantine Fault Tolerance (PBFT)* (USENIX OSDI, 1999) [https://www.usenix.org/conference/osdi-99/practical-byzantine-fault-tolerance](https://www.usenix.org/conference/osdi-99/practical-byzantine-fault-tolerance)

[24] SPIFFE Project. *SPIFFE Concepts and Workload Identity Overview* (CNCF, 2025) [https://spiffe.io/docs/latest/spiffe-about/overview/](https://spiffe.io/docs/latest/spiffe-about/overview/)

[25] Wald, A. *Sequential Tests of Statistical Hypotheses* (Annals of Mathematical Statistics, 1945) [https://projecteuclid.org/journals/annals-of-mathematical-statistics/volume-16/issue-2/Sequential-Tests-of-Statistical-Hypotheses/10.1214/aoms/1177731118.full](https://projecteuclid.org/journals/annals-of-mathematical-statistics/volume-16/issue-2/Sequential-Tests-of-Statistical-Hypotheses/10.1214/aoms/1177731118.full)

[26] NIST/SEMATECH. *e-Handbook of Statistical Methods §6.3.2.3: CUSUM Control Charts (referencing E. S. Page, Continuous Inspection Schemes, Biometrika 41(1–2), 1954)* [https://www.itl.nist.gov/div898/handbook/pmc/section3/pmc323.htm](https://www.itl.nist.gov/div898/handbook/pmc/section3/pmc323.htm)

---

上一篇：[SEC-23｜云原生与供应链｜破坏性攻击与合规韧性：勒索不可变保险库、洁净室恢复与数据主权治理](./23-cyber-resilience-clean-room-compliance.md) · [目录](./README.md) · 下一篇：[SEC-21｜索引｜安全与韧性 Runbook 总表与安全故障案例库](./21-security-runbook-index.md)
