# SEC-22｜索引｜安全工程算术速查：七组公式、适用条件与复算脚本

> 许多安全引发的线上故障源于未核算容量与边界：把 `64-bit` 随机 IV 当 `96-bit` 用、忽略 `4000` 实例冷启动在 `2 s` 内超出假设的 `1500 QPS` KMS 配额预算，或让 `4` 个串联 `Fail` 准入超时 `10 s` 积压 `500` 请求锁死 API Server。在 `1e-6` 基率下，运维团队还会被日均 `10,000.0` 条误报淹没。本篇将 `SEC-01`–`SEC-20` 的 `20` 条核心公式与 `SEC-23` 增补的 `2` 条勒索韧性公式（`worm_dwell`、`cleanroom_rto`，共 `22` 个子命令）固化为可复算脚本 `tools/arith.py`，并配齐 `21` 篇正文的逐章独立算例脚本 `calc/01.py`–`calc/20.py` 与 `calc/23.py`，用于评审前十分钟核算安全容量与防自锁底线。

## 核心结论

- **脱离适用前提套安全公式比不估算更危险**。生日界要求 CSPRNG 均匀随机，快照克隆复用种子则首包即 `100%` 碰撞；日均 `1e8` 事件、基率 $`p = 10^{-6}`$ 时，即便 `TPR=99%`、`FPR=0.01%`，贝叶斯 `PPV` 也仅 `0.98%`。
- **稳态均值掩盖不了冷启动、断连重签与硬上限引发的数十倍尖峰**。缓存 `300 s` DEK 将 `500,000 op/s` 对 KMS 的稳态调用压至 `13.33 QPS`（降 `37,500` 倍），但 `4000` 实例 `2 s` 冷启动会打出 `2000 QPS`，达假设的 `1500 QPS` 单密钥池预算的 `133.3%`。同样地，`50k` Pod 续签 `3600 s` SVID 稳态仅 `27.78 sign/s`，`30 s` 同步重签飙至 `1666.7 sign/s`。
- **密钥强度按 `bit` 指数计，内存用二进制 `KiB/MiB/GiB`（$`2^{10}`$），链路与归档用十进制 `Mbps/GB/TB`（$`10^9`$）**。`50,000 ev/s`、`600 B` 审计流 `5x` 压缩留存 `180` 天为 `93.31 TB`（二进制 `84.87 TiB`）。`64 MiB` 张量经 `56 GB/s` 裸传需 `1.198 ms`，按示意参数 `14 GB/s` 叠 GPU TEE 弹跳升至 `6.027 ms`（慢 `5.03x`），按 NVIDIA 白皮书 H100 加密受限带宽约 `4 GB/s` 估算则约 `18.0 ms`。
- **安全控制面串联越多、超时越长，自锁风险呈乘积放大**。`4` 个 `99.9%` 的 `Fail` Webhook 串联后可用性跌至 `99.6006%`；挂死 `10 s` 在 `50 QPS` 下积压 `500` 请求，按未启用 APF 时的旧式 `200` 写并发上限估算达 `250.0%`，在 APF 默认开启时则会占满所属优先级的并发席位。

仓库内置 `tools/arith.py` 仅依赖标准库，`22` 个子命令（含 `SEC-23` 勒索与洁净室韧性扩展 `2` 条）及 `21` 份逐章独立算例脚本（`calc/01..20.py`、`calc/23.py`）路由如下：

| 组 | 子命令与参数签名 | 核心输出 | 失效与警戒拐点 | 主篇章 |
|---|---|---|---|---|
| 一 | `birthday <bits> <count> [p]` | 碰撞率、$`\log_2 P`$、$`q_{\max}`$ | 种子克隆失效；`96-bit` 严守 $`2^{32}`$ 红线 | [SEC-01](./01-crypto-primitives-pitfalls.md) |
| 一 | `entropy <len> <alpha> <rate>` | 比特熵、期望破解秒/年 | 人造口令非均匀；须叠 Argon2id | [SEC-01](./01-crypto-primitives-pitfalls.md) |
| 一 | `pqc_size <base> <pqc> [mss] [iw]` | 总字节、倍率、段数、额外 RTT | 超 `IW10`（`14,600 B`）多付往返 | [SEC-01](./01-crypto-primitives-pitfalls.md) |
| 二 | `tls_cpu <conn> <us> <gbps> [cpb] [ghz]` | 握手核、AEAD 核、总核数 | 禁复用或 `RSA-4096` 核数暴涨 | [SEC-02](./02-tls-mtls-handshake.md) |
| 二 | `cert_window <h> [frac] [ret_h] [skew]` | 续期点、余量 `h`、重试次数 | `47` 天证书重试窗口缩至 `62` 次 | [SEC-04](./04-cert-rotation-outages.md) |
| 二 | `ocsp_storm <hs> <hit%> [n] [c] [ref]` | 穿透/刷新 QPS、回源削减比 | Stapling 失效率升至 `5%` 冲垮 CA | [SEC-03](./03-pki-ca-revocation.md) |
| 二 | `kms_envelope <ops> <m> <ttl> [w] [q]` | 稳态/冷启 QPS、配额占比 | 全量重启冷启动超 `10%` 配额预算 | [SEC-05](./05-kms-hsm-envelope.md) |
| 三 | `jwt_window <u> <qps> <ttl> [vn] [jttl]` | 暴露秒数、IdP QPS、减负比 | 随机未知 `kid` 无冷却锁压垮 IdP | [SEC-06](./06-authn-oidc-token.md) |
| 三 | `spiffe_renew <w> <ttl> [frac] [burst]` | 续签秒数、稳态与突发 `sign/s` | 重连无随机抖动触发 `60x` 洪峰 | [SEC-07](./07-spiffe-zero-trust.md) |
| 三 | `vault_lease <p> <k> <ttl> [max] [frac]` | 租约数、续租 QPS、角色 `DDL/s` | 齐撞 `max_ttl` 引发系统表锁风暴 | [SEC-09](./09-secrets-vault-ha.md) |
| 四 | `base_rate <p> <tpr> <fpr> [ev_day]` | 精确率 `PPV`、日真阳/误报 | 基率 `< 1e-5` 单规则 `PPV < 10%` | [SEC-12](./12-ebpf-runtime-detection.md) |
| 四 | `ebpf_budget <ev_s> <ns> <cores>` | 核数、CPU 占比、`2%` 事件上限 | 挂 `read/write` 事件率暴涨拖慢节点 | [SEC-12](./12-ebpf-runtime-detection.md) |
| 四 | `audit_storage <ev> <b> <comp> <days>` | `MB/s`、日 `GB`、WORM `TB/TiB` | 须攒大块归档并先过脱敏门禁 | [SEC-13](./13-bastion-ssh-audit.md) |
| 五 | `webhook_avail <n> <a> [to] [qps] [cap]` | 串联可用性、积压并发、饱和度 | 超 `200` 上限且未豁免系统空间自锁 | [SEC-15](./15-admission-webhook-resilience.md) |
| 五 | `vuln_mttr <b_h> <w> <rate> [bake]` | 滚动 `h`、全量 `MTTR`、平均暴露 | 缺 SBOM 找包约 `12 h`；快滚防雪崩 | [SEC-16](./16-supply-chain-slsa-sigstore.md) |
| 六 | `redos <len> [step_ns] [lin_ns]` | 回溯 `s`、线性 `us`、减速比 | 嵌套量词 `n >= 28` 单核冻结超秒级 | [SEC-17](./17-waf-bot-edge-guardrails.md) |
| 六 | `token_bucket <r> <burst> <in_rps>` | 吸收窗 `s`、丢弃率、放行 `RPS` | 多网关独立内存桶会乘节点数放大 | [SEC-17](./17-waf-bot-edge-guardrails.md) |
| 七 | `tee_io <mib> <pcie> <bounce> [us]` | 原生/TEE `ms`、有效带宽、倍率 | 碎张量受 `35 us` 与弹跳拷贝主导 | [SEC-18](./18-confidential-computing-gpu.md) |
| 七 | `weight_exfil <b_p> <b> <mbps> [gib]` | 权重 `GB`、外泄 `h`、告警分 | 公网直连对象存储令外泄缩至分钟级 | [SEC-19](./19-model-supply-weight-security.md) |
| 七 | `llm_quota <slots> <tok> <v> <tpm>` | 占槽 `s`、`RPS`、并发槽与占比 | 不限并发槽会被单租户长文本挤空 | [SEC-20](./20-agent-sandbox-llm-guardrails.md) |
| 扩展 | `worm_dwell <tb> <days> [c] [ch%] [tr] [p]` | 保险库 `TB`、相对 `30 d` 倍率、月费、可覆潜伏 | 留存低于潜伏加研判窗令最早快照带毒 | [SEC-23](./23-cyber-resilience-clean-room-compliance.md) |
| 扩展 | `cleanroom_rto <n> [m] [sgb] [sb] [rtb] [rb] [b] [w]` | 探测轮次、检索/还原/观察总 RTO（`h/d`） | 未缓存复核或线性扫 `85 d` 致 RTO 崩至 `11.2 d` | [SEC-23](./23-cyber-resilience-clean-room-compliance.md) |
| 逐章 | `python3 calc/01..20.py --selftest`（`--json`） | `SEC-01`–`SEC-20` 逐章四模型全量定量复算 | 覆盖正文表、图与公式，逐项严格对账 | [SEC-01](./01-crypto-primitives-pitfalls.md)–[SEC-20](./20-agent-sandbox-llm-guardrails.md) |
| 专项 | `python3 calc/23.py --selftest`（`--json`） | `SEC-23` 全部五个韧性、加密擦除与主权模型 | 含 KMS `7–30 d`、Tier-0、DEK 表与抑制列表 | [SEC-23](./23-cyber-resilience-clean-room-compliance.md) |

---

## 第 1 章 · 第一组：密码学原语安全界与后量子分片算术（`birthday` / `entropy` / `pqc_size`）

### 1.1 随机 Nonce 生日碰撞界与密钥轮换上限（`birthday`）

- **① 数学表达式**：对称 AEAD 使用均匀随机 $`b`$-bit Nonce（空间 $`2^b`$），同把 DEK 加密 $`q`$ 次的碰撞概率 $`P_{\text{coll}}`$ 与容忍上限 $`P_{\text{target}}`$（默认 $`2^{-32}`$）对应的安全次数 $`q_{\max}`$ 为 [[1]](https://doi.org/10.6028/NIST.SP.800-38D)：

$$
P_{\text{coll}}(b, q) = 1 - \exp\!\left(-\frac{q(q - 1)}{2 \times 2^b}\right), \qquad q_{\max} = \left\lfloor \sqrt{-2 \times 2^b \ln(1 - P_{\text{target}})} \right\rfloor
$$

- **② 物理口径**：AES-GCM 同密钥复用一次 Nonce 即泄露密钥流并可恢复认证子密钥 $`H`$ 伪造密文。如下图所示，`64-bit` 随机 IV（`bits = 64`）加密 `4,294,967,296`（`2^32`）次碰撞率高达 `39.35%`（`2^-1.35`），`2^-32` 安全上限仅 `92,681` 次，不宜随机生成（海量随机写换 `192-bit` XChaCha20）。`96-bit` 随机 Nonce（`bits = 96`）的 `2^-32` 数学上限为 `6,074,001,000` 次，SP 800-38D 将强制轮换红线锁在 `4,294,967,296` 次（碰撞率 `1.164e-10` 即 `2^-33.00`）。

![AES-GCM 96 位随机 Nonce 满 2^32 次触碰碰撞红线](assets/22-security-arithmetic/fig-01.svg)

- **③ 适用与失效边界**：仅限 CSPRNG 独立均匀抽取。快照回滚或早期熵枯竭会导致首包 `100%` 碰撞；TLS 1.3 采用 `64-bit` 单调包序号异或静态 IV [[5]](https://datatracker.ietf.org/doc/html/rfc8446)，无生日碰撞；多实例共享静态 DEK 随机写须按全集群总次数 $`\sum q_i \le 2^{32}`$ 轮换。
- **④ 复算与输出**（见 [SEC-01](./01-crypto-primitives-pitfalls.md)、[SEC-05](./05-kms-hsm-envelope.md)）：

```bash
$ python3 tools/arith.py birthday 96 4294967296
collision prob 1.164e-10 (2^-33.00), safe limit q_max=6,074,001,000

$ python3 tools/arith.py birthday 64 4294967296
collision prob 3.935e-01 (2^-1.35), safe limit q_max=92,681
```

### 1.2 密钥空间信息熵与离线暴力穷举期望时间（`entropy`）

- **① 数学表达式**：长度 $`L`$、字符集大小 $`A`$ 的均匀随机凭据，面对离线穷举速率 $`R_{\text{guess}}`$（次/秒）时，香农熵 $`H`$（`bits`）与遍历半数空间的期望破解耗时 $`T_{\text{mean}}`$（`s`）为 [[2]](https://pages.nist.gov/800-63-3/sp800-63b.html)：

$$
H = L \log_2 A, \qquad T_{\text{mean}} = \frac{2^{H - 1}}{R_{\text{guess}}}
$$

- **② 物理口径**：`8` 位大小写数字串（$`A = 62`$）仅 `47.63 bits` 熵，在 `1 TH/s`（`1e12`）离线算力下平均 `109.2 s` 即破。`12` 位 Base64url（$`A = 64`$）达 `72.00 bits`（期望 `74.82 years`），机读 Token 统一取 `>= 22` 位 Base64url（`132.00 bits`）或 `128–256 bit` 随机字节。
- **③ 适用与失效边界**：人造口令受词典模式制约真实熵仅 `20–30 bits`，不可套用 $`L \log_2 A`$；存储人类口令需加 Argon2id 内存硬化，按所配内存与迭代参数成数量级压低 $`R_{\text{guess}}`$；切勿用网关在线限流替弱静态密钥辩护。
- **④ 复算与输出**（见 [SEC-01](./01-crypto-primitives-pitfalls.md)、[SEC-06](./06-authn-oidc-token.md)）：

```bash
$ python3 tools/arith.py entropy 12 64 1e12
entropy 72.00 bits, mean crack 2.361e+09 s (74.82 years)

$ python3 tools/arith.py entropy 8 62 1e12
entropy 47.63 bits, mean crack 1.092e+02 s (0.00 years)
```

### 1.3 后量子混合握手报文膨胀与 TCP 初始拥塞窗口（`pqc_size`）

- **① 数学表达式**：传统握手 $`B_{\text{base}}`$ 叠后量子增量 $`B_{\text{pqc}}`$，在 $`\text{MSS} = 1460\text{ B}`$、$`\text{IW} = 10`$ 下，总体积、段数与额外往返为 [[3]](https://doi.org/10.6028/NIST.FIPS.203) [[4]](https://datatracker.ietf.org/doc/html/rfc9954)：

$$
B_{\text{tot}} = B_{\text{base}} + B_{\text{pqc}}, \qquad S_{\text{seg}} = \left\lceil \frac{B_{\text{tot}}}{\text{MSS}} \right\rceil, \qquad \Delta \text{RTT} = \max\!\left(0,\; \left\lceil \frac{S_{\text{seg}}}{\text{IW}} \right\rceil - 1\right)
$$

- **② 物理口径**：`X25519MLKEM768` 中 `ML-KEM-768` 公钥 `1184 B` + 密文 `1088 B` 增 `2272 B`，叠 `2200 B` 后总计 `4472 B`（`2.03x`、`4` 段），未超 `IW10`（`14,600 B`），为 `+0 extra IW10 RTT`。需注意 `IW10` 只约束服务端首轮发出的字节，`ClientHello` 不受它限制，把双向字节合在一起算只是粗估，实际往返数以抓包实测为准。若再把三级证书与握手签名全换 `ML-DSA-65`（连同混合密钥份额净增约 `13,200 B`），合计达 `15,400 B`（`7.00x`、`11` 段），按双向合算粗估多付 `+1 extra IW10 RTT`。
- **③ 适用与失效边界**：一些中间件、负载均衡器默认 `ClientHello` 只占一个包，混合份额把它撑过单包 `1460 B`（约 `1600–1800 B`、`2` 段）时可能断连；弱网丢包 `> 1%` 时多段并发重传会使尾延迟高于零丢包模型；QUIC 首包还受 `3x` 反放大字节限制。
- **④ 复算与输出**（见 [SEC-01](./01-crypto-primitives-pitfalls.md)、[SEC-02](./02-tls-mtls-handshake.md)）：

```bash
$ python3 tools/arith.py pqc_size 2200 2272 1460 10
total 4472 B (2.03x), 4 TCP segments, +0 extra IW10 RTT

$ python3 tools/arith.py pqc_size 2200 13200 1460 10
total 15400 B (7.00x), 11 TCP segments, +1 extra IW10 RTT
```

---

## 第 2 章 · 第二组：TLS 握手开销、证书续期窗口与吊销/KMS 风暴（`tls_cpu` / `cert_window` / `ocsp_storm` / `kms_envelope`）

### 2.1 TLS 终端非对称握手与对称记录层 CPU 核数预算（`tls_cpu`）

- **① 数学表达式**：设每秒新建连接 $`\lambda_{\text{conn}}`$、单次私钥签名耗时 $`t_{\text{sign}}`$（`μs`）与密文吞吐 $`B_{\text{gbps}}`$（`Gbps`）。结合 AEAD 每字节周期 $`c_{\text{aead}}`$（`cpb`）与主频 $`f_{\text{ghz}}`$（`GHz`），核数拆解为 [[5]](https://datatracker.ietf.org/doc/html/rfc8446)：

$$
C_{\text{hs}} = \lambda_{\text{conn}} \times \frac{t_{\text{sign}}}{10^6}, \qquad C_{\text{rec}} = \frac{(B_{\text{gbps}} \times 10^9 / 8) \times c_{\text{aead}}}{f_{\text{ghz}} \times 10^9}, \qquad C_{\text{tot}} = C_{\text{hs}} + C_{\text{rec}}
$$

- **② 物理口径**：`3.0 GHz` 核心开启 AES-NI 跑 `AES-128-GCM`，按约 `1.2 cpb` 估算 `40 Gbps` 仅耗 `2.00 cores`；作为对照，Intel 白皮书在 Westmere 上实测 AES-128 CTR 为 `1.38 cpb`，按它算约 `2.30 cores`。配 `ECDSA P-256`（`35 μs`）接 `10,000 conn/s` 新连接仅占 `0.35 cores`（总 `2.35 cores`）；退回 `RSA-4096`（按 `RSA-2048` 约 `450 μs` 的 `4` 倍估算取 `1800 μs`）则握手飙至 `18.00 cores`（总 `20.00 cores`）。
- **③ 适用与失效边界**：双向 mTLS 须在 $`t_{\text{sign}}`$ 叠加上对端证书链验签耗时（`+40–90 μs`）；STEK 轮换失步令 Session 复用失效会让 $`\lambda_{\text{conn}}`$ 瞬时跳涨。按 `SEC-02` 的示意场景，恢复率从 `85%` 跌到 `10%` 时，完整握手占比由 `15%` 升到 `90%`，增幅约 `6x`。
- **④ 复算与输出**（见 [SEC-02](./02-tls-mtls-handshake.md)）：

```bash
$ python3 tools/arith.py tls_cpu 10000 35 40 1.2 3.0
handshake 0.35 cores + AEAD record 2.00 cores = 2.35 cores

$ python3 tools/arith.py tls_cpu 10000 1800 40 1.2 3.0
handshake 18.00 cores + AEAD record 2.00 cores = 20.00 cores
```

### 2.2 自动化证书续期水线、时钟偏置与重试余量（`cert_window`）

- **① 数学表达式**：证书寿命 $`L_{\text{h}}`$（`h`）、剩余比例 $`\alpha`$ 续期、重试间隔 $`I_{\text{retry}}`$（`h`）与最大时钟偏置 $`\delta_{\text{skew}}`$（`min`）下的触发点、断流余量与最大重试数为 [[6]](https://datatracker.ietf.org/doc/html/rfc8555)：

$$
T_{\text{renew}} = L_{\text{h}}(1 - \alpha), \qquad M_{\text{h}} = \max\!\left(0,\; L_{\text{h}} \alpha - \frac{\delta_{\text{skew}}}{60}\right), \qquad N_{\text{retry}} = \left\lfloor \frac{M_{\text{h}}}{I_{\text{retry}}} \right\rfloor
$$

- **② 物理口径**：如下图所示，取剩余 `1/3`（`0.333333`）、`6 h` 重试与 `5 min` 偏置时，`90` 天（`2160 h`）证书在 `1440.0 h` 触发续期，余量 `719.92 h`（`119` 次重试）。CA/B Forum SC-081v3 将公网证书自 `2029-03-15` 起缩至 `47` 天（`1128 h`）[[7]](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)，`752.0 h` 触发后余量缩至 `375.92 h`（`62` 次），超 `1128 h` 即硬过期断流。

![90 天证书剩 1/3 续期留出 719.92 小时与 119 次重试](assets/22-security-arithmetic/fig-02.svg)

- **③ 适用与失效边界**：监控必须拨测远端 TLS 端口真实 `notAfter`（防 Secret 已更新但网关未 Reload 内存证书）；CA 签发须将 `notBefore` 回拨 `>= 5 min` 吸收客户端慢钟。
- **④ 复算与输出**（见 [SEC-04](./04-cert-rotation-outages.md)）：

```bash
$ python3 tools/arith.py cert_window 2160 0.333333 6 5
renew at 1440.0 h, margin 719.92 h, 119 retries before expiry

$ python3 tools/arith.py cert_window 1128 0.333333 6 5
renew at 752.0 h, margin 375.92 h, 62 retries before expiry
```

### 2.3 OCSP Stapling 命中率与上游吊销查询雪崩（`ocsp_storm`）

- **① 数学表达式**：握手率 $`Q_{\text{hs}}`$、边缘 Stapling 命中率 $`h\%`$、$`N_{\text{edge}}`$ 节点托管 $`K_{\text{cert}}`$ 证书按 $`T_{\text{ref}}`$（`s`）刷新时，穿透流量、刷新流量与 CA 总负载为 [[8]](https://datatracker.ietf.org/doc/html/rfc6066)：

$$
Q_{\text{leak}} = Q_{\text{hs}}\!\left(1 - \frac{h\%}{100}\right), \qquad Q_{\text{ref}} = \frac{N_{\text{edge}} K_{\text{cert}}}{T_{\text{ref}}}, \qquad Q_{\text{tot}} = Q_{\text{leak}} + Q_{\text{ref}}
$$

- **② 物理口径**：`200,000 hs/s`、`500` 节点 × `200` 证书（`3600 s` 刷新），命中率 `99.5%` 时刷新仅 `27.78`、穿透 `1000.0`，CA 实受 `1027.8 QPS`（削减 `194.6x`）。若重启缓存全空（`0%`），`200027.8 QPS` 直击 CA 并拖死 Hard-Fail 客户端。
- **③ 适用与失效边界**：Nginx 默认首包懒加载会漏装订，冷启动须由守护进程预灌 OCSP DER；寿命 `<= 24 h` 的内部 SVID 或 `7` 天短期证书宜直接免除 OCSP。
- **④ 复算与输出**（见 [SEC-03](./03-pki-ca-revocation.md)）：

```bash
$ python3 tools/arith.py ocsp_storm 200000 99.5 500 200
responder 1027.8 QPS (leak 1000.0 + staple 27.78), 194.6x reduction

$ python3 tools/arith.py ocsp_storm 200000 0 500 200
responder 200027.8 QPS (leak 200000.0 + staple 27.78), 1.0x reduction
```

### 2.4 KMS 信封加密 DEK 缓存比与冷启动限流自锁（`kms_envelope`）

- **① 数学表达式**：加密率 $`Q_{\text{crypto}}`$、实例数 $`M`$、本地 DEK 寿命 $`T_{\text{dek}}`$（`s`）、冷启动窗口 $`W_{\text{cold}}`$（`s`）与账户配额 $`Q_{\text{quota}}`$ 下的稳态与突发水位为 [[9]](https://doi.org/10.6028/NIST.SP.800-57pt1r5)：

$$
Q_{\text{steady}} = \min\!\left(Q_{\text{crypto}},\; \frac{M}{T_{\text{dek}}}\right), \qquad Q_{\text{burst}} = \frac{M}{W_{\text{cold}}}, \qquad U_{\text{quota}} = \frac{Q_{\text{burst}}}{Q_{\text{quota}}} \times 100\%
$$

- **② 物理口径**：如下图所示，`500,000 op/s`（`500k op/s`）流量经 `4000` 实例缓存 `300 s` DEK 后，稳态 KMS 调用仅 `13.33 QPS`（降 `37,500` 倍）。但全量重启在 `2 s` 内齐发会打出 `2000 QPS`，达到本书算例假设的 `1500 QPS` 单密钥池预算的 `133.3%`（超出 `33.3%`），诱发健康检查失败与无限重启自锁；需说明 AWS KMS 对称密钥操作是区域共享配额（现行 `10,000`、`20,000` 或 `100,000 QPS`），并没有单密钥配额。

![DEK 缓存稳态降压 37,500 倍，冷启动齐发仍超配额 133.3%](assets/22-security-arithmetic/fig-03.svg)

- **③ 适用与失效边界**：按租户隔离 DEK 时分子须乘活跃租户数；避免把网络/DNS 基础设施的启动凭据塞进同一 KMS 依赖环，刷新须加随机抖动并控制滚动 `maxSurge`。
- **④ 复算与输出**（见 [SEC-05](./05-kms-hsm-envelope.md)、[SEC-14](./14-k8s-controlplane-security.md)）：

```bash
$ python3 tools/arith.py kms_envelope 500000 4000 300 2
steady 13.33 QPS (37,500x lower), cold burst 2000 QPS (133.3% quota)
```

---

## 第 3 章 · 第三组：身份令牌暴露窗口、SPIFFE 续签与 Vault 租约算术（`jwt_window` / `spiffe_renew` / `vault_lease`）

### 3.1 无状态 JWT 吊销盲区与 JWKS 控制面减负比（`jwt_window`）

- **① 数学表达式**：活跃用户 $`U_{\text{act}}`$、请求率 $`Q_{\text{req}}`$、JWT 寿命 $`T_{\text{jwt}}`$ 与 $`N_{\text{ver}}`$ 网关按 $`T_{\text{jwks}}`$ 缓存公钥时，平均暴露窗、IdP QPS 与内省减负比为 [[10]](https://datatracker.ietf.org/doc/html/rfc7519) [[11]](https://datatracker.ietf.org/doc/html/rfc7662)：

$$
E_{\text{exp}} = \frac{T_{\text{jwt}}}{2}, \qquad Q_{\text{idp}} = \frac{U_{\text{act}}}{T_{\text{jwt}}} + \frac{N_{\text{ver}}}{T_{\text{jwks}}}, \qquad R_{\text{red}} = \frac{Q_{\text{req}}}{Q_{\text{idp}}}
$$

- **② 物理口径**：`300,000`（`300k`）用户驱动 `150,000 QPS` 时，签 `300 s` JWT 配 `200` 网关 `600 s` JWKS 缓存可将 IdP 压至 `1000.33 QPS`（减负 `150.0x`），代价是注销后平均 `150.0 s` 暴露盲区。
- **③ 适用与失效边界**：验签库遇未知 `kid` 必须加 Singleflight 与未知 `kid` 冷却窗（单实例每 `60 s` 最多回源 `1` 次），防止伪造请求压垮 IdP；资金与改密等高敏操作须叠有状态黑名单二次校验。
- **④ 复算与输出**（见 [SEC-06](./06-authn-oidc-token.md)）：

```bash
$ python3 tools/arith.py jwt_window 300000 150000 300
mean exposure 150.0 s, IdP 1000.33 QPS (150.0x vs introspection)
```

### 3.2 SPIFFE/SPIRE 短周期工作负载证书稳态与重连风暴（`spiffe_renew`）

- **① 数学表达式**：$`W`$ 个工作负载、SVID 寿命 $`T_{\text{svid}}`$（`s`）、按比例 $`\beta`$ 续签与重连窗口 $`B_{\text{sync}}`$（`s`）下的稳态与突发签发率为 [[12]](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/)：

$$
T_{\text{every}} = \beta \, T_{\text{svid}}, \qquad Q_{\text{steady}} = \frac{W}{T_{\text{every}}}, \qquad Q_{\text{burst}} = \frac{W}{B_{\text{sync}}}
$$

- **② 物理口径**：`50,000`（`50k`）Pod 用 `3600 s` SVID 在半衰期（`1800 s`）轮换，稳态仅 `27.78 sign/s`；断链恢复 `30 s` 齐发重签则暴涨至 `1666.7 sign/s`。
- **③ 适用与失效边界**：叶子签发必须由中间 CA 内存私钥承接（禁逐张透传慢速 HSM 或直调云 KMS），并保留 SPIRE Agent 默认在半衰期上下 `±10%` 的随机抖动（`1800 s` 续期点打散到 `[1620 s, 1980 s]`）。
- **④ 复算与输出**（见 [SEC-07](./07-spiffe-zero-trust.md)）：

```bash
$ python3 tools/arith.py spiffe_renew 50000 3600 0.5 30
renew every 1800 s, steady 27.78 sign/s, boot burst 1666.7 sign/s
```

### 3.3 Vault 动态数据库凭据租约续期与 `max_ttl` 角色 DDL 冲击（`vault_lease`）

- **① 数学表达式**：$`P`$ 个 Pod 各持 $`k`$ 租约、`ttl` 为 $`T_{\text{ttl}}`$（按 $`\gamma = 2/3`$ 续租）、硬上限 `max_ttl` 为 $`T_{\max}`$ 时，活跃租约、续租 QPS 与数据库角色 `DDL/s` 为 [[13]](https://developer.hashicorp.com/vault/docs/concepts/lease)：

$$
L_{\text{act}} = P \times k, \qquad Q_{\text{renew}} = \frac{L_{\text{act}}}{\gamma \, T_{\text{ttl}}}, \qquad Q_{\text{ddl}} = \frac{2 \, L_{\text{act}}}{T_{\max}}
$$

- **② 物理口径**：如下表所示，`6000` Pod × `2` 租约（共 `12,000` 租约）、`900 s` `ttl` 与 `3600 s` 上限下，Vault 承接 `20.00 QPS` 续租，数据库持续执行 `6.67/s`（`6.67 DDL/s`）的 `CREATE/DROP ROLE`。

![短周期凭据压缩暴露面，同步重启与硬上限触发控制面尖峰](assets/22-security-arithmetic/fig-04.svg)

- **③ 适用与失效边界**：同批滚动的 Pod 会在 `1 h` 后同秒撞上 `max_ttl`，密集 `CREATE/DROP ROLE` 引发共享目录表（`pg_shdepend` 等）锁等待与 `pg_authid` 目录膨胀；大规模微服务宜改用 Vault Static Roles 或 IAM 数据库令牌。
- **④ 复算与输出**（见 [SEC-09](./09-secrets-vault-ha.md)）：

```bash
$ python3 tools/arith.py vault_lease 6000 2 900 3600
active leases 12,000, renew 20.00 QPS, DB role DDL 6.67/s
```

---

## 第 4 章 · 第四组：贝叶斯告警精确率、eBPF 性能预算与 WORM 审计容量（`base_rate` / `ebpf_budget` / `audit_storage`）

### 4.1 入侵检测基率谬误与贝叶斯阳性预测值（`base_rate`）

- **① 数学表达式**：日事件数 $`N_{\text{day}}`$、先验攻击基率 $`p`$、检出率 $`\text{TPR}`$ 与误报率 $`\text{FPR}`$ 下的真阳、误报与精确率 `PPV` 为 [[14]](https://doi.org/10.1145/357830.357849)：

$$
\text{TP} = N_{\text{day}} \, p \, \text{TPR}, \qquad \text{FP} = N_{\text{day}} (1 - p) \text{FPR}, \qquad \text{PPV} = \frac{\text{TP}}{\text{TP} + \text{FP}}
$$

- **② 物理口径**：如下图所示，日均 `1e8` 事件、`TPR=99%` 下，若 `FPR = 0.01%`（`0.0001`），在基率 `1e-6` 处日真阳 `99.0`、日误报 `10,000.0` 条，`PPV` 仅 `0.98%`。随基率升至 `1e-5`、`1e-4`、`1e-3`、`1e-2`，`PPV` 依次为 `9.01%`、`49.75%`、`90.83%`、`99.01%`。将误报压至 `FPR = 0.001%`（`0.00001`）后，对应曲线才升至 `9.01%`、`49.75%`、`90.83%`、`99.0%`、`99.9%`。

![基率 1e-6 下 99% 检出率仅换回 0.98% 告警精确率](assets/22-security-arithmetic/fig-05.svg)

- **③ 适用与失效边界**：低基率场景必须将进程树、敏感路径与异常外连做多阶段正交合取，把联合 `FPR` 压到 $`10^{-6}`$ 以下（`PPV >= 49.75%`）方可接入值班寻呼，自动阻断要求 $`10^{-7}`$ 以下（`PPV >= 90.83%`）。
- **④ 复算与输出**（见 [SEC-12](./12-ebpf-runtime-detection.md)）：

```bash
$ python3 tools/arith.py base_rate 1e-6 0.99 0.0001 1e8
PPV precision 0.98% (TP 99.0/day vs FP 10,000.0/day)

$ python3 tools/arith.py base_rate 1e-4 0.99 0.00001 1e8
PPV precision 90.83% (TP 9900.0/day vs FP 999.9/day)
```

### 4.2 内核 eBPF / LSM-BPF 钩子 CPU 开销与 `2%` 性能红线（`ebpf_budget`）

- **① 数学表达式**：每秒事件 $`E_{\text{sec}}`$、探针均值耗时 $`t_{\text{hook}}`$（`ns`）与逻辑核数 $`C_{\text{node}}`$ 下的核数、占比与 `2%` 预算上限为 [[15]](https://docs.kernel.org/bpf/prog_lsm.html)：

$$
C_{\text{bpf}} = \frac{E_{\text{sec}} \times t_{\text{hook}}}{10^9}, \qquad U_{\text{cpu}} = \frac{C_{\text{bpf}}}{C_{\text{node}}} \times 100\%, \qquad E_{\text{cap2\%}} = \frac{0.02 \times C_{\text{node}} \times 10^9}{t_{\text{hook}}}
$$

- **② 物理口径**：`64` 核节点每秒 `2,000,000` 事件、单次过滤 `350 ns` 时占 `0.70 cores`（`1.09%`，`2%` 上限 `3,657,143 events/s`）。若单次钩子耗时涨至 `1200 ns`（示例），则升至 `2.40 cores`（`3.75%`，上限缩至 `1,066,667 events/s`）。误挂 `read`/`write` 的代价主要在事件率，SEC-12 按假设的 `33,000,000 events/s` 估算会占 `11.55 cores`（`18.05%`）。
- **③ 适用与失效边界**：必须在内核 eBPF Map 内就地过滤白名单噪音，否则海量事件经 RingBuf 送往用户态解析，CPU 开销与溢出丢包风险都会上升；单线程打满单核时还须单独核算绑核局部抢占。
- **④ 复算与输出**（见 [SEC-11](./11-lsm-selinux-seccomp.md)、[SEC-12](./12-ebpf-runtime-detection.md)）：

```bash
$ python3 tools/arith.py ebpf_budget 2000000 350 64
eBPF 0.70 cores (1.09% node CPU), 2% cap = 3,657,143 events/s

$ python3 tools/arith.py ebpf_budget 2000000 1200 64
eBPF 2.40 cores (3.75% node CPU), 2% cap = 1,066,667 events/s
```

### 4.3 不可篡改审计流（WORM）写入带宽与合规留存容量（`audit_storage`）

- **① 数学表达式**：每秒事件 $`R_{\text{ev}}`$、原始大小 $`B_{\text{raw}}`$（`B`）、压缩比 $`\kappa_{\text{comp}}`$ 与留存天数 $`D_{\text{ret}}`$ 下的写带宽与总容量为 [[16]](https://www.law.cornell.edu/cfr/text/17/240.17a-4)：

$$
W_{\text{MB/s}} = \frac{R_{\text{ev}} B_{\text{raw}}}{\kappa_{\text{comp}} \times 10^6}, \qquad V_{\text{TB}} = \frac{W_{\text{MB/s}} \times 10^6 \times 86400 \times D_{\text{ret}}}{10^{12}}, \qquad V_{\text{TiB}} = \frac{V_{\text{TB}} \times 10^{12}}{1024^4}
$$

- **② 物理口径**：`50,000 ev/s` × `600 B` 经 `zstd` `5x` 压缩后持续写 `6.00 MB/s`（`518.4 GB/day`），独立安全账号对象锁 `180` 天 WORM 共占 `93.31 TB`（二进制 `84.87 TiB`）。
- **③ 适用与失效边界**：须攒 `64–128 MiB` 块签名归档防海量小对象 `PUT` 费用爆炸；开启 `Compliance` 锁死前必须过凭据与隐私脱敏回归，否则根账号也无法提前擦除。
- **④ 复算与输出**（见 [SEC-13](./13-bastion-ssh-audit.md)、[SEC-14](./14-k8s-controlplane-security.md)）：

```bash
$ python3 tools/arith.py audit_storage 50000 600 5 180
write 6.00 MB/s, 518.4 GB/day, WORM total 93.31 TB (84.87 TiB)
```

---

## 第 5 章 · 第五组：Kubernetes 准入控制自锁与供应链修复窗口（`webhook_avail` / `vuln_mttr`）

### 5.1 串联准入 Webhook 可用性折损与 API Server 并发积压饱和（`webhook_avail`）

- **① 数学表达式**：变更请求串行穿过 $`n`$ 个单可用性 $`A_{\text{single}}`$ 的 `Fail` Webhook，设超时 $`T_{\text{out}}`$（`s`）、准入请求率 $`Q_{\text{adm}}`$ 与并发上限 $`M_{\text{cap}}`$。整体可用性、挂死积压与并发池饱和度为 [[17]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)：

$$
A_{\text{chain}} = A_{\text{single}}^{\,n}, \qquad B_{\text{hung}} = Q_{\text{adm}} \times T_{\text{out}}, \qquad S_{\text{cap}} = \frac{B_{\text{hung}}}{M_{\text{cap}}} \times 100\%
$$

- **② 物理口径**：如下图所示，单实例 `99.9%` 可用性串联 `4` 跳（`0.999^4`）后跌至 `99.6006%`（`8` 跳跌至 `99.2028%`）。默认超时 `10 s` 下，后端挂死会在 `50 QPS` 流量中积压 `500` 个在途请求（满 `10 s` 后的稳态值）。按未启用 APF 时旧式 `--max-mutating-requests-inflight` 默认 `200` 估算达 `250.0%`、约 `4 s` 占满写席位。APF（v1.29 GA、默认开启）下它与 `--max-requests-inflight` 默认 `400` 相加成总并发 `600` 再按优先级切分，被占满的是同一优先级的席位，同样会连坐阻断自愈 Pod 重建。

![4 个串联 Fail 准入挂死 10 秒积压 500 请求打爆队列](assets/22-security-arithmetic/fig-06.svg)

- **③ 适用与失效边界**：无外部 I/O 校验一律迁入进程内原生 CEL（`ValidatingAdmissionPolicy`）；保留远程 `Fail` 拦截须将超时压至 `2–3 s` 并豁免 `kube-system` 命名空间。
- **④ 复算与输出**（见 [SEC-15](./15-admission-webhook-resilience.md)）：

```bash
$ python3 tools/arith.py webhook_avail 4 0.999 10 50
chain avail 99.6006%, hung inflight 500 (250.0% of API server cap)

$ python3 tools/arith.py webhook_avail 8 0.999 10 50
chain avail 99.2028%, hung inflight 500 (250.0% of API server cap)
```

### 5.2 软件供应链高危漏洞全量滚动修复 MTTR 与暴露窗口（`vuln_mttr`）

- **① 数学表达式**：SBOM 检索、重编与签名耗时 $`T_{\text{build}}`$（`h`），受影响实例数 $`W_{\text{tot}}`$，金丝雀观测 $`T_{\text{bake}}`$（`h`）与滚动速率 $`R_{\text{roll}}`$（`pods/h`）下的滚动耗时、全量 `MTTR` 与机群平均暴露为 [[18]](https://slsa.dev/spec/v1.0/)：

$$
T_{\text{roll}} = T_{\text{bake}} + \frac{W_{\text{tot}}}{R_{\text{roll}}}, \qquad \text{MTTR} = T_{\text{build}} + T_{\text{roll}}, \qquad E_{\text{fleet}} = T_{\text{build}} + T_{\text{bake}} + \frac{W_{\text{tot}}}{2 \, R_{\text{roll}}}
$$

- **② 物理口径**：构建签名 `1.5 h`、金丝雀烘烤 `0.5 h`，对 `4000` 实例按 `1000` 个/小时灰度滚动（发布共 `4.50 h`），全量修复 `MTTR` 为 `6.00 h`，平均暴露 `4.00 h`。
- **③ 适用与失效边界**：缺 SBOM 时仅找包定界就要约 `12 h`，按 SEC-16 算例 `vuln_mttr 12 4000 400 0.5` 测算，全量 `MTTR` 达 `22.50 h`、平均暴露 `17.50 h`。盲目提速滚动会诱发 KMS 冷启动或带宽雪崩，首小时须先上 WAF 虚拟补丁或 LSM-BPF 热阻断。
- **④ 复算与输出**（见 [SEC-16](./16-supply-chain-slsa-sigstore.md)）：

```bash
$ python3 tools/arith.py vuln_mttr 1.5 4000 1000 0.5
rollout 4.50 h, full MTTR 6.00 h, mean fleet exposure 4.00 h
```

---

## 第 6 章 · 第六组：边缘 WAF 正则回溯爆炸与令牌桶限流吸收（`redos` / `token_bucket`）

### 6.1 灾难性正则回溯（ReDoS）与线性自动机复杂度鸿沟（`redos`）

- **① 数学表达式**：嵌套量词回溯型 NFA 在长度 $`n`$ 构造输入下触发 $`O(2^n)`$ 搜索（单步 $`t_{\text{step}}`$ `ns`），对比 RE2 线性自动机（每字节 $`t_{\text{lin}}`$ `ns/B`）的耗时与减速比为 [[19]](https://swtch.com/~rsc/regexp/regexp1.html)：

$$
T_{\text{bt}} = \frac{2^n \times t_{\text{step}}}{10^9}\;\text{(s)}, \qquad T_{\text{lin}} = \frac{n \times t_{\text{lin}}}{10^3}\;\text{(}\mu\text{s)}, \qquad K_{\text{slow}} = \frac{2^n \times t_{\text{step}}}{n \times t_{\text{lin}}}
$$

- **② 物理口径**：2019-07-02 Cloudflare 全球中断（`27 min`）源于单条回溯 WAF 正则打满 CPU，但那条 `.*(?:.*=.*)` 的耗时随输入长度超线性（多项式级）增长，并非下面的 $`2^n`$ 指数模型 [[20]](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)。如下图所示（`log10` 对数坐标，`5 ns/step` vs `8 ns/B`），RE2 扫描 `n=30` 字节仅 `0.240 μs`（`0.24`）。回溯 NFA 从 `n=16`（`327.7 μs`，`0.0003 s`，`2,560x`）与 `n=20`（`5242.9 μs`，`0.0052 s`，`32,768x`）一路飙升。经 `n=24`（`83886.1 μs`，`0.0839 s`，`436,907x`）与 `n=28`（`1342177.3 μs`，`1.3422 s`），至 `n=30` 达到 `5.3687 s`（`5368709.1 μs`，慢 `22,369,621x`）。

![30 字节恶意输入触发指数回溯，单次匹配退化至 5.3687 秒](assets/22-security-arithmetic/fig-07.svg)

- **③ 适用与失效边界**：数据面 WAF 与网关路由必须强制使用 RE2 / Hyperscan 线性引擎（编译拒绝反向引用）；遗留 ModSecurity 须确认 `SecPcreMatchLimit` 保持在 `1,000–2,000` 步（v2 编译默认 `1500`、推荐 `1000`）。绕过它直接调用 PCRE2 时，库默认 `match_limit` 为 `10,000,000`，必须显式调低。
- **④ 复算与输出**（见 [SEC-17](./17-waf-bot-edge-guardrails.md)）：

```bash
$ python3 tools/arith.py redos 30 5 8
backtrack 5.3687 s vs linear 0.240 us (22,369,621x slowdown)

$ python3 tools/arith.py redos 20 5 8
backtrack 0.0052 s vs linear 0.160 us (32,768x slowdown)
```

### 6.2 令牌桶（Token Bucket）突发吸收窗口与稳态削峰丢弃率（`token_bucket`）

- **① 数学表达式**：补充速率 $`r`$（`RPS`）、桶深 $`B`$ 面对洪峰 $`\lambda > r`$ 时，满桶吸收窗口与稳态丢弃率为 [[21]](https://datatracker.ietf.org/doc/html/rfc2697)：

$$
T_{\text{absorb}} = \frac{B}{\lambda - r}, \qquad D_{\text{drop}} = \frac{\lambda - r}{\lambda} \times 100\%, \qquad R_{\text{allow}} = r
$$

- **② 物理口径**：补充 `1000` RPS、桶深 `500` 遇 `3500` RPS 脉冲时，前 `0.200 s` 吸收突发，随后放行 `1000.0 RPS` 并稳态丢弃 `71.43%`。
- **③ 适用与失效边界**：多网关独立内存桶会将单租户突发乘以节点数；在 `0.200 s` 窗口内下游实受完整 `3500 RPS`，脆弱后端须串联漏桶或并发自适应限流。
- **④ 复算与输出**（见 [SEC-17](./17-waf-bot-edge-guardrails.md)）：

```bash
$ python3 tools/arith.py token_bucket 1000 500 3500
burst absorbed 0.200 s, steady drop 71.43%, allowed 1000.0 RPS
```

---

## 第 7 章 · 第七组：GPU 机密计算带宽折损、权重防泄与推理配额算术（`tee_io` / `weight_exfil` / `llm_quota`）

### 7.1 CPU/GPU 可信执行环境（TEE）弹跳缓冲与加密传输损耗（`tee_io`）

- **① 数学表达式**：载荷 $`S_{\text{MiB}}`$（`MiB`）、裸 PCIe 带宽 $`B_{\text{pcie}}`$（`GB/s`）、SWIOTLB 弹跳加解密带宽 $`B_{\text{bounce}}`$（`GB/s`）与固定开销 $`t_{\text{setup}}`$（`μs`）下的耗时与有效带宽为 [[22]](https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf) [[23]](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html)：

$$
T_{\text{nat}} = \frac{S_{\text{MiB}} \times 1024^2}{B_{\text{pcie}} \times 10^9}, \qquad T_{\text{tee}} = \frac{t_{\text{setup}}}{10^6} + \frac{S_{\text{MiB}} \times 1024^2}{B_{\text{bounce}} \times 10^9} + T_{\text{nat}}, \qquad B_{\text{eff}} = \frac{S_{\text{MiB}} \times 1024^2 / 10^9}{T_{\text{tee}}}
$$

- **② 物理口径**：按示意参数，传输 `64 MiB` 张量经 `56 GB/s`（PCIe 5.0 x16 扣除开销后的估算）裸传需 `1.198 ms`；开启 H100 TEE，按 `35 μs` 固定开销与 `14 GB/s` 弹跳加密拷贝（均为示意值）增至 `6.027 ms`（降速 `5.03x`，有效带宽 `11.13 GB/s`）。NVIDIA H100 机密计算白皮书写的 CPU–GPU 带宽受 CPU 加密限制、约 `4 GB/s`，按它代入约 `18.0 ms`（慢约 `15.0x`，有效 `3.73 GB/s`），上面的结果偏乐观。
- **③ 适用与失效边界**：显存内长推理计算主导下端到端损耗 `< 7%`，但高频跨 PCIe 搬运碎张量或卸载 KV Cache 会被弹跳墙严重拖慢，必须拼批传输。
- **④ 复算与输出**（见 [SEC-18](./18-confidential-computing-gpu.md)）：

```bash
$ python3 tools/arith.py tee_io 64 56 14 35
native 1.198 ms vs TEE 6.027 ms (5.03x), effective 11.13 GB/s
```

### 7.2 闭源模型权重限速外泄窗口与流量异常检出比例（`weight_exfil`）

- **① 数学表达式**：参数量 $`\Phi_{\text{B}}`$（`10^9`）、每参字节 $`b`$、出口硬限速 $`R_{\text{egress}}`$（`Mbps`）与累计外发告警阈值 $`V_{\text{alert}}`$（`GiB`）下的权重体积、全量搬空小时与告警分钟数为：

$$
S_{\text{GB}} = \Phi_{\text{B}} \times b, \qquad T_{\text{exfil}} = \frac{S_{\text{GB}} \times 8 \times 10^3}{R_{\text{egress}} \times 3600}, \qquad T_{\text{alert}} = \frac{V_{\text{alert}} \times 1024^3 \times 8}{R_{\text{egress}} \times 10^6 \times 60}
$$

- **② 物理口径**：`70B` `BF16`（`2 B`）权重共 `140.0 GB`。卡死 `10 Mbps` 出口限速配 `5 GiB` DLP 流量阈值后，完整窃取需 `31.11 h`，而在 `71.6 min` 告警熔断时仅外泄 `3.83%` 碎片。
- **③ 适用与失效边界**：多副本并行外传可绕过单 Pod 阈值，DLP 须按服务聚合统计；核心闭源权重宜执行公网零出站（Egress Zero）加内存只读解密挂载。
- **④ 复算与输出**（见 [SEC-19](./19-model-supply-weight-security.md)）：

```bash
$ python3 tools/arith.py weight_exfil 70 2 10 5
weights 140.0 GB, full exfil 31.11 h, DLP alert at 71.6 min (3.83% leaked)
```

### 7.3 多租户大模型网关 Token 配额与并发算力槽挤兑（`llm_quota`）

- **① 数学表达式**：集群解码槽数 $`S_{\text{cluster}}`$、预填充 $`t_{\text{pre}}`$（`ms`）、输出长度 $`L_{\text{tok}}`$、解码速率 $`v_{\text{dec}}`$（`tok/s`）与单租户配额 $`Q_{\text{TPM}}`$ 下的占槽时长与并发挤占数为 [[24]](https://genai.owasp.org/llm-top-10/)：

$$
T_{\text{hold}} = \frac{t_{\text{pre}}}{1000} + \frac{L_{\text{tok}}}{v_{\text{dec}}}, \qquad R_{\max} = \frac{Q_{\text{TPM}} / 60}{L_{\text{tok}}}, \qquad S_{\text{tenant}} = R_{\max} \times T_{\text{hold}}
$$

- **② 物理口径**：如下图所示，在 `256` 槽推理池上，单条 `4096` Token 请求（`400 ms` + `64 tok/s`）占槽 `64.40 s`；赋予单租户 `2,000,000`（`2M TPM`）配额时，合法 `8.14 RPS` 即可占住 `524.1` 槽，达集群容量的 `204.7%`，挤空其余所有租户 KV Cache。

![GPU TEE 降速 5.03 倍，单租户 2M TPM 可占满 204.7% 算力槽](assets/22-security-arithmetic/fig-08.svg)

- **③ 适用与失效边界**：网关必须同时限制单租户加权 `TPM` 与最大在途并发槽数，并在流式客户端断连时立即传播 `Cancel` 回收显存页。
- **④ 复算与输出**（见 [SEC-20](./20-agent-sandbox-llm-guardrails.md)）：

```bash
$ python3 tools/arith.py llm_quota 256 4096 64 2000000
hold 64.40 s, max 8.14 RPS, 524.1 slots (204.7% of cluster)
```

---

## 第 8 章 · 扩展组：勒索不可变保险库、洁净室 RTO 与 `calc/23.py` 算术（`worm_dwell` / `cleanroom_rto`）

### 8.1 不可变保险库留存窗口、潜伏时长与容量边际成本（`worm_dwell`）

- **① 数学表达式**：设活跃数据集 $`D_{\text{active}}`$（`TB`）、去重压缩率 $`c`$（基线 $`V_{\text{base}} = D_{\text{active}} \cdot c`$）、日块级变更率 $`\rho\%`$（日净增 $`r_{\text{net}} = D_{\text{active}} \cdot (\rho / 100) \cdot c`$）、WORM 留存天数 $`T_{\text{retain}}`$、事发研判确认窗 $`T_{\text{triage}}`$ 与存储单价 $`P`$（`USD/TB-月`），保险库总容量、月费与最大可覆盖潜伏时长为 [[25]](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)：

$$
V(T_{\text{retain}}) = V_{\text{base}} + r_{\text{net}} \cdot T_{\text{retain}}, \qquad C_{\text{mo}} = V(T_{\text{retain}}) \cdot P, \qquad T_{\text{dwell,max}} = \max\!\left(0,\; T_{\text{retain}} - T_{\text{triage}}\right)
$$

- **② 物理口径**：对 `100 TB` 活跃集（`50%` 压缩基线 `50 TB`、日变更 `2%` 即净增 `1.0 TB/d`、研判窗 `7 d`、单价 `23 USD/TB-月`），留存从 `30 d` 延至 `180 d`（周期 `6` 倍）时，容积仅从 `80.0 TB`（`1,840.0 USD/mo`）升至 `230.0 TB`（`5,290.0 USD/mo`，仅 `2.88x`），而最大可覆盖潜伏期从 `23.0 d` 抬升至 `173.0 d`，跨过 M-Trends 2026 勒索中位 `9 d`、全局中位 `14 d` 与间谍类 `122 d` [[25]](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)。
- **③ 适用与失效边界**：高变更率日志或未去重压缩密文会让 $`r_{\text{net}}`$ 显著抬高，须按数据分级设定留存（日志 `30 d`、核心库与 Tier-0 身份目录 `180 d`）；留存策略必须开 Compliance 模式并封堵注销账号绕路。
- **④ 复算与输出**（见 [SEC-23](./23-cyber-resilience-clean-room-compliance.md)）：

```bash
$ python3 tools/arith.py worm_dwell 100 30 0.5 2 7 23
vault 80.0 TB (1.00x vs 30d), 1,840.0 USD/mo, max survivable dwell 23.0 d

$ python3 tools/arith.py worm_dwell 100 180 0.5 2 7 23
vault 230.0 TB (2.88x vs 30d), 5,290.0 USD/mo, max survivable dwell 173.0 d
```

### 8.2 洁净室二分/三分搜索定位干净快照与总 RTO 上界（`cleanroom_rto`）

- **① 数学表达式**：对长度 $`N`$ 天的每日快照链，在隔离恢复环境（IRE）配置 $`w`$ 个并发探测工位执行 $`(w+1)`$-分法定位最后已知干净快照（单工位二分 $`w=1`$、双工位三分 $`w=2`$），最坏探测轮次 $`K(N, w)`$ 与叠加薄克隆挂载 $`T_{\text{mount}}`$、扫描 $`V_{\text{scan}} / B_{\text{scan}}`$、全量还原 $`D_{\text{full}} / B_{\text{restore}}`$ 与遥测门禁 $`T_{\text{bake}}`$ 后的总 RTO 为 [[26]](https://csrc.nist.gov/pubs/sp/800/184/final)：

$$
K(N, w) = \left\lceil \log_{w+1}(N + 1) \right\rceil, \qquad T_{\text{RTO}} = K(N, w) \cdot \left(T_{\text{mount}} + \frac{V_{\text{scan}}}{B_{\text{scan}}}\right) + \frac{D_{\text{full}}}{B_{\text{restore}}} + T_{\text{bake}}
$$

- **② 物理口径**：对 `90 d` 快照链（单轮挂载 `0.5 h` + 扫描 `3,600 GB` @ `0.5 GB/s` 耗时 `2.0 h` = `2.5 h/轮`，`36 TB` 全量还原 @ `2.0 GB/s` 耗时 `5.0 h`，遥测观察 `48.0 h`），单工位二分法固定 $`\lceil \log_2 91 \rceil = 7`$ 轮（检索 `17.5 h`），总 RTO 锁死 `70.5 h`（`2.94 d`）；双工位三分法压至 $`\lceil \log_3 91 \rceil = 5`$ 轮（检索 `12.5 h`），总 RTO 为 `65.5 h`（`2.73 d`），避免潜伏 `85 d` 时线性倒序扫 `86` 轮飙升至 `268.0 h`（`11.17 d`）。
- **③ 适用与失效边界**：为防攻击者中途擦痕引发非单调假阴性，锁定候选点 $`S_k`$ 后须复核更早相邻快照 $`S_{k-1}`$，并对扫描判定结果启用记忆化缓存（`N = 90` 全边界去重探查仍严格 `<= 7` 轮）；日常异步预扫可进一步把事发检索压向近零。
- **④ 复算与输出**（见 [SEC-23](./23-cyber-resilience-clean-room-compliance.md)）：

```bash
$ python3 tools/arith.py cleanroom_rto 90 0.5 3600 0.5 36 2 48 1
7 rounds (search 17.5 h) + restore 5.0 h + bake 48.0 h = 70.5 h (2.94 d)

$ python3 tools/arith.py cleanroom_rto 90 0.5 3600 0.5 36 2 48 2
5 rounds (search 12.5 h) + restore 5.0 h + bake 48.0 h = 65.5 h (2.73 d)
```

### 8.3 全书 21 篇正文逐章独立算例脚本（`calc/01..20.py` 与 `calc/23.py`）

除 `tools/arith.py` 的 `22` 个跨章公式子命令外，仓库在 `calc/` 目录下为全书 `21` 篇正文均配备了零外部依赖的逐章独立算例脚本（均支持无参报告、`--selftest` 严格断言与 `--json` 结构化输出），覆盖正文中未纳入单条通用公式的场景模型与端到端对账：

- **第一、二层（`calc/01.py`–`calc/09.py`）**：覆盖 `SEC-01`–`SEC-09` 各 `4` 个定量模型，含 ECDSA Nonce 复用私钥还原、STEK 轮换与 0-RTT 布隆过滤器、CRLite 级联压缩、手动续期年事故率与双根时钟回拨、Shamir `3-of-5` 有限域恢复、PKCE/AiTM 窗口、Ambient `ztunnel` 内存对比、RBAC 笛卡尔积与 Zanzibar Zookie 竞态，以及 Vault Raft 多数派与香农熵扫描。
- **第三、四层（`calc/10.py`–`calc/17.py`）**：覆盖 `SEC-10`–`SEC-17` 各 `4` 个定量模型，含 Linux Capabilities 位掩码与 `execve` 钳制、SELinux MCS 组合与 `seLinuxMount`、eBPF 异步 `SIGKILL` 逃逸窗与 RingBuf 吸收时长、前向安全哈希链与 S3 PUT 爆炸、KMS v2 冷启动与 IMDSv2 `TTL=1` 丢包、准入 Lease 死锁与四阶灰度、VEX 裁剪与 HPA 摘要缓存，以及 HTTP/2 Rapid Reset 熔断与特征文件断路器。
- **第五层（`calc/18.py`–`calc/20.py`）**：覆盖 `SEC-18`–`SEC-20` 各 `4` 个定量模型，含 H100/B200 `tee_io` 曲线与 `SHA-384` 度量启动链、`safetensors` 五项不变量与 `64 MiB` 显存流式解密，以及 LLM 槽位配额、前缀缓存 HMAC 隔离与危险三要素判据。
- **破坏性攻击与合规韧性专项（`calc/23.py`）**：覆盖 [SEC-23](./23-cyber-resilience-clean-room-compliance.md) 全部 `5` 个定量模型，含 `model1_worm_retention_dwell_survival`（`7–180 d` 留存与潜伏覆盖）、`model2_kms_deletion_and_tier0_rebuild`（KMS `7–30 d` 等待期与 Tier-0 关键路径 `16.5/23.0/69.0 h`）、`model3_clean_room_binary_search_rto`（二分 `70.5 h` 与三分 `65.5 h`）、`model4_crypto_shredding_keytable_overhead`（五档 DEK 表与 `99.8%` 密钥代理），以及 `model5_suppression_list_and_residency_overhead`（`11.52–2,336.00 MB` 抑制表与三区主权 `+12.0%` 净增）。

```bash
# 全量 21 篇正文逐章脚本断言与 JSON 输出回归
$ for f in calc/[0-9][0-9].py; do python3 "$f" --selftest && python3 "$f" --json | python3 -m json.tool > /dev/null; done
SELFTEST PASS: all 4 SEC-01 models verified.
...
SELFTEST PASS: all 5 SEC-23 models verified.
```

---

## 第 9 章 · 2026 安全工程耗时与生命周期量级速查表

将密码原语、内核探针、TEE 弹跳、控制面超时与合规留存对齐到同一时间标尺，直观识别热路径阻塞与超时自锁错配：

| 安全工程关键事件或窗口 | 算例值（多为示意参数） | 统一尺度 | 防自锁工程底线 | 关联算式 |
|---|---|---|---|---|
| `3.0 GHz` AES-NI `AES-128-GCM` 单字节 | `0.40 ns/B` (`1.2 cpb`) | `0.0004 μs` | `40 Gbps` 仅耗 `2.00` 核 | `tls_cpu` |
| RE2 线性自动机扫描 `30 B` 载荷 | `0.240 μs` (`8 ns/B`) | `0.24 μs` | 数据面 WAF 唯一允许的 $`O(n)`$ 量级 | `redos` |
| 内核 LSM-BPF 探针单次过滤 | `350 ns` | `0.35 μs` | `64` 核 `2M ev/s` 占 `1.09%`（`<= 2%`） | `ebpf_budget` |
| Kubernetes 原生 CEL 单策略评估（量级估计） | `15–80 μs` | `15–80 μs` | 进程内零网络跳，替代远程 Webhook | `SEC-15` |
| `ECDSA P-256` 服务端握手签名 | `35 μs` | `35 μs` | `10k conn/s` 仅占 `0.35` 核 | `tls_cpu` |
| `RSA-4096` 服务端私钥运算（估算） | `1800 μs` | `1.8 ms` | 慢 `51.4x`，`10k conn/s` 耗 `18.00` 核 | `tls_cpu` |
| `64 MiB` 张量 PCIe Gen5 裸传 / TEE 弹跳 | `1.198 ms` / `6.027 ms` | `6,027 μs` | TEE 降速 `5.03x`，有效 `11.13 GB/s` | `tee_io` |
| 令牌桶（`500` 突发）吸收 `3500 RPS` 窗 | `0.200 s` | `200 ms` | 桶空后稳态丢弃 `71.43%` | `token_bucket` |
| 回溯 NFA 遇 `30 B` 恶意输入（ReDoS） | `5.3687 s` | `5.37 s` | 退化 `22,369,621x`，打死网关工作核 | `redos` |
| 准入 Webhook 默认超时阻塞窗口 | `10 s` | `10 s` | `50 QPS` 积压 `500` 请求，占旧式（未启用 APF）`200` 写上限的 `250%` | `webhook_avail` |
| 长文本（`4096 tok`）独占 GPU 槽位 | `64.40 s` | `1.07 min` | `2M TPM` 占 `524.1` 槽（`204.7%`） | `llm_quota` |
| 无状态 JWT 寿命 / 平均暴露窗 | `300 s` / `150.0 s` | `5 min` | 配 `600 s` JWKS 缓存将 IdP 压降 `150.0x` | `jwt_window` |
| SPIFFE SVID 半衰期自动轮换点 | `1800 s` (`3600 s` TTL) | `30 min` | 防断连恢复 `30 s` 齐发 `1666.7 sign/s` | `spiffe_renew` |
| `70B` 权重 `10 Mbps` 触发 `5 GiB` 告警 | `71.6 min` | `1.19 h` | 全量 `31.11 h`，告警刻仅外泄 `3.83%` | `weight_exfil` |
| 供应链漏洞 `4000` 实例全量修复 MTTR | `6.00 h` | `6.00 h` | 平均暴露 `4.00 h`，首小时靠虚拟补丁 | `vuln_mttr` |
| `90 d` 快照链洁净室二分法总 RTO | `70.5 h`（`7` 轮 + `5 h` + `48 h`） | `2.94 d` | 双工位三分法压至 `65.5 h`，避开线性 `11.2 d` 崩盘 | `cleanroom_rto` |
| `47` 天公网证书剩 `1/3` 续期余量 | `375.92 h` (`62` 次重试) | `15.66 d` | 较 `90` 天证书（`719.92 h`）缩短近半 | `cert_window` |
| 合规防擦除 WORM 审计与保险库留存期 | `180 d`（审计 `93.31 TB` / 库 `230.0 TB`） | `6` 个月 | 独立组织 `Compliance` 锁死，可覆 `173 d` 潜伏 | `audit_storage` / `worm_dwell` |

---

## 第 10 章 · Runbook：安全架构评审与控制面防自锁 12 条核对清单

架构评审与合规改造签字前，按下方四维分流树调用 `tools/arith.py` 逐项核对：

![安全评审先算四维硬边界，杜绝控制面限流与准入自锁](assets/22-security-arithmetic/fig-09.svg)

- [ ] **1. 严审 AEAD 随机 Nonce 与轮换红线**：运行 `arith.py birthday <bits> <ops>`。判据：禁用 `64-bit` 随机 IV；`96-bit` 随机 Nonce 满 `2^32`（`4,294,967,296`）次前强制轮换 DEK，海量无状态写换 `XChaCha20`。
- [ ] **2. 机读密钥熵与后量子分片双达标**：运行 `arith.py entropy` 与 `pqc_size 2200 <extra> 1460 10`。判据：机读凭据 `>= 128 bits`；`X25519MLKEM768` 握手控在 `IW10` 内保 `+0 extra IW10 RTT`。
- [ ] **3. 按零复用极端场景核定 TLS 网关 CPU**：运行 `arith.py tls_cpu <peak_conn> <sign_us> <gbps>`。判据：清退 `RSA-4096` 切 `ECDSA/Ed25519`；峰值核数 `<= 60%` 网关池总核数。
- [ ] **4. 对齐 `47` 天短证书续期告警与端口拨测**：运行 `arith.py cert_window <life_h> 0.333333 6 5`。判据：直接拨测远端 TLS 端口 `notAfter`，`90` 天与 `47` 天证书剩余寿命 `< 14 d` 预警、`< 7 d` 寻呼（`160 h` 短期证 `< 36 h` 寻呼）。
- [ ] **5. 压测 OCSP 预热与 KMS 全量冷启动限流**：运行 `arith.py ocsp_storm` 与 `kms_envelope`。判据：使用含 OCSP 扩展证书的网关 Stapling 命中率 `>= 99.9%`；全量重启冷启动请求 `< 10%` KMS 配额预算（杜绝 `133.3%` 自锁）。
- [ ] **6. 封堵 JWKS 未知 `kid` 穿透与续签同步风暴**：运行 `arith.py jwt_window`、`spiffe_renew` 与 `vault_lease`。判据：JWKS 未知 `kid` 冷却窗单实例每 `60 s` 最多回源 `1` 次；SVID 保留 SPIRE 默认的半衰期 `±10%` 续期抖动，租约续期同样错峰；Vault 续期写负载 `< 100 QPS`，数据库角色 DDL 不高于连接池基准（`6.67/s`）。
- [ ] **7. 用贝叶斯 `PPV` 守门值班寻呼告警**：运行 `arith.py base_rate <p> <tpr> <fpr> <ev>`。判据：单规则 `PPV < 50%`（如 `0.98%`）禁入寻呼，须经多阶段信号正交合取后触发。
- [ ] **8. 卡死 eBPF 安全探针 `2%` CPU 红线**：用 `bpftool prog profile` 实测后跑 `arith.py ebpf_budget`。判据：整机占比 `<= 2.0%`，禁无过滤挂 `read/write`。
- [ ] **9. 核算 WORM 分块归档、保险库潜伏窗与洁净室 RTO**：运行 `arith.py audit_storage`、`worm_dwell`、`cleanroom_rto` 与 `calc/23.py --selftest`。判据：审计攒 `64 MiB`/`60 s` 归档，核心库 WORM 留存 `>= 90–180 d`（覆盖潜伏加研判窗）且洁净室二分 RTO `<= 70.5 h`，切 `Compliance` 前必过脱敏与加密擦除回归。
- [ ] **10. 消除串联 `Fail` 准入死锁环**：运行 `arith.py webhook_avail`。判据：优先转原生 CEL；远程 `Fail` Webhook `<= 2` 个、`timeoutSeconds <= 3 s`、挂起数 `< 80%` `max-mutating-requests-inflight` 上限（无 APF 默认 `200`），豁免 `kube-system`。
- [ ] **11. 清零数据面回溯正则并核验令牌桶**：运行 `arith.py redos` 与 `token_bucket`。判据：WAF 强制 RE2/Hyperscan 线性引擎；核对 `burst` 窗口防脉冲冲垮下游。
- [ ] **12. 配齐 AI 集群 TEE 拼批、出口限速与并发槽上限**：运行 `arith.py tee_io`、`weight_exfil` 与 `llm_quota`。判据：TEE 拼 `>= 16 MiB` 大块拷贝；权重容器禁公网或挂 `5 GiB` 熔断；LLM 网关双限 `TPM` 与单租户并发槽（`<= 20%` 集群槽位）。

---

## 延伸阅读

- 📎 [SEC-00｜索引｜SRE-Security：地图、篇目与阅读路径](./README.md)：按五层架构与症状检索全书 21 篇专题。
- 📎 [SEC-21｜索引｜安全与韧性 Runbook 总表与安全故障案例库](./21-security-runbook-index.md)：五分钟入侵止血、控制面解锁与 22 起故障案例复盘。
- 📎 [SEC-23｜云原生与供应链｜破坏性攻击与合规韧性](./23-cyber-resilience-clean-room-compliance.md)：不可变保险库五层隔离、KMS 30 天护栏、洁净室二分恢复与数据主权治理。
- 📎 [`SRE-System` · SYS-22](https://zyaochen.github.io/sre-system/22-system-arithmetic/)：CPU USL 扩展律、M/M/1 排队、CFS 节流与 NVMe 写放大算术。
- 📎 [`SRE-Network`](https://zyaochen.github.io/sre-network/)：跨机 BDP、Anycast 清洗与 SYN Proxy 算术。

## 参考文献

[1] Morris Dworkin. NIST SP 800-38D: Galois/Counter Mode (GCM) and GMAC (2007) [https://doi.org/10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D)

[2] Paul A. Grassi et al. NIST SP 800-63B: Digital Identity Guidelines (2017) [https://pages.nist.gov/800-63-3/sp800-63b.html](https://pages.nist.gov/800-63-3/sp800-63b.html)

[3] NIST. FIPS 203: Module-Lattice-Based KEM Standard (ML-KEM) (2024) [https://doi.org/10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203)

[4] Douglas Stebila, Scott Fluhrer, & Shay Gueron. RFC 9954: Hybrid Key Exchange in TLS 1.3 (2026) [https://datatracker.ietf.org/doc/html/rfc9954](https://datatracker.ietf.org/doc/html/rfc9954)

[5] Eric Rescorla. RFC 8446: TLS Protocol Version 1.3 (2018) [https://datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446)

[6] Richard Barnes et al. RFC 8555: Automatic Certificate Management Environment (ACME) (2019) [https://datatracker.ietf.org/doc/html/rfc8555](https://datatracker.ietf.org/doc/html/rfc8555)

[7] CA/Browser Forum. Ballot SC081v3: Introduce Schedule of Reducing Validity and Data Reuse Periods (2025) [https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)

[8] Donald Eastlake 3rd. RFC 6066: TLS Extensions (OCSP Status Request) (2011) [https://datatracker.ietf.org/doc/html/rfc6066](https://datatracker.ietf.org/doc/html/rfc6066)

[9] Elaine Barker. NIST SP 800-57 Part 1 Rev. 5: Key Management (2020) [https://doi.org/10.6028/NIST.SP.800-57pt1r5](https://doi.org/10.6028/NIST.SP.800-57pt1r5)

[10] Michael Jones et al. RFC 7519: JSON Web Token (JWT) (2015) [https://datatracker.ietf.org/doc/html/rfc7519](https://datatracker.ietf.org/doc/html/rfc7519)

[11] Justin Richer. RFC 7662: OAuth 2.0 Token Introspection (2015) [https://datatracker.ietf.org/doc/html/rfc7662](https://datatracker.ietf.org/doc/html/rfc7662)

[12] SPIFFE Project. SPIFFE Concepts (2024) [https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/)

[13] HashiCorp. Vault: Lease, Renew, and Revoke (2024) [https://developer.hashicorp.com/vault/docs/concepts/lease](https://developer.hashicorp.com/vault/docs/concepts/lease)

[14] Stefan Axelsson. The Base-Rate Fallacy and the Difficulty of Intrusion Detection (ACM TISSEC, 2000) [https://doi.org/10.1145/357830.357849](https://doi.org/10.1145/357830.357849)

[15] Linux Kernel. BPF Linux Security Module (LSM-BPF) (2024) [https://docs.kernel.org/bpf/prog_lsm.html](https://docs.kernel.org/bpf/prog_lsm.html)

[16] U.S. SEC. 17 CFR § 240.17a-4(f): WORM Electronic Recordkeeping Amendments (Release No. 34-96034, 2022) [https://www.law.cornell.edu/cfr/text/17/240.17a-4](https://www.law.cornell.edu/cfr/text/17/240.17a-4)

[17] Kubernetes Documentation. Dynamic Admission Control (2024) [https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)

[18] OpenSSF. SLSA Specification v1.0 (2023) [https://slsa.dev/spec/v1.0/](https://slsa.dev/spec/v1.0/)

[19] Russ Cox. Regular Expression Matching Can Be Simple And Fast (2007) [https://swtch.com/~rsc/regexp/regexp1.html](https://swtch.com/~rsc/regexp/regexp1.html)

[20] John Graham-Cumming. Details of the Cloudflare Outage on July 2, 2019 (2019) [https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)

[21] Juha Heinanen & Roch Guerin. RFC 2697: Single Rate Three Color Marker (1999) [https://datatracker.ietf.org/doc/html/rfc2697](https://datatracker.ietf.org/doc/html/rfc2697)

[22] NVIDIA. Confidential Computing on NVIDIA H100 GPUs Whitepaper (2023) [https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf](https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf)

[23] Intel. Intel Trust Domain Extensions (TDX) Documentation (2024) [https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html)

[24] OWASP Foundation. OWASP Top 10 for LLM Applications v2025 (2024) [https://genai.owasp.org/llm-top-10/](https://genai.owasp.org/llm-top-10/)

[25] Mandiant (Google Cloud Threat Intelligence). M-Trends 2026: Data, Insights, and Strategies From the Frontlines (2026) [https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)

[26] NIST. SP 800-184: Guide for Cybersecurity Event Recovery (2016) [https://csrc.nist.gov/pubs/sp/800/184/final](https://csrc.nist.gov/pubs/sp/800/184/final)

---

上一篇：[SEC-21｜索引｜安全与韧性 Runbook 总表与安全故障案例库](./21-security-runbook-index.md) · [目录](./README.md)
