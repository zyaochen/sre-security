# SEC-02｜密码与证书｜TLS 1.3 与双向 mTLS 工程：握手时延与 CPU 开销、Session Ticket 轮换、0-RTT 重放与密码套件治理

> **一句话**：TLS 1.3 把密钥交换塞进首包将建连压到 `1-RTT`，但高并发网关的生死线不在稳态对称加密（`40 Gbps` 仅耗 `2.00` 核），而在断连重连风暴下的非对称签名雪崩（`80,000` 新建/秒下 `RSA-2048` 耗用 `36.00` 核、`ECDSA P-256` 仅需 `2.80` 核）、分布式 `STEK` 不轮换导致前向安全性归零、`0-RTT` 早发数据重放漏洞，以及东西向 `mTLS` 盲切 `Strict` 阻断明文调用链。
>
> 🎯 **这篇文档解决什么问题**：线上 TLS 故障往往在带宽压测通过后突然爆发：后端抖动触发客户端退避重连，网关 `40 Gbps` 带宽未涨，CPU 却冲到 `100%` 全线断流；开启 TLS 1.3 `0-RTT` 提速首屏，网关重试把同一笔 `/v1/pay` 扣款执行了两次；多台负载均衡未同步 Session Ticket 密钥（`STEK`）使恢复率跌破 `30%`，而配置静态共享 `STEK` 半年不换又让历史流量丧失前向保密；推进网格双向 `mTLS` 时直接切全局 `Strict`，导致健康探针与批任务大面积报 `503 UC`。本篇从 RFC 8446 状态机与 HKDF 密钥树出发，打通 CPU 核数算术、内核 `kTLS` 卸载、三槽位 `STEK` 轮换、`0-RTT` 防重放护栏、东西向 `mTLS` 灰度收口与密码套件四级治理。
>
> 使用方式：第 1 章拆解 TLS 1.2 `2-RTT` 到 TLS 1.3 `1-RTT` 状态机、中间盒伪装、HKDF 密钥树与 `kTLS` 下沉；第 2 章用 `tools/arith.py tls_cpu` 复算重连风暴 CPU 边界并设计三槽位 `STEK` 轮换；第 3 章剖析 `0-RTT` 重放与 RFC 8470 `HTTP 425 Too Early` 门禁；第 4 章讲东西向 `mTLS` 的 `SAN URI` 绑定、`Permissive → Strict` 四阶段迁移与 `ALPN` 排障；第 5 章给出密码套件四级收敛表与三起故障复盘；第 6 章提供 12 条量化 Runbook。文中公开数据核对于 2026 年 12 月。

## 导读 · 先给结论

- **TLS 1.3 省掉 `1` 个 RTT 的关键是首包预置 `KeyShare` 与握手全程加密**。RFC 5246（TLS 1.2）先谈套件再换公钥，完整握手需 `2-RTT` [[2]](https://datatracker.ietf.org/doc/html/rfc5246)；RFC 8446（TLS 1.3）在首个 `ClientHello` 直接附带 `32 B` `X25519` 临时公钥，服务端回包即完成 `ECDHE` 派生并用 `Handshake Secret` 加密证书与签名，压到 `1-RTT` 且防中间网元嗅探篡改 [[1]](https://datatracker.ietf.org/doc/html/rfc8446) [[25]](https://blog.cloudflare.com/why-tls-1-3-isnt-in-browsers-yet/)。
- **稳态看带宽（AEAD），雪崩看新建连接率（非对称签名）**。`3.0 GHz`、`AES-NI`（`1.2 cpb`）单机跑 `40 Gbps` 对称流量只占 `2.00` 核（`1.2 cpb` 为估算值；白皮书在 Westmere 上实测的是 AES-128 CTR `1.38 cpb`，按它算约 `2.30` 核 [[7]](https://www.intel.com/content/dam/doc/white-paper/advanced-encryption-standard-new-instructions-set-paper.pdf)）；一旦闪断触发 `80,000` 新建/秒风暴，单签 `450 μs` 的 `RSA-2048` 握手吞掉 `36.00` 核（总 `38.00` 核，打穿 `32` 核网关），而单签 `35 μs` 的 `ECDSA P-256` 仅占 `2.80` 核（总 `4.80` 核）。叠加 Linux `kTLS`（`SOL_TLS`）与 `sendfile` 零拷贝，还能省掉内核到用户态的二次内存拷贝 [[5]](https://docs.kernel.org/networking/tls.html) [[26]](https://netflixtechblog.com/serving-100-gbps-from-an-open-connect-appliance-cdb51dda3b99)。
- **`STEK` 静态不轮换等于把全集群打回零前向安全**。无状态恢复用 `STEK` 加密主密钥交客户端持有 [[9]](https://datatracker.ietf.org/doc/html/rfc5077)；任一节点 `STEK` 外泄即可离线解密其生命周期内的全部历史密文 [[10]](https://www.imperialviolet.org/2013/06/27/botchingpfs.html)。多网关可运行三槽位（`K1`/`K2`/`K3`）滑动轮换：每 `1 h` 换签发钥、票据存活 `2 h`、满 `3 h` 内存归零销毁（本文示例参数；Cloudflare 2015 年的做法是每小时轮换、旧钥保留 `18 h` [[11]](https://blog.cloudflare.com/tls-session-resumption-full-speed-and-secure/)）。
- **`0-RTT` 缺少服务端随机挑战，切勿对写接口裸开**。开启 `0-RTT` 须同时落齐三道护栏：网关注入 `Early-Data: 1` 头并对非幂等写请求返回 `HTTP 425 Too Early` 退回 `1-RTT` [[12]](https://datatracker.ietf.org/doc/html/rfc8470)、校验票据年龄偏差 `≤ 10 s`、部署 `10 s` 窗单次消费或分片布隆过滤器 [[1]](https://datatracker.ietf.org/doc/html/rfc8446)。
- **东西向 `mTLS` 唯一采信 `SAN URI`，收口 `Strict` 须走四阶段灰度**。容器 IP 高频漂移，鉴权须废除 `CN` 与源 IP，仅验 X.509 `SAN URI`（如 `spiffe://prod/ns/order/sa/api`）[[14]](https://datatracker.ietf.org/doc/html/rfc5280) [[15]](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)；历经 `Permissive` 盘点、客户端发证（密文率 `≥99.9%`）、`0%` 误拦影子审计后再切 `100%` `Strict` [[17]](https://istio.io/latest/docs/tasks/security/authentication/mtls-migration/)。

围绕本书四个安全与韧性维度，本篇承接 [SEC-01](./01-crypto-primitives-pitfalls.md) 密码原语推进到全网连接工程：信任根与身份落地双向 `mTLS` `SAN URI` 绑定与降级哨兵；最小权限与隔离借 HKDF 三阶派生与 `3 h` `STEK` 零化收窄密钥泄露爆炸半径；供应链与变更可信规范套件四级清退与 `Permissive → Strict` 门禁；检测响应与防自锁盯紧握手风暴限流、`0-RTT` `425` 退回与双受回滚开关。

| 章节 | 回答的线上核心问题 | 关键协议与内核机制 | 首选观测与排障命令 |
|---|---|---|---|
| 第 1 章 · TLS 1.3 状态机与 kTLS | 怎样压到 `1-RTT`？为何记录头仍写 `0x0303`？`kTLS` 省哪段开销？ | RFC 8446、`KeyShare`、HKDF、`SOL_TLS` | `openssl s_client -tls1_3`、`/proc/net/tls_stat` |
| 第 2 章 · CPU 算术与 STEK 轮换 | 带宽未涨为何 CPU 打满？多网关怎样同步 `STEK` 保前向安全？ | `AES-NI`、`ECDSA` vs `RSA`、三槽位 `STEK` | `arith.py tls_cpu`、`openssl speed` |
| 第 3 章 · 0-RTT 重放与 425 门禁 | 开启 `0-RTT` 为何订单被扣两次？怎样兼顾提速与防重放？ | RFC 8446 §8、RFC 8470 `Early-Data: 1`、`425` | `openssl s_client -early_data` |
| 第 4 章 · 大规模东西向 mTLS | 容器 IP 漂移怎么鉴权？盲切 `Strict` 为何引发 `503` 雪崩？ | RFC 5280 `SAN URI`、SPIFFE、`ALPN`、双受灰度 | Envoy `ssl.*` 统计、`openssl x509` |
| 第 5–6 章 · 套件治理与 Runbook | 哪些旧套件须清零？重连惊群与中间盒僵化怎样酿成大故障？ | RFC 8996、RFC 9325、Lucky13、退避抖动 | `openssl ciphers -v`、`ss -ti`、12 条清单 |

---

## 第 1 章 · TLS 1.2 到 TLS 1.3 状态机演进与内核 kTLS 下沉：省掉 1 个 RTT 的密码学代价与收益

跨洋链路（如 `140 ms` RTT）或弱网环境下，多余的握手往返直接推高尾延迟 `p99`。排障 TLS 1.3 需先看清 RFC 5246（TLS 1.2）到 RFC 8446（TLS 1.3）在往返轮次、密钥树与内核卸载上的重构 [[1]](https://datatracker.ietf.org/doc/html/rfc8446) [[2]](https://datatracker.ietf.org/doc/html/rfc5246)。

### 1.1 为什么 TLS 1.2 卡在 2-RTT，而 TLS 1.3 能压进 1-RTT

TCP 三次握手（`1-RTT`）完成后，TLS 1.2 采用「先协商套件，再换密钥参数」的串行流程 [[2]](https://datatracker.ietf.org/doc/html/rfc5246)：第 1 个 RTT 客户端发 `ClientHello` 仅提议套件列表而不带公钥，服务端明文回 `ServerHello`、`Certificate`（约 `3 KiB`–`5 KiB`）与带签名的 `ServerKeyExchange`；第 2 个 RTT 客户端验完证书才生成临时密钥对，回传 `ClientKeyExchange`、`ChangeCipherSpec` 与 `Finished`，等服务端再回 `ChangeCipherSpec + Finished` 满 `2-RTT` 后才能发 HTTP 请求。

TLS 1.3 砍掉了静态 RSA 与全部 CBC/弱曲线，把密钥交换组收敛到少数标准曲线（首选 `X25519`，次选 `P-256`、`P-384`）[[4]](https://datatracker.ietf.org/doc/html/rfc7748)，让客户端得以在首包直接预置公钥：

![TLS 1.3 首包携带密钥共享，比 TLS 1.2 省掉 1 个完整 RTT](assets/02-tls-mtls-handshake/fig-01.svg)

如上图下半段所示，TLS 1.3 客户端在首个 `ClientHello` 中通过 `supported_versions` 声明 `0x0304`，并在 `key_share` 塞入 `32 B` `X25519` 临时公钥（后量子混合 `X25519MLKEM768` 则为 `1216 B`，见 [SEC-01](./01-crypto-primitives-pitfalls.md)）。服务端收到首包当场算出共享秘密 $`Z = \text{X25519}(d_S, Q_C)`$，在同一返回飞行窗口内发回明文 `ServerHello(KeyShare)` 及由 `Handshake Secret` 加密的 `{EncryptedExtensions}`、`{Certificate}`、`{CertificateVerify}`、`{Finished}` [[1]](https://datatracker.ietf.org/doc/html/rfc8446)。客户端验签通过后，满 `1-RTT` 即可同包发出 `{Finished}` 与加密业务请求。

线上抓包需警惕两处协议机制：

- **`HelloRetryRequest`（HRR）退化回 `2-RTT`**：若客户端首包只带 `X25519` 公钥，而网关仅开启 `P-256`，服务端会返回特殊的 `HelloRetryRequest`（随机数固定为 SHA-256(`"HelloRetryRequest"`) 即 `CF 21 AD 74...` 的 `ServerHello`），迫使客户端重发带 `P-256` 公钥的 `ClientHello`，握手退回 `2-RTT`。生产网关曲线列表须将 `X25519` 置顶以维持 `99.9%+` 首包命中率。
- **中间盒僵化伪装与 `8 B` 降级哨兵**：早期草案在 ClientHello 版本字段直接写 3.4（`0x0304`）时，多项扫描测得超过 `3%` 的 TLS 1.2 服务端直接断连；2017 年 2 月浏览器灰度 draft-18 时，部分中间盒又因 TLS 1.3 去掉了明文 `ChangeCipherSpec`、`session_id` 等字段而让连接失败（Chrome & Gmail 成功率 TLS 1.3 为 `92.3%`，TLS 1.2 为 `98.3%`）[[25]](https://blog.cloudflare.com/why-tls-1-3-isnt-in-browsers-yet/)。RFC 8446 因此在外层 `legacy_version` 保留填写 `0x0303`（TLS 1.2） 并发送兼容假 `ChangeCipherSpec`，靠扩展 `supported_versions (0x002b)` 识别真 TLS 1.3；同时规定 TLS 1.3 服务端被动协商低版本时，须在 `ServerHello.random` 末尾 `8 B` 写入哨兵 `"DOWNGRD\x01"`（TLS 1.2）或 `"DOWNGRD\x00"`，客户端一旦检出被中间人剥离扩展强行降级，立即抛 `illegal_parameter` 熔断连接 [[1]](https://datatracker.ietf.org/doc/html/rfc8446)。

### 1.2 HKDF 三阶密钥派生树与 Linux 内核 kTLS 零拷贝下沉

不同于 TLS 1.2 末尾一次性算 `48 B` `master_secret`，RFC 8446 §7.1 采用 RFC 5869 HKDF（HMAC 提取-扩展函数） 构造单向推进的三阶密钥树 [[1]](https://datatracker.ietf.org/doc/html/rfc8446) [[3]](https://datatracker.ietf.org/doc/html/rfc5869)：

$$\begin{aligned}
\text{HKDF-Extract}(\text{salt}, \text{IKM}) &= \text{HMAC-Hash}(\text{salt}, \text{IKM}) \\
\text{Derive-Secret}(\text{Secret}, \text{Label}, \text{Messages}) &= \text{HKDF-Expand-Label}(\text{Secret}, \text{Label}, \text{Transcript-Hash}(\text{Messages}), L)
\end{aligned}$$

![HKDF 三阶密钥树隔离各期流量，kTLS 将记录层下沉内核](assets/02-tls-mtls-handshake/fig-02.svg)

对照上图四步流水线：

1. **`Early Secret`（`0-RTT` 域）**：以全 `0` 盐值提取恢复 `PSK`（首次握手填全 `0` 种子），绑定 `ClientHello` 转录派生早发流量密钥；因未混入本轮临时 `ECDHE`，前向安全受限于 `STEK` 轮换周期。
2. **`Handshake Secret`（握手加密域）**：混入本轮 `X25519` 共享秘密 $`Z`$，绑定 `ClientHello || ServerHello` 转录加密后续握手消息与证书。中间人篡改首包任意比特，都会导致握手密文 AEAD 认证标签当场校验失败。
3. **`Master Secret`（`1-RTT` 业务与恢复域）**：推进提取出双向业务流量密钥 `application_traffic_secret_0`，并在客户端 `Finished` 后派生 `resumption_master_secret` 供签发下次恢复 `PSK`。长连接记录数逼近 AES-GCM 重设水线（如 $`2^{24.5}`$ 条）时，发一条轻量 `KeyUpdate` 即可步进换钥而无需重握手 [[1]](https://datatracker.ietf.org/doc/html/rfc8446)。
4. **Linux 内核 `kTLS`（`SOL_TLS`）数据面卸载**：传统用户态 TLS 无法直接用 `sendfile()`，须将页缓存明文拷回用户态 `SSL_write()` 加密后再拷入套接字，多跑两趟内存总线 [[8]](https://netdevconf.info/1.2/papers/ktls.pdf)。Linux `net/tls/`（`kTLS`）让用户态密码库仅跑首包握手，算出 `128/256-bit`（`128-bit` 或 `256-bit`）会话密钥与 `64-bit` 序列号后经 `setsockopt(SOL_TLS)` 注入内核 [[5]](https://docs.kernel.org/networking/tls.html)；此后 `sendfile()` 直通内核 `TLS_SW`（`AES-NI`/`VAES`）或智能网卡 `TLS_HW` 硬件内联加密 [[6]](https://docs.kernel.org/networking/tls-offload.html)。Netflix Open Connect 在 FreeBSD 上走的是同一思路（内核 TLS 加 `sendfile()`），2017 年文中纯 TLS 流量做到约 `90 Gbps`，瓶颈在内存带宽 [[26]](https://netflixtechblog.com/serving-100-gbps-from-an-open-connect-appliance-cdb51dda3b99)。

现场用 `openssl s_client` 与 `/proc/net/tls_stat` 核验握手参数及 `kTLS` 卸载水位：

```bash
$ openssl s_client -connect api.example.com:443 -servername api.example.com -tls1_3 -brief </dev/null
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_128_GCM_SHA256
Peer certificate: CN = api.example.com
Hash used: SHA256
Signature type: ECDSA
Verification: OK
Server Temp Key: X25519, 253 bits

$ cat /proc/net/tls_stat
TlsCurrTxSw                     18420
TlsCurrRxSw                     18395
TlsCurrTxDevice                 4096
TlsCurrRxDevice                 4096
TlsDecryptError                 0
```

确认 `Server Temp Key` 为 `X25519, 253 bits`，`TlsCurrTxSw` / `TlsCurrTxDevice` 非零且 `TlsDecryptError` 为 `0`。

---

## 第 2 章 · 握手与记录层 CPU 预算算术及分布式 STEK 轮换：重连风暴怎样压满 32 核网关

许多网关压测只跑 `40 Gbps` 长连接带宽，见 CPU 不到 `15%` 便上线；一旦网络闪断触发十万客户端同秒重连，整排网关 CPU 瞬间打满 `100%` 连健康检查都超时，陷入正反馈雪崩（示意场景；Slack 2022-02-22 复盘记录的同类正反馈发生在缓存与数据库层，见 5.2 [[24]](https://slack.engineering/slacks-incident-on-2-22-22/)）。容量规划需拆算非对称握手核数与对称记录层核数。

### 2.1 非对称签名 vs 对称 AEAD：重连风暴下的 CPU 核数边界推导

在 `3.0 GHz` x86-64 单核上，两类开销相差悬殊：

1. **冷路径非对称签名（正比于每秒新建完整握手数 $`Q_{\text{conn}}`$）**：每条新连接需一次 `X25519` 交换加一次证书私钥签名——`ECDSA P-256` 综合耗时约 `35 μs`；`RSA-2048` 模幂耗时约 `450 μs`（慢近 `13` 倍）；`RSA-4096` 取 `1800 μs`（按 `4` 倍保守取值；若按模幂 $`O(k^3)`$ 严格外推应为约 `3600 μs`）。
2. **热路径对称 AEAD（正比于吞吐率 $`B_{\text{Gbps}}`$）**：记录层按最大 `16 KiB` 切块，开启硬件 `AES-NI` + `PCLMULQDQ` 后 `AES-128-GCM` 按约 `1.2 cpb` 估算（Intel 白皮书只给了 Westmere 2.67 GHz 上 AES-NI 的 AES-128 CTR `1.38 cpb`、CBC 解密 `1.30 cpb`，没有 GCM 数字 [[7]](https://www.intel.com/content/dam/doc/white-paper/advanced-encryption-standard-new-instructions-set-paper.pdf)）（纯软 SIMD `ChaCha20-Poly1305` 约 `2.5 cpb`（本文估算值，RFC 8439 未给出性能数字 [[22]](https://datatracker.ietf.org/doc/html/rfc8439)）。

设新建连接率为 $`Q_{\text{conn}}`$，单次握手耗时 $`t_{\text{sign}}`$（`μs`），十进制吞吐 $`B_{\text{Gbps}}`$（$`1\text{ Gbps}=1.25\times 10^8\text{ B/s}`$），AEAD 周期比 $`c_{\text{aead}}`$，核主频 $`f_{\text{GHz}}`$，总物理核数 $`C_{\text{total}}`$ 为（见 [SEC-22](./22-security-arithmetic.md)）：

$$C_{\text{total}} = C_{\text{hs}} + C_{\text{rec}} = Q_{\text{conn}} \times \frac{t_{\text{sign}}}{10^6} + \frac{(B_{\text{Gbps}} \times 10^9 / 8) \times c_{\text{aead}}}{f_{\text{GHz}} \times 10^9}$$

用 `tools/arith.py tls_cpu` 复算 `32` 核、`3.0 GHz`、`40 Gbps` 网关在稳态（`10,000` 新建/秒）与重连风暴（`80,000` 新建/秒）下的核数：

```bash
$ python3 tools/arith.py tls_cpu 10000 35 40 1.2 3.0
handshake 0.35 cores + AEAD record 2.00 cores = 2.35 cores
$ python3 tools/arith.py tls_cpu 10000 450 40 1.2 3.0
handshake 4.50 cores + AEAD record 2.00 cores = 6.50 cores
$ python3 tools/arith.py tls_cpu 10000 1800 40 1.2 3.0
handshake 18.00 cores + AEAD record 2.00 cores = 20.00 cores

$ python3 tools/arith.py tls_cpu 80000 35 40 1.2 3.0
handshake 2.80 cores + AEAD record 2.00 cores = 4.80 cores
$ python3 tools/arith.py tls_cpu 80000 450 40 1.2 3.0
handshake 36.00 cores + AEAD record 2.00 cores = 38.00 cores
$ python3 tools/arith.py tls_cpu 80000 1800 40 1.2 3.0
handshake 144.00 cores + AEAD record 2.00 cores = 146.00 cores
```

![重连风暴下 RSA-2048 耗 38 核，ECDSA 仅需 4.8 核](assets/02-tls-mtls-handshake/fig-03.svg)

三组数字直接给出容量准则：

1. **`40 Gbps` 对称加密恒占 `2.00` 核**，纯长连接带宽压测完全掩盖了非对称瓶颈。
2. **`RSA-2048` 稳态仅占 `6.5` 核（`6.50` 核），`8` 倍风暴下升至 `38.0` 核（`38.00` 核，握手 `36.00` 核）**，直接超出单机 `32` 核上限；若误上 `RSA-4096`，稳态即耗 `20.0` 核（`20.00` 核），风暴高达 `146.0` 核（`146.00` 核，握手 `144.00` 核）。
3. **部署 `ECDSA P-256` 主证 + `RSA-2048` 兼容副证**：`80,000`/秒风暴下 `ECDSA` 总计仅耗 `4.8` 核（`4.80` 核，握手 `2.80` 核），再配接入层新握手令牌桶与客户端指数退避抖动（见 [SRE-RunBook](https://zyaochen.github.io/sre-runbook/)），即可稳扛断连脉冲。

### 2.2 会话恢复演进与分布式 STEK 三槽位滑动轮换

除 `ECDSA` 外，无状态 `Session Ticket`（RFC 5077 与 TLS 1.3 `NewSessionTicket`）把恢复凭据用网关对称密钥 `STEK`（如 OpenSSL `80 B`：`16 B key_name` + `32 B` AES + `32 B` HMAC）加密后交客户端保存，免去了早期 `Session ID` 跨网关查 Redis 的延迟与单点 [[9]](https://datatracker.ietf.org/doc/html/rfc5077)。但 `STEK` 落地有两个经典陷阱：

- **各节点独立随机生成 `STEK`**：$`M=20`$ 台网关互不认识对方 `key_name`，跨机重连失败率达 $`19/20 = 95\%`$，全部退回完整握手。
- **静态共享一把 `ticket.key` 落盘常年不换**：Adam Langley 指出这等价于废掉全集群前向安全性（PFS）——数月后只要一台边缘节点被攻陷拷走静态 `STEK`（对 TLS 1.2 票据及 TLS 1.3 `0-RTT`/纯 `psk_ke` 尤甚），攻击者早先录下的全网历史抓包将被追溯解密 [[10]](https://www.imperialviolet.org/2013/06/27/botchingpfs.html)。

Cloudflare 2015 年的做法是在内存中随机生成密钥、每小时轮换、提前一小时下发作只解密钥，票据寿命与旧钥保留都是 `18 h`，全程不落盘 [[11]](https://blog.cloudflare.com/tls-session-resumption-full-speed-and-secure/)。下面的三槽位内存滑动轮换按同一思路把保留窗口收紧到 `3 h`，用来兼顾 `85%+` 恢复率（目标值）与小时级前向安全：

![三槽位 STEK 滑动轮换在 3 小时内彻底擦除历史会话前向密钥](assets/02-tls-mtls-handshake/fig-04.svg)

如上图 `0`–`4 h` 时间轴所示，轮换步长设为 `1 h`，单张票据有效期设为 `2 h`，所有网关仅在 `tmpfs`/进程内存（零磁盘落盘）维护三把密钥：

1. **三槽滑动与 `3 h` 归零**：槽位 `K1` 在 `0–1 h` 负责签发加密与解密；`1 h` 时控制面将 `K2` 切为主槽（`1–2 h` 签发加密），`K1` 退入 `1–3 h` 只读解密窗口，保证 `0.99 h` 签出的票据在完整 `2 h` 寿命内跨机可解；`2 h` 时 `K3` 接管 `2–3 h` 签发（随后进入 `3–4 h` 只读解密），`K2` 转入 `2–4 h` 解密；满 `3 h` 整点，全网同步弹出 `K1` 并调 `explicit_bzero()` 覆写归零。
2. **提前推送 + 断联单向自派生防自锁**：新密钥须提前 `5 min`–`10 min` 推入全网预备解密槽再切换签发，消除时钟差毛刺；若控制面（见 [SEC-05](./05-kms-hsm-envelope.md)）断联超 `1 h`，各节点按统一整点时间戳独立执行不可逆单向派生 $`K_{\text{next}} = \text{HKDF-Expand}(K_{\text{active}}, \text{"stek-fallback-" } \| T_{\text{hour}})`$ 后照常擦除旧钥，既保住跨机恢复率又守住前向安全（断联自派生是本文的设计建议；Cloudflare 2015 年的做法是密钥守护进程提前一小时生成并下发，各主机先把下一小时的密钥存为只解密钥来容忍时钟偏差 [[11]](https://blog.cloudflare.com/tls-session-resumption-full-speed-and-secure/)）。

## 第 3 章 · TLS 1.3 0-RTT 早发数据重放攻击与 RFC 8470 425 门禁：省掉最后 1 个 RTT 的业务边界

TLS 1.3 允许持恢复 `PSK` 的客户端在首个 `ClientHello` 同包附带 `0-RTT` 早发数据（Early Data），用 `client_early_traffic_secret` 加密首条 HTTP 请求 [[1]](https://datatracker.ietf.org/doc/html/rfc8446) [[13]](https://blog.cloudflare.com/introducing-0-rtt/)。但这省掉的最后 `1` 个 RTT，恰恰省掉了服务端注入新鲜随机挑战的机会。

### 3.1 为什么 0-RTT 天生防不住重放：缺少服务端新鲜随机数

正常 `1-RTT` 请求须等收到含服务端当场生成的 `32 B` 随机数的 `ServerHello` 后才加密发出，旧密文换条连接立刻因认证标签失败作废。而 `0-RTT` 仅凭上次留下的 `PSK` 与客户端自身构造的 `ClientHello` 加密（RFC 8446 §8）：

1. **主动跨节点重放**：攻击者截获首个 TCP 段（`ClientHello + 0-RTT EarlyData`，如 `POST /v1/pay`），向同集群十台共享 `STEK` 的边缘网关并发重播，十台网关均能合法解开 Ticket 并把十笔扣款推给后端。
2. **弱网丢包无意重传**：蜂窝网络下首包已抵网关 A 触发写库，但回程 `ServerHello` 丢失，客户端超时重连网关 B 重发同一份 `0-RTT` 首包，造成静默双写 [[12]](https://datatracker.ietf.org/doc/html/rfc8470)。

IETF RFC 8470 规定了网关与后端的显式退回协议 [[12]](https://datatracker.ietf.org/doc/html/rfc8470)：

![0-RTT 缺少服务端随机挑战，非幂等写请求须返 425 重试](assets/02-tls-mtls-handshake/fig-05.svg)

如上图所示：边缘网关转发早发请求时强制打标 `Early-Data: 1`（请求里已带该头时，RFC 8470 规定中间节点不得删除，后端照样按可能被重放处理）；业务后端凡遇非幂等接口（如 `POST /v1/pay`）带 `Early-Data: 1`，立即拒绝执行并返回 `HTTP 425 Too Early`；客户端收到 `425` 后自动等当前连接走完 `1-RTT` `Finished` 再安全重发，最终返回 `HTTP 200 OK`。

### 3.2 网关开启 0-RTT 的三道工程防线与配置实操

即便只放行 `GET`，遗留非规范写接口或昂贵慢查询仍怕重放放大。依据 RFC 8446 §8.1–8.3 与 RFC 8470，开启 `0-RTT` 须叠齐三道护栏 [[1]](https://datatracker.ietf.org/doc/html/rfc8446) [[13]](https://blog.cloudflare.com/introducing-0-rtt/)：

![开启 0-RTT 须叠加幂等分流、10 秒时间窗与单次消费缓存](assets/02-tls-mtls-handshake/fig-06.svg)

1. **HTTP 语义门禁**：网关路由层仅对静态资源或确认无副作用的 `GET`/`HEAD` 放行早发，对 `POST`/`PUT`/`DELETE` 直接返回 `425` 退回 `1-RTT` [[12]](https://datatracker.ietf.org/doc/html/rfc8470)。
2. **票据年龄时间窗（偏差 `≤ 10 s`）**：服务端比对客户端上报的混淆年龄 $`(t_{\text{now}}-t_{\text{issue}})+\text{ticket\_age\_add}\pmod{2^{32}}`$ 与本地流逝时长，偏差超 `10 s` 则静默丢弃 `EarlyData` 字节（不断开连接，平滑退回 `1-RTT`）。
3. **单次票据与 `10 s` 布隆过滤器**：每次恢复后下发全新 `NewSessionTicket`，并用双缓冲 `10 s` 时间分片布隆过滤器记录已见 `ClientHello.random`（`20,000` 次/秒、`10 s` 窗、误判率 $`10^{-4}`$ 单个过滤器约 `468 KiB`（约 `479 KB`），双缓冲共约 `936 KiB` 内存，极少数假阳性仅退回 `1-RTT`）[[1]](https://datatracker.ietf.org/doc/html/rfc8446)。

Nginx 安全配置与 `openssl s_client` 拨测验证：

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_early_data on;

location /v1/ {
    if ($ssl_early_data = "1") { set $early_method "${ssl_early_data}:${request_method}"; }
    if ($early_method !~ "^(|1:(GET|HEAD))$") { return 425; }
    proxy_set_header Early-Data $ssl_early_data;
    proxy_pass http://upstream_backend;
}
```

```bash
$ openssl s_client -connect api.example.com:443 -tls1_3 -sess_out sess.pem </dev/null
$ printf "POST /v1/pay HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\n\r\n" > early_post.http
$ openssl s_client -connect api.example.com:443 -tls1_3 -sess_in sess.pem -early_data early_post.http </dev/null
Reused, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Early data was accepted
HTTP/1.1 425 Too Early
```

---

## 第 4 章 · 大规模东西向双向 mTLS 工程：SAN URI 身份绑定、四阶段无损迁移与 ALPN 陷阱

多租户混部集群内部网络并非安全区。将东西向调用切为双向 mTLS，在建连首毫秒完成双向密码学验真，是零信任工作负载身份（见 [SEC-07](./07-spiffe-zero-trust.md)）的传输层底座 [[15]](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) [[17]](https://istio.io/latest/docs/tasks/security/authentication/mtls-migration/)。

### 4.1 双向握手密码学校验与 SAN URI 工作负载身份绑定

TLS 1.3（RFC 8446 §4.3.2、§4.4.2）双向握手中，服务端发送加密的 `CertificateRequest` 限定可信工作负载 CA；客户端呈递密文 `{Certificate}` 与私钥签名的 `{CertificateVerify}`（绑定完整双向握手转录哈希），既避免客户端身份被旁路嗅探，又杜绝中间节点截获证书跨连接冒用 [[1]](https://datatracker.ietf.org/doc/html/rfc8446)。

![双向 mTLS 靠 SAN URI 绑定工作负载身份，与源 IP 解耦](assets/02-tls-mtls-handshake/fig-08.svg)

如上图所示，授权层须严守两条铁律：

1. **废除源 IP 与 `Common Name (CN)`，唯一采信 `SAN URI`**：容器扩缩容使 Pod IP 秒级漂移，且 `CN` 是无类型的自由文本，RFC 9525 明确规定不得用 Common Name 标识服务 [[27]](https://datatracker.ietf.org/doc/html/rfc9525)，身份应放在 RFC 5280 定义的 SAN 扩展里 [[14]](https://datatracker.ietf.org/doc/html/rfc5280)。SPIFFE `X.509-SVID` 标准将身份写入扩展 `SAN URI`，如 `spiffe://prod/ns/order/sa/api` [[15]](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)，Envoy 验签后直接提取 URI 匹配 RBAC 授权表。
2. **会话恢复绑定对端身份**：双向连接借 `Session Ticket` 恢复时，网关须将首次验证通过的客户端 `SAN URI` 与信任锚版本封入票据载荷，防止吊销后凭旧票越权（这是本文的工程建议；Envoy 文档只说明服务端支持 RFC 5077 票据恢复，且可跨热重启和并行实例共享 [[18]](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl)）。

### 4.2 存量集群 Permissive 到 Strict 四阶段灰度收口

存量集群直接开全局 `STRICT`，未挂 Sidecar 的批任务等明文调用方会全部被拒 [[17]](https://istio.io/latest/docs/tasks/security/authentication/mtls-migration/)；`kubelet` 没有网格证书，若关掉了 Istio 默认开启的探针重写，明文健康探针也会失败并触发 Pod 反复重启。应按四阶段灰度推进：

![东西向 mTLS 按四阶段灰度收紧，零断流清退明文调用方](assets/02-tls-mtls-handshake/fig-07.svg)

1. **`Permissive` 双受期**：接收端靠 `tls_inspector` 窥探首字节（`0x16` 走 mTLS，否则走明文），按 `connection_security_policy="none"` 拉出全部未加密调用源逐一改造。
2. **客户端先行发证（密文率 `≥99.9%`）**：先给调用方下发短期证书，开启代理探针重写（`rewriteAppHTTPProbe: true`）或剥离独立探针端口，确认全网密文占比越过 `≥99.9%`（`99.9%` 以上）。
3. **`SAN` 影子审计（`0%` 误拦）**：加载 `SAN URI` 规则跑满 `24 h` Shadow / Dry-Run（覆盖凌晨低峰定时批任务），核实合法流量误拦率严格为 `0%`。
4. **`Strict` 强制收口（`100%` 双向鉴权）**：按「单服务 → 命名空间 → 全局」切入 `STRICT` 达成 `100%` 密文鉴权，保留 `1 min` 单点降级熔断阀，并给连接池 `max_connection_duration` 加 `±15%` 随机抖动防同步重连脉冲。

### 4.3 ALPN 应用层协议协商错配与 Envoy 统计指标定界

全加密通道下，代理靠 RFC 7301 ALPN 扩展协商上层协议（`h2` 走 gRPC/HTTP2，`http/1.1` 走 REST）[[16]](https://datatracker.ietf.org/doc/html/rfc7301)。上下游 ALPN 集合无交集时服务端直接回致命告警 `no_application_protocol`（Alert 120）断连；若漏配 ALPN 把 HTTP/2 帧当文本读则报 `400`/`503 UC`（现场经验；Envoy 文档只说明 HTTP 连接管理器依据 ALPN 与协议推断区分 HTTP/1.1 和 HTTP/2 [[18]](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl)）。现场用两条命令 30 秒定界：

```bash
$ openssl s_client -connect order-svc.prod.svc:8443 -servername order-svc.prod.svc \
    -cert /run/spire/certs/svid.pem -key /run/spire/certs/key.pem \
    -CAfile /run/spire/certs/bundle.pem -alpn h2 -tls1_3 </dev/null
Protocol  : TLSv1.3
Cipher    : TLS_AES_128_GCM_SHA256
ALPN protocol: h2
Verify return code: 0 (ok)

$ curl -s http://127.0.0.1:15000/stats | rg 'listener.*ssl\.(handshake|fail_|connection_error)'
listener.0.0.0.0_8443.ssl.handshake: 1492810
listener.0.0.0.0_8443.ssl.fail_verify_no_cert: 0
listener.0.0.0.0_8443.ssl.fail_verify_error: 0
listener.0.0.0.0_8443.ssl.fail_verify_san: 24
listener.0.0.0.0_8443.ssl.connection_error: 3
```

`fail_verify_no_cert` 代表无证客户端撞上 `Strict`；`fail_verify_error` 代表 CA 信任链或有效期异常（见 [SEC-04](./04-cert-rotation-outages.md)）；`fail_verify_san: 24` 则精确锁定对端 `SAN URI` 未进白名单 [[28]](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/stats)。

---

## 第 5 章 · 密码套件四级收敛治理与三起 TLS 生产故障复盘

### 5.1 密码套件四级治理矩阵：清退 TLS 1.0/1.1、静态 RSA 与 CBC 填充隐患

依据正式废止 TLS 1.0/1.1 的 RFC 8996 [[19]](https://datatracker.ietf.org/doc/html/rfc8996)、RFC 9325 [[20]](https://datatracker.ietf.org/doc/html/rfc9325) 与 Mozilla Server Side TLS Guidelines v5.7 [[23]](https://ssl-config.mozilla.org/guidelines/5.7.json)，`3.0 GHz` 基准核上的密码套件按四级收敛：

![网关密码套件按四级收敛，彻底清退静态 RSA 与 CBC 模式](assets/02-tls-mtls-handshake/fig-09.svg)

- **`L1 首选主力`（`TLS_AES_128_GCM_SHA256`）**：TLS 1.3 完整握手必走 `X25519`/`ECDHE`，具备前向安全（纯 PSK 的 `psk_ke` 恢复除外），开启 `AES-NI` 仅耗 `1.2 cpb`，南北向与东西向默认首选。
- **`L1 移动并行`（`TLS_CHACHA20_POLY1305_SHA256`）**：纯整数 ARX 流密码（RFC 8439），无 AES 硬件指令的低端移动/IoT 芯片上纯软件实现也够快（`2.5 cpb` 为本文估算值），且不像查表式 AES 那样受缓存碰撞计时攻击影响 [[22]](https://datatracker.ietf.org/doc/html/rfc8439)；关闭服务端强行抢选偏好即可让无硬件加速终端自动命中。
- **`L2 兼容兜底`（TLS 1.2 `ECDHE-ECDSA-AES128-GCM-SHA256`）**：仅留给存量 TLS 1.2 合规终端，死守 `ECDHE + AEAD` 底线（签名 `35 μs` + `1.2 cpb`）；受控东西向网格建议只开 `TLSv1.3`。
- **`L4 红线禁令`（`TLS_RSA_WITH_AES_128_CBC_SHA` 及 `3DES`/`RC4`）**：静态 RSA 解密耗 `450 μs` 且零前向安全，叠加 MAC-then-Encrypt `CBC` 模式还会暴露于 IEEE S&P 2013 Lucky Thirteen（Lucky13） 百纳秒级填充验证时序侧信道 [[21]](https://ieeexplore.ieee.org/document/6547131)，须经日志审计后全网清零。

### 5.2 TLS 握手与重连风暴：一起事故、一份测量和一个示意

1. **【公开事故】Slack 2022-02-22 缓存层抖动引发数据库级联过载，客户端 boot 失败**：Consul agent 分批升级后逐台重启，Mcrib 把离开服务目录的 memcached 节点换成空的备用节点、并清空重新加入的节点，缓存命中率下降；按用户分片的 Vitess 键空间上查询 GDM 成员的 scatter query 随缓存缺失超线性增长并大量超时，缓存回填不上，客户端 boot 变慢、失败，自动重试（已带指数退避与抖动）继续加压；团队靠限流 client boot、把查询改成只读缓存缺失的数据并读副本，逐步恢复 [[24]](https://slack.engineering/slacks-incident-on-2-22-22/)。护栏：入口对新会话（boot / 新建连接）限流，优先保已建连接，SDK 采用指数退避加随机抖动。
2. **【公开事件·审计报告】TLS 1.3 早期草案先撞上版本不容忍的服务端、再撞上中间盒僵化（2016–2017）**：草案在 ClientHello 版本字段直接写 3.4 时，多项全网扫描测得超过 `3%` 的 TLS 1.2 服务端直接断连，draft-16 因此把版本协商挪进 `supported_versions` 扩展、ClientHello 版本回填 `0x0303`；2017 年 2 月 Chrome 与 Firefox 小比例开启 draft-18 后，部分拦截型和被动型中间盒因 TLS 1.3 去掉了 `ChangeCipherSpec`、`session_id` 等字段而让连接失败（Chrome & Gmail 成功率 TLS 1.2 为 `98.3%`、TLS 1.3 为 `92.3%`；Firefox & Cloudflare 为 `97.8%` 对 `96.1%`），draft-22 加入中间盒兼容改动后才拉平 [[25]](https://blog.cloudflare.com/why-tls-1-3-isnt-in-browsers-yet/)。护栏：任何协议栈、后量子 `KeyShare` 或套件删减变更均应按小流量分桶灰度对比握手成功率。
3. **【示意】静态 `STEK` 泄密隐患与整点硬切换恢复率雪崩**：静态落盘的 `ticket.key` 会废掉全站前向安全 [[10]](https://www.imperialviolet.org/2013/06/27/botchingpfs.html)，某团队改为整点暴力覆盖单把密钥，每逢整点存量票据全部失效，恢复率从 `85%` 摔到 `10%`，完整握手占比从 `15%` 升到 `90%`，握手 CPU 约翻 `6` 倍（示意数字）。护栏：执行三槽位滑动、提前推送预备槽与断联 HKDF 单向自派生。

---

## 第 6 章 · Runbook：TLS 1.3、0-RTT 与东西向 mTLS 加固排障清单（12 条）

- [ ] **1. 核验协议底线与 `X25519` 首包命中率**：执行 `openssl s_client -connect <host>:443 -tls1_1 </dev/null` 与 `-tls1_3 -brief </dev/null`。判据：TLS 1.0/1.1 须 `100%` 握手失败；TLS 1.3 输出 `Server Temp Key: X25519, 253 bits`，网关 `HelloRetryRequest` 占比 `< 0.5%`。
- [ ] **2. 清零静态 RSA 与 CBC 密码套件**：执行 `openssl ciphers -v '<ciphers>'` 核验。判据：不含 `Kx=RSA`、`CBC`、`3DES`、`RC4`；同时保留 `TLS_AES_128_GCM_SHA256` 与 `TLS_CHACHA20_POLY1305_SHA256`。
- [ ] **3. 按 `8` 倍重连风暴核算 CPU 并挂 `ECDSA` 主证**：用 `python3 tools/arith.py tls_cpu <8x_qps> <sign_us> <gbps> 1.2 <ghz>` 复算。判据：主力证书用 `ECDSA P-256`（`35 μs`，`80,000`/秒 + `40 Gbps` 仅 `4.80` 核），禁用 `RSA-4096`（`1800 μs`），风暴总核数 `< 可用核数 × 60%`。
- [ ] **4. 开启新建握手令牌桶与 SDK 退避抖动**：核查 Envoy `overload_manager` / 监听限流与客户端 SDK。判据：握手 CPU 达 `80%` 水线时快速拒止超额新连接保长连接，客户端重连强制指数退避 + Full Jitter。
- [ ] **5. 验证宿主机 `AES-NI` 透传与 `kTLS` 状态**：执行 `lscpu | rg 'aes|vaes'` 与 `cat /proc/net/tls_stat`。判据：CPU flags 必含 `aes`；开启 `kTLS` 节点 `TlsCurrTxSw`/`TlsCurrTxDevice` 递增且 `TlsDecryptError = 0`。
- [ ] **6. 验收三槽位 `STEK` 纯内存滑动轮换**：检查会话恢复率与密钥介质。判据：恢复率稳定 `75%`–`90%` 且整点波动 `< 2%`；`STEK` 仅驻留内存/tmpfs，`[K1, K2, K3]` 单钥满 `3 h`（`10800 s`）调 `explicit_bzero` 清零，具备断联 HKDF 单向派生兜底。
- [ ] **7. 实测 `0-RTT` 非幂等 `425` 拦截与伪造头剥离**：用 `openssl s_client -sess_in sess.pem -early_data early_post.http` 拨测。判据：早发写请求 `100%` 返 `HTTP 425 Too Early`；请求已带 `Early-Data: 1` 时网关原样透传（RFC 8470 禁止中间节点删除），后端对其中的非幂等请求同样返回 `425`。
- [ ] **8. 收紧 `0-RTT` `10 s` 时间窗与去重过滤器**：核查网关票据年龄阈值与重放缓存。判据：`obfuscated_ticket_age` 容忍偏差 `≤ 10 s`，启用 `10 s` 滚动布隆过滤器或单次票据，超窗早发包平滑退回 `1-RTT` 不断连。
- [ ] **9. 强制东西向 `SAN URI` 授权，废止 `CN`/IP 白名单**：执行 `openssl x509 -in svid.pem -noout -ext subjectAltName` 并审策略。判据：证书必含 `URI:spiffe://...`，RBAC 规则 `100%` 绑定 `SAN URI`。
- [ ] **10. 严守 `Permissive → Strict` 四项切换门禁**：核查 `connection_security_policy="none"` 与 Shadow 日志。判据：密文占比 `≥99.9%`、`kubelet` 探针已重写或分端口、Dry-Run `24 h` 误拦 `0%`、`1 min` 单点回退开关实测有效后方可切 `Strict`。
- [ ] **11. 校验双向 mTLS `ALPN` 交集与连接存活抖动**：查 `curl -s 127.0.0.1:15000/stats | rg 'ssl\.(fail_verify|connection_error)'` 与 `ss -ti`。判据：上下游 `ALPN`（`h2`/`http/1.1`）匹配无 `Alert 120`，`max_connection_duration` 附带 `±15%` 随机抖动。
- [ ] **12. 配置传输层安全 SLI 告警（见 [`SRE-Observability`](https://zyaochen.github.io/sre-observability/)）**：监控 `ssl.handshake`、`fail_verify_san`、恢复率与 `HTTP 425` 占比。判据：握手 CPU 超预算 `70%` 或恢复率环比掉 `> 15%` 立即告警。

## 延伸阅读

- 📎 [SEC-01｜密码与证书｜工程密码学底座：AEAD 对称加密、非对称签名、熵池枯竭、Nonce 复用与后量子混合协商](./01-crypto-primitives-pitfalls.md)：本篇记录层 `AES-GCM` $`2^{32}`$ Nonce 安全水线、`ECDSA` 签名随机数陷阱以及 `X25519MLKEM768` 后量子混合 `KeyShare` 分片算术的底层推导。
- 📎 [SEC-03｜密码与证书｜内部 PKI 与吊销雪崩：根与中间 CA 离线分层、证书透明度、CRL 膨胀与 OCSP 软硬失败风暴](./03-pki-ca-revocation.md)：握手期间服务端怎样通过 OCSP Stapling 证明证书未被吊销，以及 Stapling 失效为何会演变成打垮 CA 的查询风暴。
- 📎 [SEC-04｜密码与证书｜全自动证书生命周期：ACME/cert-manager 续期水线、双证书平滑轮换、时钟偏置与过期事故复盘](./04-cert-rotation-outages.md)：证书 `notBefore` / `notAfter` 时钟偏置容忍度、热加载不断流切换与公开过期故障拆解。
- 📎 [SEC-07｜身份与机密｜零信任网络与工作负载身份：BeyondCorp 去边界架构、SPIFFE/SPIRE 短周期签发与跨集群身份联邦](./07-spiffe-zero-trust.md)：第 4 章中 `spiffe://` `SAN URI` 短期证书怎样由节点 SPIRE Agent 自动证明工作负载身份并按小时级轮换。
- 📎 [SEC-22｜索引｜安全工程算术速查：七组公式、适用条件与复算脚本](./22-security-arithmetic.md) 与 [SRE-Network · 传输与四七层负载均衡](https://zyaochen.github.io/sre-network/)：`tls_cpu` 与 `pqc_size` 完整参数边界，以及底层 TCP 三次握手队列（SYN Backlog）、ECMP 哈希重排与 Anycast 切流保护。

## 参考文献

[1] Eric Rescorla. The Transport Layer Security (TLS) Protocol Version 1.3. RFC 8446 (2018) [https://datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446)

[2] Tim Dierks & Eric Rescorla. The Transport Layer Security (TLS) Protocol Version 1.2. RFC 5246 (2008) [https://datatracker.ietf.org/doc/html/rfc5246](https://datatracker.ietf.org/doc/html/rfc5246)

[3] Hugo Krawczyk & Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869 (2010) [https://datatracker.ietf.org/doc/html/rfc5869](https://datatracker.ietf.org/doc/html/rfc5869)

[4] Adam Langley, Mike Hamburg & Sean Turner. Elliptic Curves for Security. RFC 7748 (2016) [https://datatracker.ietf.org/doc/html/rfc7748](https://datatracker.ietf.org/doc/html/rfc7748)

[5] Linux Kernel Organization. Kernel TLS Documentation (Documentation/networking/tls.rst) (2024) [https://docs.kernel.org/networking/tls.html](https://docs.kernel.org/networking/tls.html)

[6] Linux Kernel Organization. Kernel TLS Offload Documentation (Documentation/networking/tls-offload.rst) (2024) [https://docs.kernel.org/networking/tls-offload.html](https://docs.kernel.org/networking/tls-offload.html)

[7] Shay Gueron. Intel Advanced Encryption Standard (AES) New Instructions Set White Paper, Revision 3.0 (2010) [https://www.intel.com/content/dam/doc/white-paper/advanced-encryption-standard-new-instructions-set-paper.pdf](https://www.intel.com/content/dam/doc/white-paper/advanced-encryption-standard-new-instructions-set-paper.pdf)

[8] Dave Watson. kTLS: TLS in the Linux Kernel. Netdev 1.2 (2016) [https://netdevconf.info/1.2/papers/ktls.pdf](https://netdevconf.info/1.2/papers/ktls.pdf)

[9] Joseph Salowey, Hao Zhou, Pasi Eronen & Hannes Tschofenig. Transport Layer Security (TLS) Session Resumption without Server-Side State. RFC 5077 (2008) [https://datatracker.ietf.org/doc/html/rfc5077](https://datatracker.ietf.org/doc/html/rfc5077)

[10] Adam Langley. How to botch TLS forward secrecy. ImperialViolet (2013) [https://www.imperialviolet.org/2013/06/27/botchingpfs.html](https://www.imperialviolet.org/2013/06/27/botchingpfs.html)

[11] Zi Lin. TLS Session Resumption: Full-speed and Secure. CloudFlare Blog (2015-02-24) [https://blog.cloudflare.com/tls-session-resumption-full-speed-and-secure/](https://blog.cloudflare.com/tls-session-resumption-full-speed-and-secure/)

[12] Martin Thomson, Mark Nottingham & Willy Tarreau. Using Early Data in HTTP. RFC 8470 (2018) [https://datatracker.ietf.org/doc/html/rfc8470](https://datatracker.ietf.org/doc/html/rfc8470)

[13] Nick Sullivan. Introducing Zero Round Trip Time Resumption (0-RTT). Cloudflare Blog (2017-03-15) [https://blog.cloudflare.com/introducing-0-rtt/](https://blog.cloudflare.com/introducing-0-rtt/)

[14] Dave Cooper et al. Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile. RFC 5280 (2008) [https://datatracker.ietf.org/doc/html/rfc5280](https://datatracker.ietf.org/doc/html/rfc5280)

[15] SPIFFE Project (CNCF). SPIFFE X.509-SVID Specification (2024) [https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)

[16] Stephan Friedl, Andrei Popov, Adam Langley & Emile Stephan. Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension. RFC 7301 (2014) [https://datatracker.ietf.org/doc/html/rfc7301](https://datatracker.ietf.org/doc/html/rfc7301)

[17] Istio Authors. Istio Security: Mutual TLS Migration Guide (2024) [https://istio.io/latest/docs/tasks/security/authentication/mtls-migration/](https://istio.io/latest/docs/tasks/security/authentication/mtls-migration/)

[18] Envoy Proxy Authors. Envoy TLS Architecture & Statistics Reference (2024) [https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl)

[19] Kathleen Moriarty & Stephen Farrell. Deprecating TLS 1.0 and TLS 1.1. RFC 8996 / BCP 195 (2021) [https://datatracker.ietf.org/doc/html/rfc8996](https://datatracker.ietf.org/doc/html/rfc8996)

[20] Yaron Sheffer, Pierre Saint-Andre & Thomas Fossati. Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS). RFC 9325 / BCP 195 (2022) [https://datatracker.ietf.org/doc/html/rfc9325](https://datatracker.ietf.org/doc/html/rfc9325)

[21] Nadhem J. AlFardan & Kenneth G. Paterson. Lucky Thirteen: Breaking the TLS and DTLS Record Protocols. IEEE Symposium on Security and Privacy (2013) [https://ieeexplore.ieee.org/document/6547131](https://ieeexplore.ieee.org/document/6547131)

[22] Yoav Nir & Adam Langley. ChaCha20 and Poly1305 for IETF Protocols. RFC 8439 (2018) [https://datatracker.ietf.org/doc/html/rfc8439](https://datatracker.ietf.org/doc/html/rfc8439)

[23] Mozilla Security. Server Side TLS Guidelines v5.7 (2023) [https://ssl-config.mozilla.org/guidelines/5.7.json](https://ssl-config.mozilla.org/guidelines/5.7.json)

[24] Laura Nolan. Slack's Incident on 2-22-22. Slack Engineering Blog (2022) [https://slack.engineering/slacks-incident-on-2-22-22/](https://slack.engineering/slacks-incident-on-2-22-22/)

[25] Nick Sullivan. Why TLS 1.3 isn't in browsers yet. Cloudflare Blog (2017) [https://blog.cloudflare.com/why-tls-1-3-isnt-in-browsers-yet/](https://blog.cloudflare.com/why-tls-1-3-isnt-in-browsers-yet/)

[26] Drew Gallatin. Serving 100 Gbps from an Open Connect Appliance. Netflix TechBlog (2017) [https://netflixtechblog.com/serving-100-gbps-from-an-open-connect-appliance-cdb51dda3b99](https://netflixtechblog.com/serving-100-gbps-from-an-open-connect-appliance-cdb51dda3b99)

[27] Peter Saint-Andre & Rich Salz. Service Identity in TLS. RFC 9525 (2023) [https://datatracker.ietf.org/doc/html/rfc9525](https://datatracker.ietf.org/doc/html/rfc9525)

[28] Envoy Proxy Authors. Listener Statistics: TLS statistics [https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/stats](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/stats)

---

上一篇：[SEC-01｜密码与证书｜工程密码学底座：AEAD 对称加密、非对称签名、熵池枯竭、Nonce 复用与后量子混合协商](./01-crypto-primitives-pitfalls.md) · [目录](./README.md) · 下一篇：[SEC-03｜密码与证书｜内部 PKI 与吊销雪崩：根与中间 CA 离线分层、证书透明度、CRL 膨胀与 OCSP 软硬失败风暴](./03-pki-ca-revocation.md)
