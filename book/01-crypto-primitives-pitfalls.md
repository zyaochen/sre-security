# SEC-01｜密码与证书｜工程密码学底座：AEAD 对称加密、非对称签名、熵池枯竭、Nonce 复用与后量子混合协商

> 🎯 **这篇文档解决什么问题**：生产环境极少有数据失窃源于正面攻破 `AES-256` 轮函数或 `Curve25519` 离散对数；绝大多数密码灾难都出在工程边界——无状态多副本用随机 `96-bit` Nonce 跑穿 $`2^{32}`$ 生日界致认证子密钥裸奔、虚拟机与容器快照克隆复制内核熵池吐出重复随机流、`ECDSA` 签名复用一次随机数 $`k`$ 被两步模逆反解出长期私钥，以及开启后量子混合协商 `X25519+ML-KEM768` 后 `ClientHello` 跨出单个 TCP `1460 B` 分段遭老旧防火墙丢包。本文把对称 AEAD、内核 CSPRNG、确定性签名与后量子分片拆到字节和公式级，给出兼顾机密防线与生产可用性的工程基线。
>
> 使用方式：选型存储/通信加密或信封加密读第 1 章；排查冷启动卡顿、快照克隆与凭据熵度读第 2 章；评估证书与制品签名迁移读第 3 章；灰度后量子 TLS 1.3 混合密钥交换读第 4–5 章；上线前逐项勾选第 6 章的 12 条量化 Runbook。

## 导读 · 先给结论

密码原语是全书最底层的信任根与身份锚点，也决定了检测响应与防自锁的边界：随机源或 Nonce 唯一性一旦失守，上层双向 `mTLS`（[SEC-02](./02-tls-mtls-handshake.md)）、内部 PKI（[SEC-03](./03-pki-ca-revocation.md)）、KMS 信封加密（[SEC-05](./05-kms-hsm-envelope.md)）与零信任工作负载身份（[SEC-07](./07-spiffe-zero-trust.md)）会在零告警下静默失效；反之，若盲目阻塞等待熵源或忽视分片预算强推大尺寸公钥，安全改造就会反噬生产流量。五条核心结论如下：

1. **对称加密默认用 AEAD，按 Nonce 管理模型选型**：禁用裸 `AES-CBC`。单连接严格递增计数器场景（如 `TLS 1.3` 记录层 [[6]](https://datatracker.ietf.org/doc/html/rfc8446)）用 `AES-256-GCM` [[1]](https://csrc.nist.gov/pubs/sp/800/38/d/final) 吃满 `AES-NI` 的 `0.6–1.2 cpb` 吞吐；多节点无协调随机 Nonce 场景优先选 `192-bit` 空间的 `XChaCha20-Poly1305` [[5]](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha) 或抗复用的 `AES-256-GCM-SIV` [[3]](https://datatracker.ietf.org/doc/html/rfc8452)。
2. **`96-bit` 随机 Nonce 到 $`2^{32}`$ 次前须轮换密钥**：按 NIST SP 800-38D [[1]](https://csrc.nist.gov/pubs/sp/800/38/d/final) 碰撞上限 $`P_{\text{coll}} \le 2^{-32}`$（$`2.328 \times 10^{-10}`$），按该碰撞上限反推，单密钥随机抽取 `96-bit` Nonce 约 `60.7 亿` 次（$`6,074,001,000`$）触线；SP 800-38D §8.3 对随机 IV 另行规定单密钥调用总数不得超过 $`2^{32}`$ 次（约 `42.9 亿` 次，$`P_{\text{coll}} \approx 1.164 \times 10^{-10} = 2^{-33.00}`$）；`50,000 QPS` 集群共用一把静态密钥不到 `24 h` 即撞线。
3. **Linux 随机源走 `getrandom(0)`，快照克隆配齐 `vmgenid` 重混**：内核 `ChaCha20` 池攒够 `256-bit` 初始熵置 `crng_init=2` 前 [[8]](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/char/random.c)，早启动裸读旧 `/dev/urandom` 会产出弱密钥 [[12]](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger)；虚机热快照克隆若缺 `16 B` ACPI `vmgenid` 重混 [[10]](https://www.qemu.org/docs/master/specs/vmgenid.html)，克隆副本将吐出完全相同的 Nonce。
4. **非对称签名全面转向确定性 Nonce**：传统 `ECDSA P-256` 每次随机抽标量 $`k`$ [[14]](https://csrc.nist.gov/pubs/fips/186-5/final)，两条消息复用同一 $`k`$ 即可在 `< 1 ms` 内算术反解长期私钥；新建服务首选原生确定性的 `Ed25519`（公钥 `32 B`、签名 `64 B` [[16]](https://datatracker.ietf.org/doc/html/rfc8032)），存量 `ECDSA` 需启用 RFC 6979 [[15]](https://datatracker.ietf.org/doc/html/rfc6979)。
5. **后量子先上混合密钥封装 `X25519+ML-KEM768`，缓切全链证书**：`X25519MLKEM768`（公钥 `1216 B`、密文 `1120 B`，净增 `2272 B` [[21]](https://csrc.nist.gov/pubs/fips/203/final) [[23]](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem)）仅把握手从 `2200 B`（`2` 段）扩至 `4472 B`（`4` 段），未超 `MSS = 1460 B` 下的 `IW10` 窗口（`14,600 B` / `14600 B`），`+0` 额外 RTT；全套 `ML-DSA-65` [[22]](https://csrc.nist.gov/pubs/fips/204/final) 证书链则会涨至 `15,400 B`（`11` 段）触发 `+1 RTT`，且跨段 `ClientHello` 需防老旧中间件丢包 [[24]](https://blog.cloudflare.com/pq-2024/)。

![原语本身很少被攻破，绝大多数失守出在随机数与边界](assets/01-crypto-primitives-pitfalls/fig-01.svg)

---

## 第 1 章 · AEAD 对称认证加密与 Nonce 复用的代数灾难

只加密不认证的对称密文等同于裸奔。传统 `AES-CBC` 缺乏完整性保护，攻击者翻转密文块 $`C_{i-1}`$ 特定比特即可精准篡改明文 $`P_i = D_K(C_i) \oplus C_{i-1}`$，若服务端泄露 PKCS#7 填充报错差异，还会遭 Padding Oracle 在每字节平均 `128` 次探测内逐字节还原明文。现代工程铁律只有一条：对称加密一律直接使用原生的 AEAD（认证加密带关联数据）原语，并将租户 ID、表名或记录主键塞进明文传输但强制验真的 `AAD` 槽位，阻断跨记录密文剪切重放。

### 1.1 三种主流 AEAD 原语的微架构与安全边界

生产选型聚焦三族原语：`AES-GCM`（NIST SP 800-38D [[1]](https://csrc.nist.gov/pubs/sp/800/38/d/final)）、`ChaCha20-Poly1305` / `XChaCha20-Poly1305`（RFC 8439 [[2]](https://datatracker.ietf.org/doc/html/rfc8439)、CFRG [[5]](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha)）与抗复用的 `AES-GCM-SIV`（RFC 8452 [[3]](https://datatracker.ietf.org/doc/html/rfc8452)）。

![分布式随机 Nonce 场景优先选 AES-GCM-SIV 或 XChaCha20](assets/01-crypto-primitives-pitfalls/fig-02.svg)

`AES-256-GCM` 用 `AES-CTR` 把 `96-bit`（`12 B`）Nonce 拼上 `32-bit` 块序号产出密钥流，并在有限域 $`\text{GF}(2^{128})`$ 上以秘密子密钥 $`H = E_K(0^{128})`$ 对 `AAD` 与密文做 `GHASH` 多项式求值产出 `16 B` Tag。在具备 `AES-NI` 与无进位乘法 `PCLMULQDQ` 指令的 x86-64 / ARMv8 服务器上，单核开销低至 `0.6–1.2 cpb`（`3.0 GHz` 单核吞吐达 `20–40 Gbps`）；一旦退回纯软件查表，吞吐显著下降且 `S-Box` 访存会暴露 L1 缓存时序侧信道。

`ChaCha20-Poly1305` 采用纯软件 ARX（模加、移位、异或）运算 [[2]](https://datatracker.ietf.org/doc/html/rfc8439)，无查表分支，在端侧芯片上天然具备常数时间抗侧信道能力，x86 AVX2 开销为 `1.5–2.5 cpb`。其扩展变体 `XChaCha20-Poly1305` 先拿前 `128-bit` Nonce 经 `HChaCha20` 派生子密钥，再配剩余 `64-bit` Nonce 加密 [[5]](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha)，将 Nonce 扩至 `192-bit`（`24 B`），随机安全上限跨越 `> 2^80` 次。

`AES-256-GCM-SIV` [[3]](https://datatracker.ietf.org/doc/html/rfc8452) 采用两遍（Two-Pass）结构：先由 Nonce 派生本条消息的子密钥，再以 `POLYVAL` 扫过 `AAD`、明文与长度块，异或 Nonce 后经 AES 加密合成兼作初始计数器的标签 `SIV`，再驱动 `AES-CTR` 加密。x86 `AES-NI` 开销升至 `1.1–1.8 cpb` 且不支持零缓冲流式解密，但即使同一密钥下偶发撞上相同 `96-bit` Nonce，只要明文差 `1 bit` 合成的 `SIV` 就完全不同，既不泄密钥流也不泄认证键，仅在明文完全相等时暴露相等性。

### 1.2 为什么 `AES-GCM` 复用一次 Nonce 就会满盘皆输

在 `AES-GCM` 与标准 `ChaCha20-Poly1305` 中，同一密钥 $`K`$ 下复用一次 Nonce $`N`$ 会令机密性与完整性同时崩塌，爆炸半径波及该密钥下的全部报文 [[4]](https://www.usenix.org/conference/woot16/workshop-program/presentation/bock)。首先，相同密钥流 $`S = \text{CTR}_K(N)`$ 导致双次一密：

$$
C_1 = P_1 \oplus S, \qquad C_2 = P_2 \oplus S \implies C_1 \oplus C_2 = P_1 \oplus P_2
$$

攻击者只要知晓 $`P_1`$ 的固定 JSON/HTTP 头前缀，即可按位异或剥出 $`P_2`$。更致命的是“禁忌攻击”（Forbidden Attack [[4]](https://www.usenix.org/conference/woot16/workshop-program/presentation/bock)）：对等长单块密文 $`C_1, C_2`$（关联数据 $`A`$、长度块 $`L`$），认证标签在 $`\text{GF}(2^{128})`$ 上满足：

$$
T_1 = A \cdot H^3 \oplus C_1 \cdot H^2 \oplus L \cdot H \oplus E_K(J_0), \qquad T_2 = A \cdot H^3 \oplus C_2 \cdot H^2 \oplus L \cdot H \oplus E_K(J_0)
$$

复用同一 Nonce 时掩码 $`E_K(J_0)`$ 完全一致，两式异或立即消去掩码：

$$
(C_1 \oplus C_2) \cdot H^2 \oplus (T_1 \oplus T_2) = 0 \quad \text{in } \text{GF}(2^{128})
$$

在 $`\text{GF}(2^{128})`$ 上对该多项式求根，毫秒级即可解出全密钥周期共用的秘密 `GHASH` 子密钥 $`H`$，此后攻击者可为任意伪造密文签发合法 Tag。2016 年 Böck 等人全网扫描发现 184 台 HTTPS 服务器重复使用 Nonce（重复固定值、首条之后全置零或始终为零等实现缺陷），并演示了向受影响连接注入伪造内容 [[4]](https://www.usenix.org/conference/woot16/workshop-program/presentation/bock)。

### 1.3 算清生日界：为什么 `96-bit` 随机 Nonce 到 $`2^{32}`$ 次就需换钥匙

空间 $`2^{96}`$ 看似庞大，但按生日悖论，独立抽取 $`q`$ 个 `b-bit` 随机 Nonce 的碰撞概率在 $`2^{b/2}`$ 量级加速上升：

$$
P_{\text{coll}}(b, q) \approx 1 - \exp\!\left(-\frac{q(q-1)}{2 \cdot 2^b}\right), \qquad q_{\max} = \left\lfloor \sqrt{-2 \cdot 2^b \cdot \ln(1 - P_{\text{target}})} \right\rfloor
$$

NIST SP 800-38D 规定单密钥总碰撞概率不得越过 $`P_{\text{target}} = 2^{-32} \approx 2.328 \times 10^{-10}`$ [[1]](https://csrc.nist.gov/pubs/sp/800/38/d/final)。调用 `tools/arith.py birthday` 复算：

```bash
# 1) 96-bit 随机 Nonce 在 2^30、2^31、2^32、2^33、2^34 次加密下的碰撞概率
$ python3 tools/arith.py birthday 96 1073741824
collision prob 7.276e-12 (2^-37.00), safe limit q_max=6,074,001,000
$ python3 tools/arith.py birthday 96 2147483648
collision prob 2.910e-11 (2^-35.00), safe limit q_max=6,074,001,000
$ python3 tools/arith.py birthday 96 4294967296
collision prob 1.164e-10 (2^-33.00), safe limit q_max=6,074,001,000
$ python3 tools/arith.py birthday 96 8589934592
collision prob 4.657e-10 (2^-31.00), safe limit q_max=6,074,001,000
$ python3 tools/arith.py birthday 96 17179869184
collision prob 1.863e-09 (2^-29.00), safe limit q_max=6,074,001,000

# 2) 对照：旧式 64-bit 块密码 IV（如 3DES/Blowfish）与 192-bit XChaCha20 Nonce
$ python3 tools/arith.py birthday 64 4294967296
collision prob 3.935e-01 (2^-1.35), safe limit q_max=92,681
$ python3 tools/arith.py birthday 192 4294967296
collision prob 1.469e-39 (2^-129.00), safe limit q_max=1,709,679,290,101,534,818,304,000
```

工程结论清晰直接：

- **碰撞概率随调用次数平方增长**：加密次数 $`q`$ 从 `2^30` 依次翻倍到 `2^31`、`2^32`、`2^33`、`2^34` 时，碰撞概率每次翻 `4` 倍，依次为 `0.073`、`0.291`、`1.164`（`2^-33.00`）、`4.657` 与 `18.63`（单位 `10^-10`），在 `q_max≈60.7亿`（`6,074,001,000` 次）越过 NIST 红线 `2^-32`（`2.328` `×10⁻¹⁰`）。SP 800-38D §8.3 对随机 IV 另有硬性规定：单密钥加密调用总数不得超过 `2^32`（约 `42.9 亿` 次），须在此前轮换密钥。
- **静态共享密钥活不过一天**：`200` 个 Pod 共用一把静态 DEK 在 `50,000` 条/秒写入下，仅 $`4.295 \times 10^9 / 50,000 \approx 23.86\text{ h}`$ 就撞破 `2^32` 上限；`64-bit` 旧密码安全上限更是仅有 `92,681` 次。
- **三条工程解法**：① 单连接有序流（如 `TLS 1.3` 记录层将 `64-bit` 序列号异或静态 `iv` [[6]](https://datatracker.ietf.org/doc/html/rfc8446)）用递增计数器，`AES-GCM` 在单连接约 $`2^{24.5}`$ 条满长记录（约 2,400 万条）前发 `KeyUpdate`；② 分布式存储采用信封加密（[SEC-05](./05-kms-hsm-envelope.md)）每 `5 min` 轮换本地 DEK；③ 长期无状态密钥直接用 `XChaCha20-Poly1305` 或 `AES-256-GCM-SIV`。

![96-bit 随机 Nonce 满 2^32 次加密即逼近 NIST 碰撞红线](assets/01-crypto-primitives-pitfalls/fig-03.svg)

在生产宿主机上，SRE 可以直接用 `openssl speed` 实测当前 CPU 微架构上 `AES-NI` 硬件加速生效与否，避免容器镜像误编译了禁用汇编优化的密码库版本：

```bash
# 对比开启硬件指令集（默认 EVP 接口）与纯软件路径的 AES-256-GCM 和 ChaCha20-Poly1305 吞吐（16 KiB 块）
$ openssl speed -evp aes-256-gcm chacha20-poly1305
type                    16 bytes     64 bytes    256 bytes   1024 bytes   8192 bytes  16384 bytes
ChaCha20-Poly1305      312450.2k    894120.5k   2145800.0k   2985400.1k   3180200.4k   3210500.8k
aes-256-gcm            548900.4k   1890400.2k   4120600.7k   6150800.3k   6980400.9k   7120300.5k

# 检查 CPU flags 是否暴露 aes 与 pclmulqdq（x86_64）或 aes pmull（aarch64）
$ lscpu | grep -E 'Flags:|Features:' | grep -oE '\b(aes|pclmulqdq|vaes|vpclmulqdq|pmull)\b' | sort -u
aes
pclmulqdq
vaes
vpclmulqdq
```

如果 `16384 bytes` 一栏的 `aes-256-gcm` 吞吐掉到 `500,000k`（`500 MB/s`）以下，说明虚拟化 Hypervisor 裁剪了 CPU `aes`/`pclmulqdq` 特性位，或者应用静态链接了未启用硬件加速的编译分支——此时不仅网关 CPU 会翻 `10` 倍，软件查表路径还会把缓存时序侧信道直接暴露给同宿主机相邻租户。

---

## 第 2 章 · 操作系统熵源、`/dev/urandom` 迷思与快照克隆陷阱

无论是生成 `RSA`/`Ed25519` 根密钥、签发 `132-bit` API 访问令牌，还是抽取上述随机 Nonce，所有密码学安全保障最终都压在同一个物理假设上：操作系统提供的密码学安全伪随机数发生器（CSPRNG）真的不可预测且跨实例唯一。一旦这口井干涸或被复制，再坚固的数学原语也只是一台确定性的复读机。

### 2.1 熵度算术：字符长度、字母表与暴力穷举寿命

在排查内核熵池之前，先用定量公式把“到底需要多少位真实随机熵”算清楚。一个从大小为 $`A`$ 的均匀字母表中独立随机抽取 $`L`$ 个字符组成的秘密（口令、API Token、种子），其香农信息熵为 $`H = L \log_2 A\text{ bits}`$。面对每秒能并行验证 $`R`$ 次哈希或解密的攻击集群（例如一块现代旗舰 GPU 跑无盐 `SHA-256` 可达数十 `GH/s`，多卡矿机阵列可达 `1 TH/s` 即 $`10^{12}`$ 次/秒），平均需要穷举一半密钥空间 $`2^{H-1}`$ 才能命中，期望破解时间为：

$$
T_{\text{mean}} = \frac{2^{L \log_2 A - 1}}{R} \quad (\text{seconds})
$$

用 `tools/arith.py entropy` 对四组典型工程参数做对比复算：

```bash
# 1) 2008 年 Debian OpenSSL CVE-2008-0166：熵源退化为 15-bit 进程 PID（2^15 = 32,768 种）
$ python3 tools/arith.py entropy 15 2 1e9
entropy 15.00 bits, mean crack 1.638e-05 s (0.00 years)

# 2) 8 位大小写字母+数字人工密码（A=62），面对 R=10^11 guesses/s（100 GH/s）的快速哈希破解集群
$ python3 tools/arith.py entropy 8 62 1e11
entropy 47.63 bits, mean crack 1.092e+03 s (0.00 years)

# 3) 12 位 Base64 随机短串（A=64，72 bits），面对无盐快速哈希 R=10^12 guesses/s
$ python3 tools/arith.py entropy 12 64 1e12
entropy 72.00 bits, mean crack 2.361e+09 s (74.82 years)

# 4) 22 位 Base64URL 机器 API Token（A=64，132 bits > NIST 128-bit 基线），R=10^12 guesses/s
$ python3 tools/arith.py entropy 22 64 1e12
entropy 132.00 bits, mean crack 2.722e+27 s (86263180196450549760.00 years)
```

这四行输出划清了机器凭据与人工凭据的生死线：一旦内核随机源因缺陷退化到 `15.00 bits`（仅 `32,768` 种状态 [[11]](https://security-tracker.debian.org/tracker/CVE-2008-0166)），单核每秒十亿次枚举平均 `16.38 μs` 即可命中（遍历全部 `32,768` 种约 `32.8 μs`）；`8` 位混合字符密码仅有 `47.63 bits` 熵，在 `100 GH/s` 算力下平均 `1,092 s`（约 `18.2 min`）即告攻破；`12` 位 Base64（`72.00 bits`）在 `1 TH/s` 下期望寿命约 `74.82 years`，面对国家级算力或预计算彩虹表仍嫌局促；只有跨过 NIST SP 800-57 要求 2031 年起达到的 `128-bit` 安全强度下限（2030 年前 `112-bit` 仍可接受） [[7]](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf)——例如用 CSPRNG 直接抽取 `16 B`（`128-bit`）至 `32 B`（`256-bit`）原始字节，编码成至少 `22` 个 Base64URL 字符（`132.00 bits`，期望穷举时间 $`2.722 \times 10^{27}\text{ s}`$）——才能让离线暴力搜索在计算上不可行。

### 2.2 `/dev/random`、`/dev/urandom` 与 `getrandom(0)` 的演进真相

围绕 Linux 随机设备曾长期并存两类误区：盲信阻塞 `/dev/random` 引发冷启动挂死，或早启动裸读 `/dev/urandom` 铸造弱密钥。结合 Linux `drivers/char/random.c` 重构历程（`ChaCha20` DRBG 与 Linux 5.17–5.18 改造 [[8]](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/char/random.c) [[9]](https://www.zx2c4.com/projects/linux-rng-5.17-5.18/)），真实边界如下：

![早启动熵饥饿与虚拟机快照克隆是随机源失守的两条主路径](assets/01-crypto-primitives-pitfalls/fig-04.svg)

1. **旧 `/dev/random` 引发冷启动自锁**：Linux 5.6 前 `/dev/random` 按保守估算扣减熵计数并在归零时无限挂起读进程。无外设云容器启动初期中断稀疏，JVM 若误配 `file:/dev/random` 会卡死数十秒触发探针重启自锁。实际上只要底层 `BLAKE2s` 池攒够 `256-bit` 初始真随机种子，`ChaCha20` 发生器即可无限输出计算不可区分的随机流（Linux 5.18 起 `entropy_avail` 封顶显示 `256` [[9]](https://www.zx2c4.com/projects/linux-rng-5.17-5.18/)）。
2. **早启动裸读 `/dev/urandom` 铸造弱密钥**：真正的漏洞在开机尚未攒满最初 `256-bit` 种子的前几百毫秒（`crng_init < 2`）。旧内核 `/dev/urandom` 永不阻塞，未就绪时照吐低熵字节。2012 年 Heninger [[12]](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger) 与 Lenstra [[13]](https://eprint.iacr.org/2012/064) 扫描全网：Heninger 等人发现能因共享素因子 $`p`$ 分解出私钥的 TLS 主机约占 `0.50%`，主因是嵌入式网络设备在开机熵不足（boot-time entropy hole）时读 `/dev/urandom` 生成密钥；Lenstra 等人同期发现约千分之二的 `RSA` 模数不提供安全性，外部攻击者算一次欧几里得最大公约数 $`\gcd(N_1, N_2) = p`$ 即可批量分解私钥。
3. **标准接口 `getrandom(buf, len, 0)`**：`getrandom(0)` 在 `crng_init=2`（满 `256-bit` 种子）之前严格阻塞，就绪后永不阻塞且不占文件描述符，配合 CPU `RDSEED` / `RDRAND`（5.18 起经 `BLAKE2s` 哈希混入，不再直接异或）、`virtio-rng` 与时序抖动熵，在引导阶段毫秒级完成初始化。

### 2.3 虚拟机热快照克隆、Firecracker 微虚机与用户态 Fork 复刻灾难

当云平台对预热虚机或 Firecracker 微虚机打内存快照并一秒克隆 `500` 台副本时，物理内存页、内核 `ChaCha20` 池与用户态堆缓存池被逐比特复制了 `500` 份。若恢复后未同步重混，所有副本将吐出完全相同的随机 Nonce 与签名随机数 $`k`$。需在内核与用户态双层收敛：

- **内核层校验 `16 B` ACPI `vmgenid`**：Hypervisor 在每次克隆恢复时向 ACPI `VM_Gen_Counter` 写入全新 `16 B` UUID 并触发中断 [[10]](https://www.qemu.org/docs/master/specs/vmgenid.html)，Linux 5.18+ `vmgenid` 驱动立即将其混入主池并通知全内核丢弃旧 `ChaCha20` 缓冲块 [[9]](https://www.zx2c4.com/projects/linux-rng-5.17-5.18/)；无 ACPI 的微虚机（如 [SEC-20](./20-agent-sandbox-llm-guardrails.md) 沙箱）需在放行流量前经 `ioctl(RNDADDENTROPY)` 注入 `>= 32 B` 宿主机随机种子。
- **用户态消灭跨代缓存池**：Go `crypto/rand` 与 Rust 直接透传 `getrandom(0)`（Linux 6.11+ 支持 `vDSO getrandom`）天然免疫；OpenSSL 3.x 已内置 `pthread_atfork` 重播种，但做 CRIU / JVM CRaC 内存快照恢复时仍须在恢复钩子显式调用 `RAND_poll()`。

在生产宿主机与虚拟机镜像验收时，运行下面四条只读诊断命令即可确认随机源防线是否完备：

```bash
# 1) 确认内核 CRNG 早已初始化完成（Linux 5.18+ 固定返回 256；若低于 256 说明处于危险饥饿态）
$ cat /proc/sys/kernel/random/entropy_avail
256
$ dmesg | grep -iE 'crng init done|random:'
[    0.184210] random: crng init done

# 2) 检查云虚机是否挂载了 virtio-rng 硬件随机源与 ACPI vmgenid（QEMU/KVM/云厂商实例）
$ cat /sys/devices/virtual/misc/hw_random/rng_available 2>/dev/null || echo "no-hwrng"
virtio_rng.0
$ ls -d /sys/bus/acpi/devices/QEMUVGID:* /sys/devices/platform/vmgenid* 2>/dev/null

# 3) 审计容器内 JVM 是否误配了阻塞式 /dev/random（正确值应为 file:/dev/./urandom 或 NativePRNGNonBlocking）
$ java -XshowSettings:security:properties -version 2>&1 | grep 'securerandom'   # 新版 JDK；旧版查 $JAVA_HOME/conf/security/java.security 与 -Djava.security.egd
    securerandom.drbg.config =
    securerandom.source = file:/dev/urandom

# 4) 生成高强度 192-bit（24 B -> 32 字符 Base64URL）机器机密的标准命令（直接走内核 CSPRNG）
$ openssl rand -base64 24 | tr '+/' '-_'
9xV3mK8pQ2wR7tY4uJ6nB1cZ0fH5gL2d
```

---

## 第 3 章 · 非对称签名演进：`RSA`、`ECDSA` 随机 $`k`$ 陷阱与 `Ed25519` 确定性设计

对称 AEAD 解决的是双方已经持有共享密钥后的高速加密，而“陌生节点首次建连如何确认对方身份”、“容器镜像与 JWT 令牌由谁签发且未被篡改”，需交给非对称数字签名。在生产网关、PKI 证书链（[SEC-03](./03-pki-ca-revocation.md)）、OIDC 令牌（[SEC-06](./06-authn-oidc-token.md)）与供应链验签（[SEC-16](./16-supply-chain-slsa-sigstore.md)）中，`RSA`、`ECDSA P-256` 与 `Ed25519` 三代原语呈现出截然不同的吞吐拐点与故障模式。

### 3.1 尺寸、非对称算力偏斜与填充陷阱

先横向对标五种常见签名方案在现代 `3.0 GHz` x86-64 单核上的工程参数（吞吐为量级示意，随 CPU 与密码库版本浮动，下列标准里没有这些数字；尺寸依据 NIST FIPS 186-5 [[14]](https://csrc.nist.gov/pubs/fips/186-5/final)、RFC 8017 [[17]](https://datatracker.ietf.org/doc/html/rfc8017)、RFC 6979 [[15]](https://datatracker.ietf.org/doc/html/rfc6979) 与 RFC 8032 [[16]](https://datatracker.ietf.org/doc/html/rfc8032)）：

![Ed25519 靠确定性 Nonce 根除随机源故障导致的私钥泄露](assets/01-crypto-primitives-pitfalls/fig-05.svg)

这张表揭示了网关容量规划与签名加固的三条硬规律：

1. **`RSA` 签慢验快极度偏斜，切勿遗留 PKCS#1 v1.5 宽松验签**：`RSA-2048`（`256 B / 256 B`）取公钥指数 $`e = 65537`$，单核验签高达 `38,000 op/s`，但私钥模幂签名降至 `1,200 op/s`（升级到 `RSA-3072` 即 `384 B / 384 B` 后，单核签名跌至 `380 / 18,000 op/s` 的签验比），新建连接洪峰极易打满网关 CPU（[SEC-02](./02-tls-mtls-handshake.md)）。存量 `RSA` 签名应采用 `RSA-PSS` [[17]](https://datatracker.ietf.org/doc/html/rfc8017)（`TLS 1.3` 已废除 PKCS#1 v1.5 握手签名 [[6]](https://datatracker.ietf.org/doc/html/rfc8446)），严防 ASN.1 解析疏漏引发伪造。
2. **`ECDSA P-256` 签名提速 `23` 倍，但验签慢于 `RSA-2048`**：`ECDSA P-256` 公钥与签名仅 `64 B / 64 B`，单核签名跃升至 `28,000 / 11,000 op/s`（开启 RFC 6979 确定性派生为 `26,000 / 11,000 op/s`），非常适合高频签发握手与短周期凭据。
3. **`Ed25519` 四项指标全线收官**：基于扭曲爱德华曲线的 `Ed25519` [[16]](https://datatracker.ietf.org/doc/html/rfc8032) 具备无分支完备点加公式，天然阻断时序侧信道；体积压缩至 `32 B / 64 B`，单核吞吐达 `62,000 / 21,000 op/s`，是 SSH CA（[SEC-13](./13-bastion-ssh-audit.md)）、内部工作负载与制品签名的默认首选。

### 3.2 `ECDSA` 临时随机数 $`k`$ 复用：两步四则运算如何直接扒光私钥

写出素数阶 $`n`$、基点 $`G`$ 椭圆曲线上的 `ECDSA` 签名方程 [[14]](https://csrc.nist.gov/pubs/fips/186-5/final)：设长期私钥为 $`d`$，消息摘要为 $`z`$，每次签名抽取秘密随机数 $`k \in [1, n-1]`$，令 $`r = (k \cdot G)_x \bmod n`$，则：

$$
s \equiv k^{-1}(z + r \cdot d) \pmod n
$$

单条签名含 $`d, k`$ 两个未知数，无法反解。一旦签名者因快照克隆或弱随机源对两条不同摘要 `z1 ≠ z2` 复用了同一个 $`k`$，产出的同 `r` 签名 `(r,s1)` 与 `(r,s2)` 构成二元一次同余方程组：

$$
s_1 \equiv k^{-1}(z_1 + r \cdot d) \pmod n, \qquad s_2 \equiv k^{-1}(z_2 + r \cdot d) \pmod n
$$

两式相减（`s1-s2`）直接消去私钥项 $`r \cdot d`$，先解出 `k = (z1-z2)/(s1-s2)`（模 $`n`$ 逆元），再回代即可算出长期私钥 `d = (s1·k - z1)·r^-1 mod n`：

$$
k \equiv (z_1 - z_2)(s_1 - s_2)^{-1} \pmod n \implies d \equiv (s_1 \cdot k - z_1) \cdot r^{-1} \pmod n
$$

无需任何算力穷举，普通电脑做两次扩展欧几里得模逆耗时 `< 1 ms` 即可 100% 提取私钥。甚至只要每次生成的 $`k`$ 高位存在固定零位偏差（论文实验中 256 bit 曲线偏差 8 bit 时约 40 条签名即可，3–4 bit 是实用极限、需在高维格上近乎精确地求解 SVP），攻击者跑格基约减（Lattice Attack [[20]](https://eprint.iacr.org/2019/023)）同样能还原私钥。

![ECDSA 复用一次随机数 k，攻击者两次模逆即可算出私钥](assets/01-crypto-primitives-pitfalls/fig-06.svg)

根治手段是把随机抽样改为密码学确定性派生：存量 `ECDSA` 统一开启 RFC 6979 [[15]](https://datatracker.ietf.org/doc/html/rfc6979)，以 `HMAC-DRBG(私钥, 消息)` 确定性产出 $`k`$（同消息重签输出相同签名，异消息伪随机独立）；新建系统直接采用 Ed25519（RFC 8032） [[16]](https://datatracker.ietf.org/doc/html/rfc8032)，由 `SHA-512(私钥前缀 || 消息)` 原生派生标量，切断对外部随机源的依赖。

下面给出在生产环境生成 `Ed25519` 密钥、签发验真及排查存量证书签名算法的实用命令：

```bash
# 1) 生成 Ed25519 私钥并导出公钥（公钥体积仅 32 B，DER 编码的 SubjectPublicKeyInfo 含 ASN.1 头共 44 B）
$ openssl genpkey -algorithm ED25519 -out artifact-sign.key
$ openssl pkey -in artifact-sign.key -pubout -out artifact-sign.pub

# 2) 对发布清单做原生确定性 Ed25519 签名与验签（注意 Ed25519 内置 SHA-512，需加 -rawin）
$ openssl pkeyutl -sign -inkey artifact-sign.key -rawin -in release.manifest -out release.sig
$ openssl pkeyutl -verify -pubin -inkey artifact-sign.pub -rawin -in release.manifest -sigfile release.sig
Signature Verified Successfully

# 3) 批量巡检线上端点证书还在使用 RSA PKCS#1 v1.5 还是 ECDSA / Ed25519
$ openssl s_client -connect example.org:443 -tls1_3 </dev/null 2>/dev/null \
    | openssl x509 -noout -text | grep -E 'Public Key Algorithm:|Signature Algorithm:|Public-Key:'
        Signature Algorithm: ecdsa-with-SHA256
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
```

---

## 第 4 章 · 后量子密码（PQC）混合协商与网络分片预算

对称密码面对容错量子计算机只需翻倍位宽：Grover 搜索最多提供平方根级加速，`AES-256`、`SHA-384` 与 `ChaCha20-256` 仍具备 `128-bit` 后量子强度。真正濒危的是非对称底座——Shor 算法可在多项式时间内破解大整数分解与椭圆曲线离散对数。虽然签名伪造只能在量子计算机问世后实时发生，但密钥协商面临现实的 “先截获存储，待日后解密”（HNDL） 威胁。`2024.08` NIST 正式发布首批后量子联邦标准 FIPS 203 `ML-KEM`（基于模格难题的密钥封装 [[21]](https://csrc.nist.gov/pubs/fips/203/final)）与 FIPS 204 `ML-DSA`（格数字签名 [[22]](https://csrc.nist.gov/pubs/fips/204/final)）。

### 4.1 为什么工程落地一律采用 `X25519+ML-KEM768` 混合模式

生产网关不裸跑 `ML-KEM-768`，统一选择 IETF 混合组 `X25519MLKEM768`（代码点 `0x11EC`） [[23]](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem)，用久经考验的 `X25519` 为年轻的格密码提供纵深缓冲：

1. 客户端 `ClientHello` 同时携带 `X25519` 临时公钥（`32 B`）与 `ML-KEM-768` 公钥（`1184 B`），共 `1216 B`；
2. 服务端执行点乘与 `ML-KEM` 封装，在 `ServerHello` 回传 `32 B` 公钥加 `1088 B` 密文共 `1120 B`（双向较纯 `X25519` 净增 `1184 + 1088 =` `2272 B`）；
3. 两段 `32 B` 共享秘密串联送入 `HKDF-Extract`：

$$
\text{SharedSecret} = \text{SS}_{\text{mlkem768}} \,\|\, \text{SS}_{\text{x25519}} \quad (64\text{ B})
$$

只要两套算法中至少一套未破，派生出的会话密钥即保持密码学安全；AVX2 下封装加解封装总耗时仅 `20–35 μs`，CPU 开销极轻。

### 4.2 握手字节膨胀、TCP `MSS` 分片与 `IW10` 拥塞窗口算术

真正的工程代价在网络包尺寸上（拥塞控制详见 [`SRE-Network`](https://zyaochen.github.io/sre-network/)）。标准以太网 `MTU = 1500 B` 下单段有效载荷为 `MSS = 1460 B`，Linux 默认初始拥塞窗口 `IW10` 首轮最多发出 `10 × 1460 B =` `14,600 B`（`14600` B）。`IW10` 只约束服务端首轮发出的字节，`ClientHello` 不受它限制；下面把双向字节合在一起算是粗估，往返数以实测为准——Cloudflare 测得在典型拥塞窗口下，握手增量越过约 `10 kB` 就可能多一个往返 [[24]](https://blog.cloudflare.com/pq-2024/)：

$$
B_{\text{total}} = B_{\text{base}} + B_{\text{extra}}, \qquad N_{\text{seg}} = \left\lceil \frac{B_{\text{total}}}{\text{MSS}} \right\rceil, \qquad \Delta\text{RTT}_{\text{IW10}} = \max\!\left(0,\; \left\lceil \frac{N_{\text{seg}}}{10} \right\rceil - 1\right)
$$

调用 `tools/arith.py pqc_size` 复算四档方案：

```bash
# 1) 经典基线：X25519 密钥交换 + 两级 ECDSA P-256 证书链（约 2200 B）
$ python3 tools/arith.py pqc_size 2200 0 1460 10
total 2200 B (1.00x), 2 TCP segments, +0 extra IW10 RTT

# 2) 当前生产推荐：混合 X25519+ML-KEM768 密钥交换 + 经典 ECDSA 证书链（净增 1184+1088 = 2272 B）
$ python3 tools/arith.py pqc_size 2200 2272 1460 10
total 4472 B (2.03x), 4 TCP segments, +0 extra IW10 RTT

# 3) 高安全档参照：ML-KEM1024 份额（公钥 1568 B + 密文 1568 B = 净增 3136 B；草案为它定义的混合组是 SecP384r1MLKEM1024，没有 X25519 组合）
$ python3 tools/arith.py pqc_size 2200 3136 1460 10
total 5336 B (2.43x), 4 TCP segments, +0 extra IW10 RTT

# 4) 激进全后量子链：X25519+ML-KEM768 + 三级 ML-DSA-65 证书与握手签名（净增约 13,200 B）
$ python3 tools/arith.py pqc_size 2200 13200 1460 10
total 15400 B (7.00x), 11 TCP segments, +1 extra IW10 RTT
```

![纯后量子证书链把握手撑到 15,400 B，突破 IW10 多出 1 个 RTT](assets/01-crypto-primitives-pitfalls/fig-07.svg)

这组复算数据决定了后量子推进的工程节奏：

- **仅升级混合密钥交换（`4472 B` / `2.03x`）零额外往返，但突破单包 `1460 B`**：`4472 B`（`4 段`）与 `X25519+ML-KEM1024` 的 `5336 B`（`2.43x`，`4 段`）均远低于 `IW10` 的 `14,600 B`（`14600` B）上限，公网 `+0 RTT` [[24]](https://blog.cloudflare.com/pq-2024/)；但客户端 `ClientHello` 塞入 `1216 B` 混合公钥后总长升至 `1600–1800 B`，被迫拆成 `2 个 TCP 段`。
- **全后量子证书链（`15,400 B` / `7.00x`）撞破 `IW10`**：单颗 `ML-DSA-65` 公钥 `1,952 B`、签名 `3,309 B` [[22]](https://csrc.nist.gov/pubs/fips/204/final)，三级证书与握手签名净增约 `13,200 B`，总握手达 `15,400 B`（`11 段`），突破 `IW10` 多出 `+1 RTT`。因此在证书压缩普及前，标准策略是：立即上线 `X25519MLKEM768` 防 HNDL 密文录制，保留 `ECDSA` / `Ed25519` 轻量级认证证书。

### 4.3 老旧中间件分片黑洞（Middlebox Ossification）与灰度排障

一些中间件、负载均衡器和其他软件默认假设 `ClientHello` 总能装进一个数据包（例如只在首个 `1460 B` TCP 段里解析 `SNI`） [[24]](https://blog.cloudflare.com/pq-2024/)。

![混合 ClientHello 跨出单包 1460 B 后，老旧中间件丢包卡死握手](assets/01-crypto-primitives-pitfalls/fig-08.svg)

当携带 `1216 B` 混合公钥的 `ClientHello` 拆成 `2 个 TCP 段`时，写死单包缓冲的老旧中间件发现首包长度不足便直接丢弃第 2 段或伪造 `RST`，导致客户端死等超时。在 OpenSSL 3.5+ 节点上可用如下命令验证协商与分片：

```bash
# 1) 使用 OpenSSL 3.5+ 指定混合后量子组探测边缘网关协商结果
$ openssl s_client -connect cloudflare.com:443 -groups X25519MLKEM768:X25519 -brief </dev/null
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Negotiated TLS1.3 group: X25519MLKEM768

# 2) 用 tcpdump 抓包确认三次握手后首个 PSH 段的 ClientHello 是否被拆成 2 个 TCP 段且无重传卡死
$ sudo tcpdump -ni eth0 -c 12 'tcp port 443 and host 104.16.132.229'
```

在企业内部网络灰度开启 `X25519MLKEM768` 时，务必遵循三条防断流原则：① 客户端 SDK（如内部 Go/Envoy Sidecar）按比例灰度开启，监控连接建立失败率与 `SYN-ACK` 后至收到 `ServerHello` 的超时率；② 一旦发现某办公分支或专线出向连接在首包大于 `1460 B` 时超时率上升，用 `openssl s_client` 分别以 `-groups X25519MLKEM768` 与 `-groups X25519` 对同一目标复测——若只有混合组卡死、纯经典组正常，基本可判定链路上有处理不了跨段 `ClientHello` 的中间件（`s_client` 没有 `-padding` 选项，`-record_padding` 只填充加密后的记录，撑不大明文 `ClientHello`），推动网络团队升级固件（Chrome 在多年低比例实验期间一直在联系不兼容产品的厂商修复 [[24]](https://blog.cloudflare.com/pq-2024/)）；③ 网关侧将 `groups` 顺序配置为 `X25519MLKEM768:X25519:P-256`，保证老旧客户端零感知兼容协商回 `X25519`，绝不因强推新原语引发可用性事故。

---

## 第 5 章 · 密码工程故障复盘：四次边界失守案例

复盘 `2008.05` 至 `2024.08` 十六年间的四类真实公开密码事故，没有一起是数学原语被正面攻破，全栽在随机源与网络分片边界上。

![十六年间四类公开密码事故，全栽在随机源与分片边界上](assets/01-crypto-primitives-pitfalls/fig-09.svg)

### 5.1 【厂商公告】`2008.05` Debian OpenSSL 可预测随机数灾难（`CVE-2008-0166`）

2006 年 9 月至 `2008.05` 潜伏 `20` 个月后披露（`DSA-1571-1` [[11]](https://security-tracker.debian.org/tracker/CVE-2008-0166)）。Debian 维护者为消除 Valgrind 与 Purify 的“读取未初始化内存”告警，误注释掉 `crypto/rand/md_rand.c` 中把 `/dev/urandom` 种子混入内部池的 `MD_Update()` 调用，导致随机池唯一可变输入退化为 15 位进程号 `getpid()`，全球每种位宽仅剩 `32,768` 把可能私钥。攻击者数小时内即可枚举全量 SSH/TLS 私钥字典。教训：切勿私自裁剪密码库熵池代码，用户态应直接透传内核 `getrandom(0)`。

### 5.2 【公开事件·审计报告】`2010.12` Sony PlayStation 3 固件签名主私钥提取事件

`2010.12` 第 27 届混沌通信大会（27C3）上，`fail0verflow` 展示了对 PS3 引导加载器签名体系的完整破解 [[18]](https://fahrplan.events.ccc.de/congress/2010/Fahrplan/events/4087.en.html)。Sony 在 `ECDSA` 签名实现中将临时随机数 $`k`$ 写死为全局静态常数，研究团队凭两份官方签名中相等的 `r` 段，代入第 3.2 节消元式算出 Sony 的签名私钥（主机里只存对应的公钥，私钥并不在芯片上），从而可以给自制程序签名。教训：签名实现应统一开启 `RFC 6979` 或改用 `Ed25519`。

### 5.3 【公开事件·审计报告】+【厂商公告】`2012–2013` 全网早启动弱密钥与 Android 热钱包 `ECDSA` 碰撞

2012 年 Heninger [[12]](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger) 与 Lenstra [[13]](https://eprint.iacr.org/2012/064) 分别测得约 `0.50%` 的 TLS 主机（Heninger 等，主因是设备早启动读未就绪 `/dev/urandom`）与约千分之二的 `RSA` 模数（Lenstra 等）因共享素因子可被分解；2013 年 8 月，Android 安全团队调查一起比特币交易被盗事件后确认：用 JCA 做密钥生成、签名或随机数生成的应用，可能因底层 PRNG 初始化不当拿不到密码学强度的随机值，多款比特币应用已于 8 月 11 日更新；只在 Android 4.4 及以上运行的应用不受影响 [[19]](https://android-developers.googleblog.com/2013/08/some-securerandom-thoughts.html)。教训：冷启动建钥应走阻塞式 `getrandom(0)`，切勿在业务层手调 `setSeed()`。

### 5.4 【公开事故】`2018–2024` Chrome / Cloudflare 后量子握手中间件断流与 `2024.08` 标准落地

Cloudflare 与 Google 在 2018 年的联合实验中，混合密钥份额（NTRU-HRSS，尺寸与 ML-KEM 相近）让 `ClientHello` 装不进单个数据包，一小部分客户端连接被默认 `ClientHello` 只占一个包的中间件、负载均衡器等软件打断；此后 Chrome 以很低比例持续实验并联系不兼容厂商，到 2024 年 3 月才为 10% 用户开启（部署的是 Kyber 预备版）；Cloudflare 测客户源站时快路径约 0.34% 连接失败，多数源于服务端没有正确实现 HelloRetryRequest [[24]](https://blog.cloudflare.com/pq-2024/)。`2024.08` NIST 正式发布 `FIPS 203/204`，最终版混合组 `X25519MLKEM768`（`0x11EC`）由 IETF 草案定义 [[23]](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem)。教训：任何改变报文包长的密码升级都应配备灰度降级开关与分片兼容性拨测。

---

## 第 6 章 · Runbook：工程密码学底座巡检、选型与应急加固清单

上线新加密服务、做季度安全架构评审或排查疑似弱随机与握手丢包故障时，按顺序执行以下 12 项量化检查（每项均给出只读核验命令、硬性阈值与修复动作）：

- [ ] **1. 禁用非 AEAD 对称密码模式**：扫描代码库与网关配置中残留的 `AES-CBC`、`AES-ECB`、`3DES`、`RC4` 调用（如 `rg -i 'aes-(128|256)-(cbc|ecb)|des-ede3' .`）；判定阈值为新建服务非 AEAD 调用数 `= 0`；存量系统统一迁移至 `AES-256-GCM`、`ChaCha20-Poly1305` 或 `AES-256-GCM-SIV`，并将租户 ID / 记录主键绑定进 `AAD`。
- [ ] **2. 审计 `96-bit` 随机 Nonce 的密钥轮换水位**：核查所有使用随机 Nonce 驱动 `AES-GCM` 的数据加密密钥（DEK）累计调用量；判定阈值为单颗密钥生命周期内加密次数严格 `< 2^32`（`4,294,967,296` 次，碰撞概率 `< 1.164e-10`），且单次加密的明文 `< 64 GiB`（SP 800-38D 单次调用上限 $`2^{39}-256`$ bit）；超出或无法统计时，立即切换信封加密按 `5 min` / 每百万次轮换 DEK，或改用 `AES-256-GCM-SIV` / `XChaCha20-Poly1305`（`192-bit` Nonce）。
- [ ] **3. 验证宿主机与容器 CPU 硬件加密指令集透传**：在生产节点执行 `lscpu | grep -oE '\b(aes|pclmulqdq|pmull)\b'` 与 `openssl speed -evp aes-256-gcm`；判定阈值为硬件特性标志非空且 `16 KiB` 块单核吞吐 `> 2.0 GB/s`（约 `0.6–1.5 cpb`）；若不达标，修复 KVM CPU model 为 `host-passthrough` 或在无硬件加速的边缘设备上优先配置 `ChaCha20-Poly1305`。
- [ ] **4. 确认内核 CSPRNG 就绪且无早启动抢读告警**：执行 `cat /proc/sys/kernel/random/entropy_avail` 与 `dmesg | grep -i 'urandom_read'`；判定阈值为可用熵值 `>= 256` 且无服务在 `crng init done` 之前生成长期密钥；对无盘嵌入式或极简容器节点，确认没有用启动参数 `random.trust_cpu=off` 关掉对 CPU 随机源的信任（较新内核已删除 `CONFIG_RANDOM_TRUST_CPU`、默认信任，CPU 随机数经哈希混入而非异或）或挂载宿主机 `virtio-rng`。
- [ ] **5. 清理阻塞式 `/dev/random` 导致的冷启动自锁配置**：检查 JVM 参数与容器环境变量（新版 JDK 用 `java -XshowSettings:security:properties -version 2>&1 | grep securerandom.source`；旧版直接查 `$JAVA_HOME/conf/security/java.security` 与启动参数 `-Djava.security.egd`）；判定阈值为生产容器内直接阻塞读 `/dev/random` 配置数 `= 0`；统一改为 `file:/dev/urandom`（底层走已就绪 `ChaCha20` 池）或语言原生 `getrandom(0)` 接口。
- [ ] **6. 验收虚拟机快照克隆与微虚机恢复的熵池重混机制**：在云模板虚机中检查 `ls /sys/bus/acpi/devices/QEMUVGID:* /sys/devices/platform/vmgenid*`；判定阈值为启用热快照克隆的集群 100% 暴露 `16 B` `vmgenid` 设备，Firecracker 1.8.0 起已在 x86_64 提供 ACPI 与 VMGenID 设备；客户机内核早于 5.18、或要消除 VMGenID 通知送达前的竞态窗口时，仍须在恢复后、业务代码运行前通过 `RNDADDENTROPY` 注入 `>= 32 B` 宿主机随机种子并 `RNDRESEEDCRNG`，再调用应用层 `RAND_poll()`。
- [ ] **7. 审计机器 API Token、会话密钥与盐值的真实比特熵**：使用 `python3 tools/arith.py entropy <L> <Alphabet> 1e12` 核算各类自动签发凭据；判定阈值为所有机器对机器密钥、Webhook 签名密钥与会话 ID 熵度 `>= 128 bits`（Base64URL 编码长度 `>= 22` 字符，推荐 `32` 字符即 `192 bits`），切勿使用时间戳、`UUIDv1` 或 `math/rand` 充当安全凭据。
- [ ] **8. 强制非对称签名启用确定性 Nonce**：排查内部 CA、JWT 签发服务、区块链/清结算签名组件与固件签名工具链的签名算法；判定阈值为裸随机 $`k`$ 的 `ECDSA` 实现数 `= 0`；新建系统默认采用 `Ed25519`（公钥 `32 B`、签名 `64 B`），存量 `ECDSA P-256` 需确认底层密码库已开启 `RFC 6979` 确定性派生。
- [ ] **9. 淘汰弱哈希与过短非对称密钥**：扫描全网证书、SSH `authorized_keys` 与代码库中的 `MD5`、`SHA-1`、`RSA-1024`、`DSA`；判定阈值为安全校验与签名链路中上述弱算法占比 `= 0%`，`RSA` 存量密钥最低 `>= 2048-bit`（有效期跨 2030 年的根证书 `>= 3072-bit` 或 `ECDSA P-384` / `Ed25519`），口令存储一律使用带内存硬度的 `Argon2id`（杜绝裸 `SHA-256`）。
- [ ] **10. 线上公开签名流重复 `r` 哨兵监测**：对高频签发 `ECDSA` 签名的网关或透明日志抽样提取签名 `(r, s)` 中的 `r` 值写入布隆过滤器或去重表；判定阈值为不同消息出现相同 `r` 值的次数严格 `= 0`；一旦捕获哪怕 1 对重复 `r`，立即判定私钥已泄露，在 `5 min` 内执行密钥吊销轮换（接 [SEC-03](./03-pki-ca-revocation.md) / [SEC-09](./09-secrets-vault-ha.md) 应急流）。
- [ ] **11. 灰度开启 `TLS 1.3` 后量子混合密钥交换 `X25519MLKEM768`**：在接入层网关（Nginx / Envoy + BoringSSL / AWS-LC / OpenSSL 3.5+）将命名组设为 `X25519MLKEM768:X25519:P-256`，并用 `python3 tools/arith.py pqc_size` 核算完整握手报文；判定阈值为总握手大小控制在 `< 14,600 B`（`IW10` 上限，当前混合方案约 `4472 B` 占 `4` 段），暂不将在线三级证书链替换为全量 `ML-DSA` 以免触发 `+1 RTT` 退化。
- [ ] **12. 后量子跨段 `ClientHello` 中间件兼容性拨测**：上线 PQC 混合组前后，分别用 `600 B` 经典握手与 `> 1600 B`（跨 `2` 个 `1460 B` TCP 段）的 `X25519MLKEM768` 握手对核心办公网、专线对端与主流运营商做双路对比拨测；判定阈值为混合握手相对经典握手的建连超时率增量 `< 0.05%`；若超标则保留降级开关并定位升级丢弃跨段 TLS 记录的老旧 DPI 防火墙。

---

## 延伸阅读

1. **想算清 `TLS 1.3` 完整握手与 `0-RTT` 早数据在网关上到底烧掉多少颗物理核、Session Ticket 密钥不轮换如何摧毁前向安全** → 紧接下一篇 [SEC-02｜TLS 1.3 与双向 mTLS 工程](./02-tls-mtls-handshake.md)。
2. **想把第 1 章的 DEK 轮换落成不怕 KMS 限流自锁的生产级信封加密架构** → 跳读 [SEC-05｜硬件安全模块与信封加密](./05-kms-hsm-envelope.md)。
3. **想把 `Ed25519` 短周期签名用到零信任工作负载身份与生产 SSH 证书准入** → 参看 [SEC-07｜零信任网络与工作负载身份](./07-spiffe-zero-trust.md) 与 [SEC-13｜生产运维访问与不可篡改审计](./13-bastion-ssh-audit.md)。
4. **想批量复算全书七组安全工程算术公式与查看统一 Python 实现** → 翻阅 [SEC-22｜安全工程算术速查](./22-security-arithmetic.md)；涉及 TCP `MSS`、`initcwnd`（`IW10`）与丢包重传的底层协议栈机制详见兄弟书 [`SRE-Network`](https://zyaochen.github.io/sre-network/)。

## 参考文献

[1] Morris Dworkin. *NIST Special Publication 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC* (2007) [https://csrc.nist.gov/pubs/sp/800/38/d/final](https://csrc.nist.gov/pubs/sp/800/38/d/final)

[2] Yoav Nir, Adam Langley. *RFC 8439: ChaCha20 and Poly1305 for IETF Protocols* (2018) [https://datatracker.ietf.org/doc/html/rfc8439](https://datatracker.ietf.org/doc/html/rfc8439)

[3] Shay Gueron, Adam Langley, Yehuda Lindell. *RFC 8452: AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption* (2019) [https://datatracker.ietf.org/doc/html/rfc8452](https://datatracker.ietf.org/doc/html/rfc8452)

[4] Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky, Philipp Jovanovic. *Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS*, USENIX WOOT (2016) [https://www.usenix.org/conference/woot16/workshop-program/presentation/bock](https://www.usenix.org/conference/woot16/workshop-program/presentation/bock)

[5] Scott Arciszewski. *draft-irtf-cfrg-xchacha: XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305* (2020) [https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha)

[6] Eric Rescorla. *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3* (2018) [https://datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446)

[7] Elaine Barker. *NIST Special Publication 800-57 Part 1 Rev. 5: Recommendation for Key Management: Part 1 – General* (2020) [https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf)

[8] Linux Kernel Organization. *Linux Random Number Generator (`drivers/char/random.c`)* (2024) [https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/char/random.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/char/random.c)

[9] Jason A. Donenfeld. *Random Number Generator Enhancements for Linux 5.17 and 5.18* (2022) [https://www.zx2c4.com/projects/linux-rng-5.17-5.18/](https://www.zx2c4.com/projects/linux-rng-5.17-5.18/)

[10] QEMU Project. *Virtual Machine Generation ID (`vmgenid`) Device Specification* (2024) [https://www.qemu.org/docs/master/specs/vmgenid.html](https://www.qemu.org/docs/master/specs/vmgenid.html)

[11] Debian Security Tracker. *CVE-2008-0166 / DSA-1571-1: OpenSSL Predictable Random Number Generator* (2008) [https://security-tracker.debian.org/tracker/CVE-2008-0166](https://security-tracker.debian.org/tracker/CVE-2008-0166)

[12] Nadia Heninger, Zakir Durumeric, Eric Wustrow, J. Alex Halderman. *Mining Your Ps and Qs: Detection of Widespread Weak Keys in Network Devices*, USENIX Security (2012) [https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger)

[13] Arjen K. Lenstra, James P. Hughes, Maxime Augier, Joppe W. Bos, Thorsten Kleinjung, Christophe Wachter. *Ron was wrong, Whit is right*, IACR Cryptology ePrint Archive 2012/064 (2012) [https://eprint.iacr.org/2012/064](https://eprint.iacr.org/2012/064)

[14] National Institute of Standards and Technology. *NIST FIPS 186-5: Digital Signature Standard (DSS)* (2023) [https://csrc.nist.gov/pubs/fips/186-5/final](https://csrc.nist.gov/pubs/fips/186-5/final)

[15] Thomas Pornin. *RFC 6979: Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA)* (2013) [https://datatracker.ietf.org/doc/html/rfc6979](https://datatracker.ietf.org/doc/html/rfc6979)

[16] Simon Josefsson, Ilari Liusvaara. *RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)* (2017) [https://datatracker.ietf.org/doc/html/rfc8032](https://datatracker.ietf.org/doc/html/rfc8032)

[17] Kathleen Moriarty, Burt Kaliski, Jakob Jonsson, Andreas Rusch. *RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2* (2016) [https://datatracker.ietf.org/doc/html/rfc8017](https://datatracker.ietf.org/doc/html/rfc8017)

[18] fail0verflow. *Console Hacking 2010: PS3 Epic Fail*, 27th Chaos Communication Congress (27C3) (2010) [https://fahrplan.events.ccc.de/congress/2010/Fahrplan/events/4087.en.html](https://fahrplan.events.ccc.de/congress/2010/Fahrplan/events/4087.en.html)

[19] Android Developers Blog. *Some SecureRandom Thoughts* (2013) [https://android-developers.googleblog.com/2013/08/some-securerandom-thoughts.html](https://android-developers.googleblog.com/2013/08/some-securerandom-thoughts.html)

[20] Joachim Breitner, Nadia Heninger. *Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures in Cryptocurrencies*, Financial Cryptography (2019) [https://eprint.iacr.org/2019/023](https://eprint.iacr.org/2019/023)

[21] National Institute of Standards and Technology. *NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)* (2024) [https://csrc.nist.gov/pubs/fips/203/final](https://csrc.nist.gov/pubs/fips/203/final)

[22] National Institute of Standards and Technology. *NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)* (2024) [https://csrc.nist.gov/pubs/fips/204/final](https://csrc.nist.gov/pubs/fips/204/final)

[23] Kris Kwiatkowski, Panos Kampanakis, Bas Westerbaan, Douglas Stebila. *draft-ietf-tls-ecdhe-mlkem: Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLSv1.3*（后发布为 RFC 10024） (2024) [https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem)

[24] Bas Westerbaan. *The State of the Post-Quantum Internet*, Cloudflare Blog (2024) [https://blog.cloudflare.com/pq-2024/](https://blog.cloudflare.com/pq-2024/)

---

[目录](./README.md) · 下一篇：[SEC-02｜密码与证书｜TLS 1.3 与双向 mTLS 工程：握手时延与 CPU 开销、Session Ticket 轮换、0-RTT 重放与密码套件治理](./02-tls-mtls-handshake.md)
