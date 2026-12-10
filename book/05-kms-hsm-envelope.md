# SEC-05｜密码与证书｜硬件安全模块与信封加密：HSM/KMS 密钥分层、DEK/KEK 轮换算术、解密限流与冷启动自锁防护

> 🎯 **这篇文档解决什么问题**：数据库、对象存储与 Kubernetes `etcd` 开启静态加密（Encryption at Rest）后，最常把生产集群拖入全站中断的往往是密钥管理底座本身——要么开发代码每处理一笔请求就远程调用一次云 KMS `Decrypt`，在流量洪峰下瞬间触碰账户区域共享配额（AWS KMS 对称密钥默认 `10,000`、`20,000` 或 `100,000 QPS`，按区域不同）或本文算例给单个密钥池划定的 `1,500 QPS` 预算；要么盲目缓存数据密钥却漏掉了 AEAD 密钥承诺（Key Commitment）与消息数上限，埋下多密钥碰撞篡改与 Nonce 生日界隐患；更棘手的是机房断电黑启动（Black Start）时，KMS 控制面依赖 IAM 与底层数据库，而底层数据库的块存储卷又等着调用 KMS 解密才能挂载，形成谁也起不来的循环死锁。本文从 FIPS 140-3 Level 3 硬件安全模块（HSM）的物理擦零边界讲起，拆解 `HMK → KEK → DEK` 三级信封加密（Envelope Encryption）的数据流、DEK 本地缓存与冷启动限流算术、PB 级数据零停机密钥轮换与密码学擦除（Cryptographic Erasure），最后给出斩断循环依赖的分层引导架构、Shamir `3-of-5` 门限离线破窗（Break-Glass）方案与 12 条量化加固清单。
>
> 使用方式：正在评审存储静态加密、字段级加密或云 KMS 配额方案的读者，按第 1→2→3 章顺序阅读并用仓库脚本 `python3 tools/arith.py kms_envelope` 核算稳态与冷启动峰值 QPS；正在设计多地域容灾、私有云 KMS 或 Kubernetes `etcd` KMS v2 插件的架构师重点读第 4→5 章；线上正遭遇 `ThrottlingException`（HTTP `400`）、`InvalidCiphertextException` 或集群重启卡死的值班工程师，直接翻到第 5 章分流树与第 6 章 Runbook 对照止血。文中公开规范与云厂商配额数据核对于 2026 年 12 月。

## 导读 · 先给结论

把根密钥存进环境变量或普通服务器内存，一旦宿主机遭遇容器逃逸或核心转储（Core Dump）泄露，攻击者就能拷走主密钥离线解开全部历史密文；反过来，若把每笔业务明文都发往远端硬件安全模块（HSM）或密钥管理服务（KMS）加解密，单次 RPC 的 `5–15 ms` 网络延迟与有限硬件配额又会瞬间拖垮高并发数据面。信封加密（Envelope Encryption）正是同时化解这两个极端矛盾的标准工程解：

1. **主密钥锁死在 FIPS 140-3 Level 3 硬件边界内，数据面加解密留在进程本地 `< 2 μs` 完成**：根密钥（HSM Master Key, HMK）与密钥加密密钥（Key Encryption Key, KEK / CMK）受防篡改导电网格保护，开盖等物理入侵会触发硬件主动擦零（Zeroization），明文终生不出硬件边界 [[1]](https://csrc.nist.gov/pubs/fips/140-3/final)；加密 PB 级负载的 `256-bit` 数据加密密钥（DEK）缓存在业务内存中靠 `AES-NI` 高速执行，磁盘上仅随数据落盘一段核心载荷 `32 B` 的密钥密文 `EncryptedDEK` [[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html)。
2. **DEK 缓存能把稳态 KMS 调用压低 `37,500` 倍，却挡不住滚动重启的同步冷启动洪峰**：按 `4,000` 个业务 Pod、加密吞吐 `500,000 op/s`、缓存 `TTL = 300 s` 复算，稳态 KMS 请求率从 `500,000 QPS` 降至 `13.33 QPS`；但若整批实例在 `2 s` 内同步拉起，冷缓存回源会打出 `2,000 QPS` 尖峰，达到单密钥池 `1,500 QPS` 预算的 `133.3%`（超出 `33.3%`）。需叠加 `60 s` 启动抖动窗口（压回 `67 QPS`，占配额 `4.4%`）与进程内单飞合并（Singleflight）才能消除限流雪崩。
3. **缓存复用 DEK 需配套 HKDF 逐包派生与 `256-bit` 密钥承诺（Key Commitment）**：原生 AES-GCM 在同一密钥下随机生成 `96-bit`（`12 B`）Nonce 受生日界 $`2^{32}`$ 约束，且缺乏密钥承诺属性——攻击者可构造一段密文在两把不同 DEK 下均通过 `16 B` GHASH 校验却解出不同明文（“隐形蝾螈”攻击）[[12]](https://eprint.iacr.org/2019/016)。客户端应启用经 `HKDF-SHA-512` 派生逐消息子密钥并附带 `256-bit` 承诺标签的套件 [[15]](https://aws.amazon.com/blogs/security/improved-client-side-encryption-explicit-keyids-and-key-commitment/)。
4. **KEK 轮换靠重包 `32 B` 信封而非重写 `10 PB` 密文，防自锁靠斩断控制面反向依赖**：`10 PB` 对象全量重写按 `10 GB/s` 需 `11.6 d`，而对 `1 亿` 条 `32 B` 信封调 `ReEncrypt` 在 `5,000 QPS` 下仅需 `5.56 h`；Tier-0 底座（宿主机、SDN/DNS、IAM 库与 HSM 宿主）应仅依赖主板本地 `TPM 2.0` 与离线 Shamir `3-of-5` 智能卡门限解封，避免全机房黑启动循环死锁。

---

## 第 1 章 · 硬件信任根与三级信封：FIPS 140-3 HSM 物理擦零边界与 HMK/KEK/DEK 分层

只要密钥明文曾以普通字节数组出现在通用操作系统的虚拟内存里，防御者就无法证明它未被复制。无论是 `/proc/<pid>/mem` 同用户内存读取、虚拟机快照还是内核 `vmcore` 转储，攻击者一旦拿到 `32 B` 主密钥明文，在线下任何机器上都能无审计地解开全部备份快照。HSM 的存在意义，就是把“主密钥不可拷走”从软件权限约定升级为物理防篡改边界与受限密码学接口。

### 1.1 FIPS 140-3 四个安全等级与物理主动擦零机制

国际密码模块安全认证标准 NIST FIPS 140-3 [[1]](https://csrc.nist.gov/pubs/fips/140-3/final)（对齐 ISO/IEC 19790 [[2]](https://www.iso.org/standard/52906.html)）将硬件隔离能力划分为四个递进等级，选型时需看清 Level 1 到 Level 4 的实质差异：

![FIPS 140-3 三级防篡改擦零封死根密钥明文导出](assets/05-kms-hsm-envelope/fig-01.svg)

- **Level 1（纯软件模块）**：仅验证算法实现符合标准向量并通过上电自检（POST），无专门物理防护 [[1]](https://csrc.nist.gov/pubs/fips/140-3/final)。OpenSSL FIPS Provider 或 BoringCrypto 即属此类，密钥驻留进程堆内存，仅适合承载短期会话密钥或缓存态 DEK。
- **Level 2（防拆封留痕与角色鉴权）**：具备防揭涂层或易碎封条等“篡改留痕”能力并要求基于角色（RBAC）鉴权，但被撬开瞬间不会主动销毁芯片密钥 [[1]](https://csrc.nist.gov/pubs/fips/140-3/final)。主板焊接的 TPM 2.0 芯片 [[4]](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification) 典型覆盖 Level 2，适合绑定单机引导完整性（PCR 寄存器），但算力较低且受控配置下仍可导出包装密钥。
- **Level 3（防篡改探测与响应、主动擦零与明文禁出边界）**：公有云 KMS 后端硬件与生产 PCIe/网络 HSM 的准入线 [[1]](https://csrc.nist.gov/pubs/fips/140-3/final) [[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html)。模块由环氧树脂灌封层与多层导电蛇形探测网包裹，板载锂电池全天候监控；标准对 Level 3 的要求是高概率探测并响应物理访问企图，例如用坚固外壳加防篡改探测 / 响应电路，在可拆卸盖板或门被打开时清零全部明文关键安全参数；标准没有规定擦零时限，从任意方向探测穿透的完整包覆是 Level 4 的要求。灌封层、导电探测网和电池备份 SRAM（BBRAM）是厂商常见的实现方式，不是标准条款。逻辑层要求基于身份的操作员认证（在 Level 2 基于角色认证之上再核验具体身份），不允许明文关键安全参数离开 HSM 边界。
- **Level 4（全包覆环境越界主动擦零）**：扩展为全包覆物理探测网，实时监测电压毛刺与极端高低温（抵御液氮冷冻残影提取或欠压差分故障注入），越界即刻全盘擦零 [[1]](https://csrc.nist.gov/pubs/fips/140-3/final)。因传感器对常规风冷机房温压波动极敏感，主要部署于恒温金库充当离线根 CA（见 `SEC-03`）。

在接口层，KMS 控制面通过 PKCS #11 v3.0 [[3]](https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html) 操纵 HSM 槽位。生成主密钥时需在硬件内原子锁死两个不可逆属性：

```text
CKA_SENSITIVE   = CK_TRUE   # 禁止 C_GetAttributeValue 读取明文字节，即使持管理员口令也返回 CKR_ATTRIBUTE_SENSITIVE
CKA_EXTRACTABLE = CK_FALSE  # 禁止 C_WrapKey 将该密钥打包导出；一旦设为 FALSE，HSM 固件永久拒绝改回 TRUE
```

即便 KMS 控制面宿主机被攻陷取得 `root` 权限，攻击者也只能向 HSM 发送受限密文请求并留下审计日志，无法把主密钥导出。

### 1.2 为什么不能把业务数据直接塞进 HSM/KMS 加密？

既然 Level 3 HSM 如此坚固，为何不直接调用 KMS `Encrypt` 加密业务文件与数据库页？三组硬约束决定了此路不通：

1. **载荷硬上限仅数 KiB**：AWS KMS `Encrypt` 单次最多接受 `4,096 B`（`4 KiB`）明文 [[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html)，Google Cloud KMS 上限为 `64 KiB` [[7]](https://docs.cloud.google.com/kms/docs/envelope-encryption)，无法直接处理镜像层、快照或大文件。
2. **网络 RTT 比本地指令慢四个数量级**：现代 CPU 开启 `AES-NI` 加密 `4 KiB` AES-256-GCM 耗时 `< 2 μs`，单核吞吐达 `3–5 GB/s`；同地域 KMS HTTPS 调用经网关、IAM 求值与 HSM 调度需 `5–15 ms`，延迟放大数千倍。
3. **硬件配额天花板严格受限**：AWS KMS 对称密钥密码学操作的账户区域共享配额默认为 `10,000`、`20,000` 或 `100,000 QPS`（按区域不同），没有按单把密钥的配额，CloudHSM 与外部密钥库另有每个密钥库 `1,800 QPS` 的上限 [[10]](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html)；多业务切分预算时，本文算例假设分给单个密钥池 `1,500 QPS`，无法承接每秒数十万次的数据面直调。

### 1.3 三级信封加密（HMK → KEK → DEK）与 Encryption Context 防混淆绑定

依循 NIST SP 800-57 [[5]](https://doi.org/10.6028/NIST.SP.800-57pt1r5) 与主流云 KMS 架构规范 [[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html) [[7]](https://docs.cloud.google.com/kms/docs/envelope-encryption)，生产系统采用三级密钥分层——用硬件内的主密钥包装短小的数据密钥，再由数据密钥在进程内存就地加密海量业务数据，即信封加密（Envelope Encryption）：

![三级信封加密把 PB 级数据压缩成 32 B 密钥密文](assets/05-kms-hsm-envelope/fig-02.svg)

1. **第一层（硬件信任根）：HSM 域主密钥（HMK）**。由硬件真随机数发生器在 Level 3 HSM 内生成，集群节点间经厂商根证书认证信道与 `M-of-N` 门限仲裁同步，永不离开硬件边界 [[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html)。HMK 使用 NIST SP 800-38F AES Key Wrap [[8]](https://doi.org/10.6028/NIST.SP.800-38F) 或内部 AES-256-GCM 封装租户 KEK，使加密态 KEK Token 可安全持久化在外部元数据表中，仅在调用瞬间调入 HSM 解封使用。
2. **第二层（控制面策略锚点）：密钥加密密钥（KEK / CMK）**。绑定唯一 Key ARN、轮换策略与 IAM/Key Policy。业务调用 `GenerateDataKey` 时，HSM 在内部生成 `256-bit` 随机 `PlaintextDEK`，并用当前活跃版本 KEK 执行带关联数据的认证加密：
   $$\text{EncryptedDEK} = \text{AEAD.Enc}_{\text{KEK}_{v}}\!\left(N_{\text{kms}},\, \text{PlaintextDEK},\, \text{AAD} = \text{Canonical}(\text{EncryptionContext})\right)$$
   核心密钥密文与明文等长仅 `32 B`（连同版本头、`12 B` Nonce 与 `16 B` Tag 整包约 `120–184 B`），与 `PlaintextDEK` 一并返回给调用方。
3. **第三层（数据面执行层）：数据加密密钥（DEK）**。业务进程用 `PlaintextDEK` 在本地 `< 2 μs` 内完成 AES-256-GCM 加密，产出带 `12 B` Nonce 与 `16 B` Tag 的 PB 级业务密文，将 `EncryptedDEK` 随对象头或旁路列落盘后，立即擦除或按受控 TTL 缓存 `PlaintextDEK`。

为阻断跨租户混淆代理人攻击（Confused Deputy）——即攻击者把租户 A 的 `(EncryptedDEK_A, Ciphertext_A)` 拷贝覆盖到租户 B 名下诱使服务端替其解密——每次调用 KMS 都应传入结构化 `EncryptionContext`（Google Cloud KMS 称 `additionalAuthenticatedData`）[[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html) [[7]](https://docs.cloud.google.com/kms/docs/envelope-encryption) 充当 AEAD 的 `AAD`：

```bash
# 1. 生成 256-bit DEK，强制将 tenant_id 与 table_name 注入 EncryptionContext（作为 HSM AEAD 的 AAD）
resp=$(aws kms generate-data-key \
  --key-id alias/prod-orders-cmk \
  --key-spec AES_256 \
  --encryption-context tenant_id=t-9042,table_name=payment_instrument,env=prod \
  --output json)

# 2. EncryptedDEK 落盘，PlaintextDEK 仅在内存完成本地 AES-256-GCM 封装后立即销毁变量
printf '%s' "$resp" | jq -r '.CiphertextBlob' | base64 -d > order_9042.edek
dek_hex=$(printf '%s' "$resp" | jq -r '.Plaintext' | base64 -d | xxd -p -c 64)
nonce_hex=$(openssl rand -hex 12)
unset resp

python3 -c '
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
ct = AESGCM(bytes.fromhex(sys.argv[1])).encrypt(
    bytes.fromhex(sys.argv[2]), b"card_pan=4111222233334444", b"tenant_id=t-9042,record_id=ord-88103"
)
open("order_9042.ct", "wb").write(bytes.fromhex(sys.argv[2]) + ct)
' "$dek_hex" "$nonce_hex"
unset dek_hex

# 3. 模拟篡改上下文至 tenant_id=t-7777 请求解密：HSM 内部 GHASH Tag 校验失败，直接抛 InvalidCiphertextException！
aws kms decrypt \
  --ciphertext-blob fileb://order_9042.edek \
  --encryption-context tenant_id=t-7777,table_name=payment_instrument,env=prod
```

配合 IAM 策略中的 `kms:EncryptionContext:tenant_id` 条件键校验，即使单实例被攻破，也无法越权解开其他租户的 `EncryptedDEK`。

---

## 第 2 章 · 解密限流算术与密钥承诺：DEK 本地缓存、配额风暴与隐形蝾螈攻击防护

信封加密省去了搬运大体积业务数据的带宽，却不会自动减少 KMS 调用次数。若每写一条记录调一次 `GenerateDataKey`、每读一条记录调一次 `Decrypt`，应用层 `500,000 op/s` 的吞吐就会原样变成每秒 `500,000` 次远端 KMS 请求。

### 2.1 无缓存直调必死与 DEK 本地缓存的稳态/冷启动算术

设集群运行 $`M`$ 个实例（Pod），聚合加解密吞吐率为 $`R_{\text{crypto}}`$（`op/s`），分配给该密钥池的 KMS 配额为 $`Q_{\text{quota}}`$（`QPS`）：

- **无缓存直调**：KMS 负载 $`Q_{\text{direct}} = R_{\text{crypto}}`$，一旦上量即超出账户区域共享配额（AWS 默认 `10,000`、`20,000` 或 `100,000 QPS`，按区域不同）[[10]](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html) 或本文算例假设的单密钥池 `1,500 QPS` 预算，返回 `ThrottlingException`（HTTP `400`）。
- **本地 DEK 缓存稳态** [[11]](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/data-key-caching.html)：单实例在内存缓存中按 `(KeyId, EncryptionContext)` 复用活跃 DEK 达 $`T_{\text{ttl}}`$ 秒（每实例每 $`T_{\text{ttl}}`$ 秒仅发起 `1 次` 请求），稳态请求率与降幅倍数为：
  $$Q_{\text{steady}} = \min\!\left(R_{\text{crypto}},\, \frac{M}{T_{\text{ttl}}}\right), \qquad K_{\text{red}} = \frac{R_{\text{crypto}}}{Q_{\text{steady}}}$$
- **同步冷启动突发峰值**：当可用区重连、全量滚动发布或共享缓存同秒过期时，$`M`$ 个空缓存实例在冷窗口 $`W_{\text{cold}}`$（`s`）内集中回源，突发请求率与配额占用率为：
  $$Q_{\text{burst}} = \frac{M}{W_{\text{cold}}}, \qquad U_{\text{quota}} = \frac{Q_{\text{burst}}}{Q_{\text{quota}}} \times 100\%$$

代入 $`M = 4,000`$ 个 Pod、$`R_{\text{crypto}} = 500,000\text{ op/s}`$、$`T_{\text{ttl}} = 300\text{ s}`$、$`Q_{\text{quota}} = 1,500\text{ QPS}`$，用 `tools/arith.py` 对比 `2 s` 同步重启与 `60 s` 抖动启动：

```bash
$ python3 tools/arith.py kms_envelope 500000 4000 300 2 1500
steady 13.33 QPS (37,500x lower), cold burst 2000 QPS (133.3% quota)

$ python3 tools/arith.py kms_envelope 500000 4000 300 60 1500
steady 13.33 QPS (37,500x lower), cold burst 67 QPS (4.4% quota)
```

![300 s DEK 缓存将 KMS 稳态 QPS 压低 37,500 倍](assets/05-kms-hsm-envelope/fig-04.svg)

复算结果直接给出三条容量红线：
1. `300 s` 缓存将稳态负载从 `500,000 QPS` 压到 `13.33 QPS`，降低 `37,500` 倍；
2. 若 `4,000` 个实例在 `2 s` 内同步冷启动，瞬时 `2,000 QPS` 会达到 `1,500 QPS` 配额的 `133.3%`（超出 `33.3%`）；若实例内 `50` 个并发协程未做单飞合并（Singleflight），更会穿透放大至 `100,000 QPS` 拖垮全区；
3. 生产客户端需同时落地进程内 `singleflight` 合并、TTL 随机抖动（`300 s ± 20%`）+ 软硬双过期（`3,600 s` 硬上限兜底限流期只读解密），并将冷启动窗口展平至 `60 s` 以上（压回 `67 QPS`，仅占配额 `4.4%`）。

### 2.2 缓存复用 DEK 的两条密码学红线：Nonce 生日界与隐形蝾螈多密钥碰撞

如果在内存里把同一把 `256-bit` `PlaintextDEK` 直接塞给原生 AES-256-GCM 无限制加密上亿条消息，会同时踩中两条密码学红线：

1. **随机 `96-bit` Nonce 生日界 $`2^{32}`$**：依 NIST SP 800-38D [[16]](https://csrc.nist.gov/pubs/sp/800/38/d/final) 规定（参见 `SEC-01`），同一把原生 AES-GCM 密钥配合随机 `12 B` Nonce 累计加密不得超过 $`2^{32}`$ 次（`4,294,967,296` 次，复算碰撞概率 $`1.164 \times 10^{-10} \approx 2^{-33.00}`$）。一旦发生单次 `(Key, Nonce)` 碰撞（或进程 `fork()` 克隆了相同用户态 PRNG 状态），攻击者即可在有限域 $`\text{GF}(2^{128})`$ 中解出认证子密钥 $`H = \text{AES}_K(0^{128})`$ 伪造任意标签。因此缓存需配置 `max_messages_encrypted` 硬上限（AWS Encryption SDK 允许 1 到 $`2^{32}`$，默认 $`2^{32}`$；本文示例取 $`2^{20}`$）[[11]](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/data-key-caching.html)。
2. **缺乏密钥承诺（Key Commitment）引发“隐形蝾螈”攻击**：Dodis 等人在 CRYPTO 2018 揭示 [[12]](https://eprint.iacr.org/2019/016)，Albertini 等人（USENIX Security 2022）[[13]](https://www.usenix.org/conference/usenixsecurity22/presentation/albertini) 指出信封加密场景（早期 AWS Encryption SDK）可被利用，Menda 等人（EUROCRYPT 2023）[[14]](https://eprint.iacr.org/2023/526) 把这类攻击推广到 CCM、EAX、SIV 等模式：标准 AES-GCM 不具备密钥承诺性。给定两把不同密钥 $`K_1 \neq K_2`$ 与同一 Nonce $`N`$，设其 GHASH 子密钥与掩码分别为 $`(H_1, S_1)`$ 与 $`(H_2, S_2)`$，攻击者在 $`\text{GF}(2^{128})`$ 中令两端 `16 B` 标签相等：
   $$C_1 \cdot H_1 \oplus S_1 = C_1 \cdot H_2 \oplus S_2 \implies C_1 = (S_1 \oplus S_2) \cdot (H_1 \oplus H_2)^{-1}$$
   可以高效构造出同一份密文，使其在 $`K_1`$ 下解出良性图片绕过安检扫描，而在生产服务用 $`K_2`$ 解密时输出恶意载荷 [[13]](https://www.usenix.org/conference/usenixsecurity22/presentation/albertini) [[15]](https://aws.amazon.com/blogs/security/improved-client-side-encryption-explicit-keyids-and-key-commitment/)。

### 2.3 工业级标准解：HKDF 逐消息派生 + `256-bit` 密钥承诺套件

现代信封加密协议（如 AWS Encryption SDK 自 2.0 起默认的承诺套件 `AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384`，不带签名的变体为 `AES_256_GCM_HKDF_SHA512_COMMIT_KEY`）[[15]](https://aws.amazon.com/blogs/security/improved-client-side-encryption-explicit-keyids-and-key-commitment/) 引入 RFC 5869 HKDF [[9]](https://datatracker.ietf.org/doc/html/rfc5869)，在 `0 远端调用` 且本地耗时 `< 2 μs` 的热路径上一次性消除上述两项隐患：

![DEK 缓存与密钥承诺把 KMS 调用压到按 TTL](assets/05-kms-hsm-envelope/fig-03.svg)

每次加密新消息时，客户端生成 `32 B` 随机 `MessageId`，从缓存母密钥 $`K_{\text{root}} = \text{PlaintextDEK}`$ 经 `HKDF-SHA-512` 派生出独占加密子密钥 $`K_{\text{enc}}`$ 与 `256-bit` 承诺值 $`K_{\text{commit}}`$：
$$\left(K_{\text{enc}},\, K_{\text{commit}}\right) = \text{HKDF-SHA512}\!\left(\text{IKM} = K_{\text{root}},\, \text{Salt} = \text{MessageId},\, \text{Info} = \text{SuiteID}\right)$$
由于每条消息拥有唯一 $`K_{\text{enc}}`$，Nonce 碰撞风险被彻底消除；解密时先以恒定时间比对消息头中的 `256-bit` $`K_{\text{commit}}`$，攻击者若想构造双密钥碰撞密文，需先攻破 `SHA-512` 截断输出的 $`2^{128}`$（`2^128`）生日碰撞界。生产代码需同时锁死承诺策略、受信任 CMK 白名单（避免使用任由密文头指定外部账号 Key ARN 的 `Discovery` 模式）与缓存双阈值 [[15]](https://aws.amazon.com/blogs/security/improved-client-side-encryption-explicit-keyids-and-key-commitment/)：

```python
import aws_encryption_sdk
from aws_encryption_sdk import CommitmentPolicy
from aws_encryption_sdk.caches.local import LocalCryptoMaterialsCache
from aws_encryption_sdk.key_providers.kms import StrictAwsKmsMasterKeyProvider
from aws_encryption_sdk.materials_managers.caching import CachingCryptoMaterialsManager

client = aws_encryption_sdk.EncryptionSDKClient(
    commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT
)
kms_provider = StrictAwsKmsMasterKeyProvider(
    key_ids=["arn:aws:kms:us-east-1:111122223333:key/mrk-8f9a1b2c3d4e5f60718293a4b5c6d7e8"]
)
caching_cmm = CachingCryptoMaterialsManager(
    master_key_provider=kms_provider,
    cache=LocalCryptoMaterialsCache(capacity=4096),
    max_age=300.0,                  # 300 s 缓存 TTL（实例初始化建议叠加 ±15% 随机抖动）
    max_messages_encrypted=1 << 20, # 单把缓存母密钥加密上限 2^20 条
    max_bytes_encrypted=64 << 30,   # 单把缓存母密钥字节上限 64 GiB
)
```

## 第 3 章 · 密钥轮换算术与密码学擦除：零停机信封重包装与跨介质秒级销毁

合规规范（如 PCI DSS 4.0 与 NIST SP 800-57 [[5]](https://doi.org/10.6028/NIST.SP.800-57pt1r5)）要求主密钥定期（如 `365 d`）轮换；遇到特权凭据失窃时，更须在数小时内完成应急替换。未采用信封加密的系统之所以惧怕轮换，是因为主密钥与底层 PB 级密文直接耦合。

### 3.1 `10 PB` 存量对象的轮换算术：`11.6 d` 全量重写 vs `5.56 h` 信封重包装

设对象存储沉淀了 $`D = 10\text{ PB}`$（$`10 \times 10^{15}\text{ B}`$）静态加密数据，共 $`N_{\text{obj}} = 10^8`$（`1 亿`）个对象，每个对象头部携带独立的 `32 B` `EncryptedDEK`。将主密钥从 `KEK v1` 切向 `KEK v2` 时共有三条路径：

![信封重包装避免 KEK 轮换触发 PB 级全量密文重写](assets/05-kms-hsm-envelope/fig-05.svg)

1. **路径 ①：全量密文立即重加密**。把 `10 PB` 底层对象拉回解密再重加密写回，即便划出 $`B_{\text{io}} = 10\text{ GB/s}`$ 专用后台通道，耗时也高达：
   $$T_{\text{full}} = \frac{10 \times 10^{15}\text{ B}}{10 \times 10^{9}\text{ B/s}} = 1,000,000\text{ s} \approx 11.6\text{ d}$$
   持续 `11.6 d` 的全速读写会严重冲击在线业务尾延迟，仅在底层 DEK 明文确认外泄时才被迫启用。
2. **路径 ②：惰性双读与新写切 `v2`**。云 KMS 自动年度轮换（`365 d` 周期）的默认模式 [[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html)：新调用 `GenerateDataKey` 全部由 `v2` 包装，后台扫描开销为 `0`；HSM 内保留 `v1` 供存量老对象按头部版本元数据透明解封。其前提是 `v1` 未泄露，不能立即吊销 `v1`。
3. **路径 ③：`ReEncrypt` 信封重包装（应急轮换推荐解）**。当怀疑 `KEK v1` 存在暴露风险需要尽快停用它时，新建一把 KMS 密钥作为 `v2`（AWS KMS 自动轮换会永久保留旧版本密钥材料，不能单独禁用某个版本，只能整把密钥禁用或删除），底层 `10 PB` 业务密文因使用独立 DEK 加密而无需改动一字节；迁移任务只需遍历 `1 亿` 条 `32 B` 信封头调用 KMS `ReEncrypt` [[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html)，在 HSM 硬件边界内原子完成“`v1` 解封 → `v2` 重包”。按后台批处理速率 `5,000 QPS` 计算，有效密钥载荷仅 `3.2 GB`，总耗时：
   $$T_{\text{rewrap}} = \frac{10^{8}\text{ objects}}{5,000\text{ QPS}} = 20,000\text{ s} \approx 5.56\text{ h}$$
   `5.56 h` 后核验审计日志无旧密钥调用，即可禁用旧密钥并进入删除等待期。同理，在 Kubernetes KMS Provider v2 [[19]](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/) 中更新 `key_id` 后，分批原地刷新 `Secret` 即可平滑完成 `etcd` 信封头重包装：

```bash
kubectl get --raw /healthz/kms-providers
for ns in $(kubectl get ns -o jsonpath='{.items[*].metadata.name}'); do
  kubectl get secrets -n "$ns" -o json | kubectl replace -f -
  sleep 1
done
```

### 3.2 密码学擦除（Cryptographic Erasure）：跨 SSD 磨损均衡与异地冷备秒级销毁

Wei 等人在 USENIX FAST 2011 拆开 SATA SSD 与 U 盘、直读闪存芯片实测表明 [[18]](https://www.usenix.org/legacy/events/fast11/tech/full_papers/Wei.pdf)，SSD 闪存转换层（FTL）存在异地写重定向、磨损均衡与预留块，逻辑层单文件覆写无法清除旧物理页残影，更无法抹除异地对象历史版本与离线磁带副本。NIST SP 800-88 Rev. 1 [[17]](https://doi.org/10.6028/NIST.SP.800-88r1) 据此确立密码学擦除（Cryptographic Erasure, CE）：只要租户全量数据自写入起均由受唯一 KEK 包装的 `256-bit` 随机 DEK 加密，在 HSM 内物理擦零该把 KEK，跨介质残留密文即刻报废（暴力恢复代价 $`\ge 2^{128}`$，即 `2^128` 量级）：

![密码学擦除销毁租户 KEK 后秒级报废跨介质残留密文](assets/05-kms-hsm-envelope/fig-06.svg)

生产执行遵循四步闭环：① 多租户高敏数据按“一租户一独立 CMK”隔离（爆炸半径锁在 `1 租户`）并强绑 `TenantId`；② 先调 `DisableKey` 并进入 `7–30 d` `ScheduleKeyDeletion` 防误删冷静期 [[6]](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html)，巡检确认正常业务 `0 误调用`；③ 倒计时届满由 HSM 物理清零 `256-bit` 槽位并驱逐活跃节点 DEK 缓存；④ 将销毁事件归档至 WORM 不可篡改审计库留存合规证据。

---

## 第 4 章 · 冷启动循环依赖自锁：当 KMS 的开机底座正好被 KMS 自己锁死

日常热态下，KMS、IAM、DNS 与分布式存储靠内存热缓存顺畅协作；但在全机房断电恢复或控制面黑启动（Black Start）现场，若把 KMS 控制面赖以引导的底层存储、身份库或网络控制器也配成了依赖同一套 KMS 解密，就会掉进谁也拉不起来的五层循环死锁环：

![KMS 与底座存储身份互锁会在机房冷启动时闭环死锁](assets/05-kms-hsm-envelope/fig-07.svg)

1. **KMS 服务待启动** → 需解析内部域名并连 IAM 拉取鉴权策略，但 IAM 未就绪；
2. **IAM 与身份网关** → 卡在连接底层元数据库或 Kubernetes `etcd`；
3. **元数据库与 `etcd`** → 数据卷因统一安全基线开启了 KMS 静态加密，等待挂载；
4. **分布式块存储控制面** → 拿卷头 `EncryptedDEK` 调 KMS `Decrypt` 解封失败（KMS 正在第 1 步等 IAM）；
5. **核心网 SDN 与 DNS** → 若控制器镜像盘同样挂在 KMS 加密卷上，连基础路由与域名解析都全部中断。同理，Kubernetes 文档要求 KMS 插件与 API Server 运行在同一主机上 [[19]](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)；若把插件当作普通 Pod 部署在同一集群内并挂载集群 `Secret` 证书，可以推断全集群重启时 API Server 与 KMS 插件会互相死等。

### 4.1 斩断死锁环：Tier-0 本地 `TPM 2.0` 直解与 Shamir `3-of-5` 离线门限解封

防自锁的原则是按引导次序建立严格单向的有向无环分层（DAG Tiering）：第 $`k`$ 层只允许依赖本地硬件或第 $`0 \dots k-1`$ 层，不允许回调第 $`\ge k`$ 层服务。

![零外部依赖引导层与 Shamir 3-of-5 分片斩断自锁环](assets/05-kms-hsm-envelope/fig-08.svg)

- **Tier-0 零外部依赖底座（本地 `TPM 2.0` 直解系统盘）**：核心 SDN/DNS、HSM 宿主机、KMS 控制面节点与 Kubernetes Master 节点的根分区静态加密，应绑定主板本地 TPM 2.0 芯片（PCR `0` 固件 + PCR `7` UEFI Secure Boot 度量）[[4]](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)，`initramfs` 上电经片上总线毫秒级本地解封，`0` 网络调用；`etcd` KMS v2 插件应与 API Server 同机运行 [[19]](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)，落地方式可以是宿主机 `systemd` 服务或同机 Static Pod：

```bash
systemd-analyze pcrs 0 7
sudo systemd-cryptenroll /dev/nvme0n1p3 --tpm2-device=auto --tpm2-pcrs=0+7
sudo cryptsetup luksDump /dev/nvme0n1p3
```

- **Tier-1 HSM 黑启动依靠 Shamir `3-of-5` 门限离线破窗**：自建 HSM 集群全断电丢失易失内存中的 `256-bit` HMK 时，采用 Adi Shamir（1979）提出的 Shamir 秘密共享 [[20]](https://dl.acm.org/doi/10.1145/359168.359176) 兼顾防内部人单点作恶与容灾可用性。在有限域 $`\mathbb{F}_p`$ 上以秘密 $`S`$ 为常数项构造 $`k-1`$ 次随机多项式 $`f(x) = S + \sum_{m=1}^{k-1} a_m x^m \pmod p`$，将 $`n=5`$ 组坐标烧录进独立硬件 PIN 保护的物理智能卡分存异地；少于 $`k=3`$ 份分片不泄露任何一比特信息。黑启动破窗时召集任意 `3 份` 智能卡插入读卡器，HSM 用拉格朗日插值重构 `256-bit` HMK：
  $$S = f(0) = \sum_{j=1}^{k} y_j \prod_{\substack{1 \le m \le k \\ m \neq j}} \frac{-x_m}{x_j - x_m} \pmod p$$
  随后主区 KMS 开启 `60 s` 抖动窗口放行，Tier-2 的 `4,000` 个业务 Pod 经单飞回源平滑回暖缓存，全链路单向恢复。

---

## 第 5 章 · 多地域容灾、公有云限流故障复盘与五分钟止血分流

### 5.1 【公开事故】AWS us-east-1 内部网络拥塞（2021-12-07）+【示意】KMS 重试放大链

AWS 2021-12-07 `us-east-1` 事故的复盘 [[23]](https://aws.amazon.com/message/12721/) 写的是：太平洋时间 7:30 一次自动扩容触发内部网络里大量客户端的异常行为，连接激增压垮内部网络与主网络之间的网络设备，延迟和错误又引来更多连接和重试；这些客户端本有退避逻辑，但一个潜在缺陷让它们没能充分退避，网络设备到 14:22 才全部恢复。复盘没有涉及 KMS。下面的 KMS 限流放大链是按配额文档构造的示意，数字为示意，局部抖动演变为全局中断遵循四步：① 突发扩容上千节点或网络闪断导致大批无缓存实例并发调用 `Decrypt`；② 触碰账户区域共享配额 [[10]](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html) 返回 `ThrottlingException`（HTTP `400`）后，客户端固定间隔同步重试将 `2,000 QPS` 自激倍增至近万 QPS，耗尽同账号共享令牌桶；③ 错误地对确定性失败（`AccessDeniedException`、`InvalidCiphertextException`）无限重试；④ 使用单区域绑定 CMK，导致灾备区即便拿到异步复制过来的密文也无法跨区解密。

### 5.2 Multi-Region 副本密钥与全抖动退避（Full Jitter）

跨地域核心系统应创建 多地域密钥（Multi-Region Keys，`mrk-*`）[[22]](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html)，主备地域 Level 3 HSM 通过安全骨干网同步相同的 `256-bit` 密钥材料。日常流量 `100%` 走本地域 KMS（`5–15 ms`）；一旦探测到本地域端点连续超时或限流不可恢复，客户端熔断器在 `15 s` 内切向异地副本地域 KMS 兜底解密，配合 `300 s` 本地缓存几乎不增加热路径延迟。同时，客户端重试应采用 全抖动指数退避（Full Jitter）[[21]](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/)：
$$T_{\text{sleep}}(r) \sim \text{Uniform}\!\left(0,\; \min\!\left(T_{\text{cap}},\; t_{\text{base}} \cdot 2^{r}\right)\right)$$
将同毫秒被限流的并发协程在时间轴上打散，压回 `60 s` 窗口 `67 QPS` 以内。

### 5.3 线上 KMS 解密告警五分钟定界分流树

收到 KMS 解密报错激增告警时，切忌盲目滚动重启存活 Pod（清空内存 DEK 缓存会触发全量冷启动雪崩），按以下分流树在 `5 min` 内止血：

![线上解密报错先看错误码分流限流退避与破窗切换](assets/05-kms-hsm-envelope/fig-09.svg)

执行三组只读诊断命令锁定配额消耗、异常码分布与副本健康度：

```bash
# 1. 查询最近 10 分钟目标密钥的 Decrypt 成功请求数（AWS/KMS 没有按密钥的限流计数指标，限流看 Service Quotas 用量与第 2 条的错误码）
aws cloudwatch get-metric-statistics --namespace AWS/KMS --metric-name SuccessfulRequest \
  --dimensions Name=KeyArn,Value=arn:aws:kms:us-east-1:111122223333:key/mrk-8f9a1b2c3d4e5f60718293a4b5c6d7e8 Name=Operation,Value=Decrypt \
  --start-time "$(date -u -v-10M +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '10 minutes ago' +%Y-%m-%dT%H:%M:%SZ)" \
  --end-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --period 60 --statistics Sum

# 2. 聚合最近 CloudTrail KMS 报错事件，区分 ThrottlingException（HTTP 400）、InvalidCiphertext 与 AccessDenied 并定位肇事角色
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=kms.amazonaws.com \
  --max-results 50 --query 'Events[].CloudTrailEvent' --output text | \
  jq -r 'select(.errorCode != null) | [.eventName, .errorCode, .userIdentity.arn] | @tsv' | sort | uniq -c | sort -rn

# 3. 核验主密钥状态（排除误禁用 PendingDeletion）及 Multi-Region 副本列表
aws kms describe-key --key-id alias/prod-orders-cmk \
  --query 'KeyMetadata.{KeyId:KeyId,State:KeyState,MultiRegion:MultiRegion,Replicas:MultiRegionConfiguration.ReplicaKeys[].Region}'
```

按错误码精准处置：① `ThrottlingException`（HTTP `400`）：通过配置中心将本地 DEK 缓存软过期从 `300 s` 临时扩至 `3,600 s`，暂停离线批处理冷读，开启 `singleflight` 与全抖动退避；② `InvalidCiphertextException`：立即停止重试，核对 `EncryptionContext` 键值变更与 `256-bit` 密钥承诺策略兼容性；③ 区域断连或黑启动死锁：在线服务 `15 s` 熔断切 `Multi-Region` 副本密钥，本地机房黑启动按 `Tier-0 TPM 2.0 → Tier-1 Shamir 3-of-5 破窗` 顺序单向恢复。

---

## 第 6 章 · Runbook：HSM/KMS 信封加密加固与限流自锁应急清单

将本章架构防线与排障阈值收敛为 12 条可直接用于上线前安全评审与值班巡检的量化检查项：

- [ ] **HSM 硬件信任根等级核验**：核查承载生产 CMK / KEK 的云 KMS 或自建密码机认证证书，确认满足 FIPS 140-3 Level 3 及以上标准，PKCS #11 主密钥槽位锁死 `CKA_SENSITIVE=TRUE` 与 `CKA_EXTRACTABLE=FALSE`，开盖等物理入侵具备硬件主动擦零能力（擦零时限以产品安全策略文档为准，标准未规定）。
- [ ] **信封加密上下文（AAD）强制绑定**：扫描所有调用 `GenerateDataKey`、`Encrypt`、`Decrypt` 与 `ReEncrypt` 的代码路径，确认 `100%` 传入包含租户 ID、服务名与数据表名的结构化 `EncryptionContext`（AAD），且 IAM / Key Policy 配置了对应的 `kms:EncryptionContext:*` 条件约束以阻断跨租户混淆代理人攻击。
- [ ] **解密端受信任主密钥白名单锁定**：核查客户端加密 SDK 初始化参数，禁止使用无限制 `Discovery` 模式；配置 `StrictAwsKmsMasterKeyProvider`（或等价显式 Key ARN 列表），拒绝解密密文头部指向未知外部账号的任何 `EncryptedDEK`。
- [ ] **密钥承诺（Key Commitment）套件开启**：确认信封加密客户端启用带 `HKDF-SHA-512` 逐消息密钥派生与 `256-bit` 密钥承诺标签的算法套件（存量迁移期设 `REQUIRE_ENCRYPT_ALLOW_DECRYPT`，存量清零后锁死 `REQUIRE_ENCRYPT_REQUIRE_DECRYPT`），拦截隐形蝾螈多密钥碰撞。
- [ ] **DEK 本地缓存双计数器与单飞合并**：用 `python3 tools/arith.py kms_envelope` 核算服务峰值吞吐；确认本地缓存同时设置时间上限（如 `TTL = 300 s ± 15%` 随机抖动）、单 DEK 加密消息上限（`≤ 2^20` 条，远离原生随机 Nonce 生日界 $`2^{32}`$）与 `singleflight` 并发回源合并，稳态 KMS 请求率控制在单密钥配额的 `< 10%`。
- [ ] **冷启动与滚动发布节流窗口门禁**：核算全集群实例数 $`M`$ 与滚动批次窗口 $`W_{\text{cold}}`$，确保突发冷缓存回源峰值 $`M / W_{\text{cold}}`$ 低于可用 KMS 配额的 `20%`（如 `4,000` Pod 展平至 `≥ 60 s` 窗口压到 `67 QPS`）；不在 KMS 限流告警期间执行全集群滚动重启。
- [ ] **客户端错误分类与全抖动指数退避**：检查 KMS 客户端重试策略，确认仅对 `ThrottlingException`（AWS KMS 返回 HTTP `400`）与瞬态 `5xx` 网络错误启用 Full Jitter 退避（初始 `50 ms`、上限 `10 s`），对 `InvalidCiphertextException` 与 `AccessDeniedException` 实施 `0` 重试立即快速失败并上报安全审计。
- [ ] **主密钥定期轮换与应急重包装演练**：常规 CMK 开启 `365 d` 自动版本轮换（新写切 `v2`、历史保留 `v1` 惰性双读）；每半年在预发环境演练一次 `ReEncrypt` 批量信封头重包装脚本与 Kubernetes `Secret` 分批节流重刷，验证不触碰底层大对象即可在数小时内把信封迁到新 KMS 密钥并禁用旧密钥（自动轮换产生的旧版本密钥材料不能单独禁用）。
- [ ] **密码学擦除（Crypto-Shredding）冷静期护栏**：高合规多租户数据实施“一租户一独立 KEK”隔离；所有密钥删除流程走 `DisableKey` + `7–30 d` `ScheduleKeyDeletion` 等待期，配置 CloudWatch / Prometheus 告警对命中 `PendingDeletion` 密钥的任何调用触发 P1 级即时拦截通知。
- [ ] **Tier-0 引导层零外部 KMS 循环依赖审计**：绘制数据中心冷启动依赖拓扑图，确认核心网络控制器、权威内部 DNS、IAM 元数据库、HSM 宿主机及 Kubernetes Master 节点的根磁盘仅绑定本机主板 `TPM 2.0`（PCR `0+7`）本地解封，`etcd` KMS v2 插件以同机 Static Pod 或宿主机守护进程运行，实现 `0` 跨网回调闭环。
- [ ] **多地域副本密钥（Multi-Region Keys）热备切换**：对 RTO `< 15 min` 的核心加密业务启用 Multi-Region CMK（`mrk-*`），每季度通过故障注入验证本地域 KMS 端点断连时，客户端熔断器可在 `≤ 15 s` 内平滑切流至灾备地域副本密钥完成解密。
- [ ] **Shamir `k-of-n` 离线破窗卡半年真机演练**：对自建 HSM 安全域与机密管理根密钥配置至少 `3-of-5` 物理智能卡门限分片，分存不少于 `3` 个独立物理安全位置；每 `180 d` 在隔离演练环境实测一次保管人召集、读卡器硬件完好率与拉格朗日插值冷解封全流程，确保破窗耗时 `< 60 min`。

---

## 延伸阅读

- 若需重温原生 AES-256-GCM 的 `96-bit` Nonce 生日碰撞界推导、GHASH 有限域多项式认证原理与 CSPRNG 熵池初始化机制，回看 [`SEC-01｜工程密码学底座`](./01-crypto-primitives-pitfalls.md)。
- 离线根 CA 在 FIPS 140-3 Level 3/4 HSM 内的密钥生成仪式（Key Ceremony）与中间 CA 分层隔离，详见 [`SEC-03｜内部 PKI 与吊销雪崩`](./03-pki-ca-revocation.md)。
- 业务侧动态数据库凭据签发、HashiCorp Vault Raft 集群的自动解封（Auto-Unseal）与租约续期风暴治理，接续阅读 [`SEC-09｜动态凭据与机密管理高可用`](./09-secrets-vault-ha.md)。
- Kubernetes 控制面 `etcd` KMS Provider v2 的完整架构、API Server 鉴权链与 Pod 凭据防泄漏加固，详见 [`SEC-14｜Kubernetes 控制面安全加固`](./14-k8s-controlplane-security.md)。
- 存储引擎底层 B-Tree / LSM-Tree 页校验、跨地域 Raft 复制与备份恢复演练方法论，参阅兄弟系列 [`SRE-Data`](https://zyaochen.github.io/sre-data/)；本文涉及的 `kms_envelope` 与 `birthday` 公式汇总见 [`SEC-22｜安全工程算术速查`](./22-security-arithmetic.md)。

## 参考文献

[1] NIST. *FIPS PUB 140-3: Security Requirements for Cryptographic Modules* (2019) [https://csrc.nist.gov/pubs/fips/140-3/final](https://csrc.nist.gov/pubs/fips/140-3/final)
[2] ISO/IEC. *ISO/IEC 19790:2012 Information technology — Security techniques — Security requirements for cryptographic modules* (2012) [https://www.iso.org/standard/52906.html](https://www.iso.org/standard/52906.html)
[3] OASIS. *PKCS #11 Cryptographic Token Interface Base Specification Version 3.0* (2020) [https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html](https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html)
[4] Trusted Computing Group. *TPM 2.0 Library Specification* (2019) [https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)
[5] NIST. *SP 800-57 Part 1 Rev. 5: Recommendation for Key Management: Part 1 – General* (2020) [https://doi.org/10.6028/NIST.SP.800-57pt1r5](https://doi.org/10.6028/NIST.SP.800-57pt1r5)
[6] AWS. *AWS Key Management Service Cryptographic Details* (2024) [https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html](https://docs.aws.amazon.com/kms/latest/cryptographic-details/intro.html)
[7] Google Cloud. *Envelope encryption | Cloud Key Management Service* (2024) [https://docs.cloud.google.com/kms/docs/envelope-encryption](https://docs.cloud.google.com/kms/docs/envelope-encryption)
[8] NIST. *SP 800-38F: Recommendation for Block Cipher Modes of Operation: Methods for Key Wrapping* (2012) [https://doi.org/10.6028/NIST.SP.800-38F](https://doi.org/10.6028/NIST.SP.800-38F)
[9] IETF. *RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)* (2010) [https://datatracker.ietf.org/doc/html/rfc5869](https://datatracker.ietf.org/doc/html/rfc5869)
[10] AWS. *Request quotas — AWS Key Management Service Developer Guide* (2026) [https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html)
[11] AWS. *Data key caching in the AWS Encryption SDK* (2024) [https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/data-key-caching.html](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/data-key-caching.html)
[12] Dodis, Y., Grubbs, P., Ristenpart, T., & Woodage, J. *Fast Message Franking: From Invisible Salamanders to Encryptment* (CRYPTO 2018) [https://eprint.iacr.org/2019/016](https://eprint.iacr.org/2019/016)
[13] Albertini, A., Duong, T., Gueron, S., Kölbl, S., Luykx, A., & Schmieg, S. *How to Abuse and Fix Authenticated Encryption Without Key Commitment* (USENIX Security 2022) [https://www.usenix.org/conference/usenixsecurity22/presentation/albertini](https://www.usenix.org/conference/usenixsecurity22/presentation/albertini)
[14] Menda, S., Len, J., Grubbs, P., & Ristenpart, T. *Context Discovery and Commitment Attacks: How to Break CCM, EAX, SIV, and More* (EUROCRYPT 2023) [https://eprint.iacr.org/2023/526](https://eprint.iacr.org/2023/526)
[15] AWS Security Blog (Alex Tribble). *Improved client-side encryption: Explicit KeyIds and key commitment* (2020-09-24) [https://aws.amazon.com/blogs/security/improved-client-side-encryption-explicit-keyids-and-key-commitment/](https://aws.amazon.com/blogs/security/improved-client-side-encryption-explicit-keyids-and-key-commitment/)
[16] NIST. *SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC* (2007) [https://csrc.nist.gov/pubs/sp/800/38/d/final](https://csrc.nist.gov/pubs/sp/800/38/d/final)
[17] NIST. *SP 800-88 Rev. 1: Guidelines for Media Sanitization* (2014；2025-09-26 撤回，由 SP 800-88 Rev. 2 取代) [https://doi.org/10.6028/NIST.SP.800-88r1](https://doi.org/10.6028/NIST.SP.800-88r1)
[18] Wei, M., Grupp, L. M., Spada, F. E., & Swanson, S. *Reliably Erasing Data From Flash-Based Solid State Drives* (USENIX FAST 2011) [https://www.usenix.org/legacy/events/fast11/tech/full_papers/Wei.pdf](https://www.usenix.org/legacy/events/fast11/tech/full_papers/Wei.pdf)
[19] Kubernetes Documentation. *Using a KMS provider for data encryption* (2024) [https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)
[20] Shamir, A. *How to share a secret* (Communications of the ACM, 1979) [https://dl.acm.org/doi/10.1145/359168.359176](https://dl.acm.org/doi/10.1145/359168.359176)
[21] AWS Architecture Blog. *Exponential Backoff And Jitter* (2015) [https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/)
[22] AWS. *Multi-Region keys in AWS KMS* (2024) [https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html)
[23] AWS Post-Event Summaries. *Summary of the AWS Service Event in the Northern Virginia (US-EAST-1) Region* (2021) [https://aws.amazon.com/message/12721/](https://aws.amazon.com/message/12721/)

---

上一篇：[SEC-04｜密码与证书｜全自动证书生命周期：ACME/cert-manager 续期水线、双证书平滑轮换、时钟偏置与过期事故复盘](./04-cert-rotation-outages.md) · [目录](./README.md) · 下一篇：[SEC-06｜身份与机密｜认证协议与令牌风控：OAuth 2.1/OIDC、JWT 无状态吊销悖论、JWKS 缓存击穿与 FIDO2 硬件鉴权](./06-authn-oidc-token.md)
