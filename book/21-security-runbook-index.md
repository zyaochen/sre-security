# SEC-21｜索引｜安全与韧性 Runbook 总表与安全故障案例库

> 凌晨遇到 TLS 断连、KMS 限流、K8s 拒建 Pod、边缘 CPU `100%` 返 `502`、勒索加密波及域控或疑似入侵告警时，值班最怕两件事：一是匆忙硬吊销中间 CA、封存 Vault、挂 `Fail` 钩子、拿最新脏快照裸滚生产或立即 `reboot` 导致全局自锁并抹除内存物证，二是面对 `276` 项检查不知前 `60 s` 先敲哪条命令。本卷按四个安全与韧性维度和五段时序索引全书 `276` 项 Runbook 清单（含 `SEC-23` 勒索与合规韧性 `12` 项），并归档 `2008`–`2024` 年 `22` 起安全失守与控制面停服案例，提供从表征直达定界、止血与双轨轮换的最短路径。

## 核心结论

- **前 `60 s` 只跑 `6` 条只读探针，先分清「外部入侵」与「控制面自噬」再动写操作**。证书过期、OCSP 失效、JWKS 缓存穿透、Webhook 超时与 WAF 回溯诱发的全局停服远多于零日突破；前 `60 s` 不宜单轨吊销密钥、强封 KMS 或盲目重启主机。
- **全书 `276` 项检查（`SEC-01`–`SEC-20` 与 `SEC-23` 共 `21` 篇正文 `252` 项 + `SEC-21/22` 各 `12` 项）全部锚定四个安全与韧性维度**：锚信任根与身份、锁最小权限与隔离、验供应链与变更可信、保检测响应与防自锁。
- **同步热路径缺乏线性上界或豁免通道时，单点瑕疵会放大五个数量级拖垮全网**。`ECDSA P-256` 签名仅 `35 us`，而回溯 PCRE 扫 `30 B` 升至 `5368709 us`（`5.3687 s`）[[8]](https://swtch.com/~rsc/regexp/regexp1.html)；超时 `10 s`（`10000000 us`，默认值）的 `Fail` Webhook 在 `50 QPS` 下积压 `500` 请求，按未启用 APF 时的旧式 `200` 写并发上限估算即被占满 [[6]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)。
- **`22` 起故障案例揭示：影响面最大的事故多源于「单信任锚无双轨过渡」「规则/驱动跳过灰度直推」或「同身份域同步复制冒充离线防破坏备份」**。从 Debian `32,767` 弱钥、Maersk 150 台域控同步全灭、Cloudflare 停服 `27 min`、SolarWinds 后门版本装进不足 `18,000` 家客户，到 UniSuper 同控制面误删与 CrowdStrike 锁死 `850 万` 台主机，安全控制面须守金丝雀灰度、逻辑气隙与离线逃生规范。

| 章 | 解决的值班与架构问题 | 核心产出资产 |
|---|---|---|
| 第 1 章 | 前 `60 s` 敲哪 `6` 条探针？哪些应急动作会自锁？ | `0-60 s` 只读法、五段时序表、八大防自锁红线 |
| 第 2 章 | `SEC-01`–`SEC-23` 共 `276` 项怎样秒级检索？ | 四维主索引 + 逐章首选探针与阈值总表 |
| 第 3 章 | 六大高频异常怎样两步锁定专章根因？ | 反向检索树、排障命令链与算术判据 |
| 第 4 章 | 为何安全控制面会反噬生产可用性？ | 五数量级耗时对比、同步直推自锁时序 |
| 第 5 章 | `22` 起安全与控制面故障案例如何根治？ | 五组 `22` 起故障卡（含 `SEC-23` 增补 `4` 起）、四象限防御分组 |
| 第 6 章 | 怎样把 `276` 项门禁固化为季度实战演练？ | 五步韧性演练流程、`12` 项季度审计 Runbook |

---

## 第 1 章 · 安全值班黄金五分钟定界法与防自锁红线

未查清信任链余量、控制面水位与爆炸边界前，任何立刻吊销密钥或盲目重启的动作都会切断自救通道。

### 1.1 前 `60 s` 六步只读初筛与五段时序索引

排障前 `60` 秒（`0-60 s`）依次执行 `6` 条只读探针，零破坏定界故障归属：

![前 60 秒敲完 6 条只读探针，严禁盲目轮换自锁全局](assets/21-security-runbook-index/fig-01.svg)

```bash
# [0-10 s] 查证书余量、完整链与时钟偏置（偏置 < 5 min，余量 > 720 h）
$ openssl s_client -connect <vip>:443 -servername <host> -showcerts </dev/null 2>/dev/null \
    | openssl x509 -noout -dates -issuer -subject && chronyc tracking | grep -E 'System time|Leap'
# [10-20 s] 查 OCSP Stapling 与 KMS 水位（装订 > 99.5%，KMS < 80% 配额）
$ openssl s_client -connect <vip>:443 -servername <host> -status </dev/null 2>/dev/null \
    | grep -E 'OCSP Response Status|Cert Status|Next Update'
# [20-30 s] 查 JWKS 可达性、令牌 TTL（<= 300 s）与 Vault 状态（sealed=false）
$ curl -fsS --max-time 2 https://<idp>/.well-known/jwks.json | jq '.keys | length' \
    && vault status -format=json | jq '{sealed, leader: .is_self, raft_applied: .raft_applied_index}'
# [30-40 s] 查 LSM 强制态、AVC 命中率（> 99.9%）与 eBPF 开销（< 2% CPU）
$ cat /sys/kernel/security/lsm && cat /sys/fs/selinux/avc/cache_stats | head -n 5 \
    && bpftool prog show | grep -E 'lsm|tracepoint|kprobe' | wc -l
# [40-50 s] 查 Webhook 延迟（p99 < 50 ms）与挂起请求（积压 < 200）
$ kubectl get --raw /metrics | grep -E 'apiserver_admission_webhook_(admission_duration|rejection_count)|apiserver_current_inflight_requests'
# [50-60 s] 查 WAF 502（RE2 线性态）与微虚机外发带宽（出口 <= 10 Mbps）
$ curl -fsS http://127.0.0.1:9090/metrics | grep -E 'waf_eval_duration|http_502_total' && ss -tunap | head -n 20
```

1. **`0-10 s`（证书与时钟）**：`90 d`（`2,160 h`）证书余量跌破 `1/3`（`720 h`）即续期断链 [[2]](https://doi.org/10.1145/3319535.3363192)；未过期断连查缺中间 CA，或偏置超 `5 min` 致新 SVID 未生效（`SEC-02/04/07`）。
2. **`10-20 s`（吊销与 KMS）**：无装订迫使直连 CA 阻塞（装订须 `> 99.5%`）；启动超时查 KMS 是否破 `80%` 配额（`SEC-03/05`）。
3. **`20-30 s`（令牌与 Vault）**：`jwks.json` 超时伴 `401` 系缺单飞引起缓存穿透；`sealed=true` 走 Auto-Unseal（常态 `TTL <= 300 s`，`SEC-06/09`）。
4. **`30-40 s`（LSM 与 eBPF）**：核实 `bpf` + `selinux`/`apparmor`，AVC `> 99.9%`，eBPF 总开销 `< 2%` CPU（本书预算红线，见 `SEC-11/12`）。
5. **`40-50 s`（准入与审计）**：常态 Webhook `p99 < 50 ms`、积压 `< 200`；`Fail` 失联会锁死控制面 [[6]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)（`SEC-14/15`）。
6. **`50-60 s`（WAF 与出口）**：边缘 `502` 满载直指回溯（锁 RE2）[[8]](https://swtch.com/~rsc/regexp/regexp1.html)；AI 沙箱核查白名单与 `<= 10 Mbps` 限速（限速取值见 `SEC-19` 算例；`SEC-17/19/20`）。

全书 `276` 项检查按变更与应急生命周期落入五个时序窗口：

| 时序窗口 | 工程目标与严守纪律 | 全书 `276` 项分布 |
|---|---|---|
| 变更前 `T-24 h`～`T-0` | CI 验 SLSA/Sigstore、禁 Pickle、扫 PCRE 与空选择器；锁 WORM 留存、KMS `30 d` 与主权 SCP | `100` 项（`SEC-01/04/10/15/16/17/19/22/23`） |
| 初筛期 `T+0`～`60 s` | 跑完上方 `6` 条只读探针；疑似入侵先抓内存、`/proc` 与网络连接快照，严禁 `reboot` | `45` 项（`SEC-02/03/06/12/14/17/21/23`） |
| 止血期 `T+1`～`5 min` | `nft`/Cilium 封死失守实例出口并 `cordon`；控制面自噬立退 Last-Known-Good，拉起无公网 IRE | `49` 项（`SEC-08/11/12/15/17/18/20/23`） |
| 轮换期 `T+5`～`30 min` | 先发新钥/新证/新 KMS 版本双轨并存，待旧引用归零再吊销租约，必要时带外撤销 KMS 删钥排期 | `48` 项（`SEC-03/04/05/06/07/09/13/23`） |
| 复盘期 `T+1`～`24 h`+ | 核验 `180 d` WORM 与洁净室二分扫/抑制列表防复活，凭 SBOM 清查同源依赖并沉淀至季度演练 | `34` 项（`SEC-13/16/21/22/23`） |

### 1.2 应急现场严禁误敲的八大「防自锁」高危反模式红线

![盲目吊销与强封会触发自锁，须走双轨轮换与豁免摘流](assets/21-security-runbook-index/fig-02.svg)

| 红线 | 严禁误敲的自锁或毁证动作 | 破坏机理与后果 | 防自锁标准替代方案 |
|---|---|---|---|
| 1 | 单信任锚下秒级硬吊销中间 CA | 硬校验网格直接拒单 `100%` 握手，新证下发通道一并断联（[SEC-03](./03-pki-ca-revocation.md)） | 预埋主备双根；切签发至备用 CA 灰度重签，靠短期证书自然过期淘汰 |
| 2 | 未摘流禁 KMS 主钥或 `vault seal` | 扩容 `Decrypt` 全挂，Vault 解封若依赖同颗 KMS 密钥即循环死锁（[SEC-05](./05-kms-hsm-envelope.md)、[SEC-09](./09-secrets-vault-ha.md)） | KMS 建新版本「新写双读」；Vault 按路径 `lease revoke -prefix` 吊销 |
| 3 | 轮换 JWT 时直接从 JWKS 删旧 `kid` | `300 s` 有效期内的存量令牌全报 `401`，重登风暴冲垮 IdP（[SEC-06](./06-authn-oidc-token.md)） | 新 `kid` 先入 JWKS 预热 `>= 2 × jwks_ttl` 再切签发，旧钥留至过期 |
| 4 | 全空间挂 `Fail` 钩子或删 `system:nodes` | Webhook 掉电重建被自身阻塞 `10 s` 拒单，集群冷启死锁（[SEC-15](./15-admission-webhook-resilience.md)） | 优先原生 CEL；外置钩子必豁免 `kube-system`，严护 `system:nodes` |
| 5 | 跳过校验全网秒推 PCRE WAF 规则 | 嵌套量词遇长 Header 指数回溯，秒级钉死全球边缘 CPU `100%`（[SEC-17](./17-waf-bot-edge-guardrails.md)） | 强制 RE2 / Hyperscan；规则必经金丝雀压测与 CPU 超限自动回退 |
| 6 | 疑似入侵立即敲 `reboot` 或强删 Pod | 清空匿名内存、`memfd_create` 载荷与未刷审计，毁灭溯源物证（[SEC-12](./12-ebpf-runtime-detection.md)、[SEC-13](./13-bastion-ssh-audit.md)） | 先用 `nft` 封死出口并 `cordon`，转储 `/proc/<pid>/exe` 与内存后再重建 |
| 7 | 闭源 `.ko` 驱动或动态配置全网直推 | `Ring 0` 越界 Panic，早于网卡加载致无限重启蓝屏无法远程摘除（[SEC-12](./12-ebpf-runtime-detection.md)） | 清退 `.ko` 迁入 Verifier 强校验 CO-RE eBPF，严守四级灰度与本地回退 |
| 8 | 排障临时开 `privileged` 或放开 Agent 出口 | 暴露 `41` 项 Capabilities 与块设备，单次注入即可逃逸或拖库（[SEC-10](./10-linux-dac-capabilities.md)、[SEC-20](./20-agent-sandbox-llm-guardrails.md)） | 用 `capsh`/`ausearch` 补最小权限；Agent 工具入微虚机锁域名白名单 |

---

## 第 2 章 · 全书 276 项 Runbook 四维主索引与逐章首选探针总表

全书 `23` 篇含 `21` 篇专章（`SEC-01`–`SEC-20` 与 `SEC-23` 各 `12` 项共 `252` 项）与 `SEC-21~22` 索引卷（各 `12` 项共 `24` 项），合计 `276` 项安全与韧性检查。下图展示基础 `20` 篇与索引卷（`264` 项）的五层收敛结构，`SEC-23` 增补的 `12` 项检查同落入云原生与供应链层并贯通信任根、最小权限与检测响应三维度：

### 2.1 五层架构向四个安全与韧性维度的收敛关系

![全书 264 项安全检查按五层底座收敛至四个韧性维度](assets/21-security-runbook-index/fig-03.svg)

1. **信任根与身份（`75` 项，`SEC-01~04/06/07/13/18/21~23`）**：`AES-GCM` 随机 Nonce `< 2^32` 次 [[1]](https://doi.org/10.6028/NIST.SP.800-38D)，主力采用 `TLS 1.3` + `ECDSA P-256`（`35 us`），中间 CA 锁 `pathlen:0` 且 Stapling `> 99.5%`。证书剩 `1/3` 寿命续期 [[2]](https://doi.org/10.1145/3319535.3363192) [[11]](https://datatracker.ietf.org/doc/html/rfc8555)，OIDC 强制 PKCE 且 `TTL <= 300 s`，SPIFFE 配唯一 URI SAN [[3]](https://spiffe.io/docs/latest/spiffe-about/overview/)，TEE 拒 `DEBUG != 0` [[27]](https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf)，跨账号恢复 CMK 与 Tier-0 AD 森林冷启动解耦。
2. **最小权限与隔离（`71` 项，`SEC-05/08/10/11/14/18/20~23`）**：镜像零 `SUID`、`UID >= 1000`、`CapEff = 0`、`NoNewPrivs = 1`，开启 `SELinux Enforcing`（AVC `> 99.9%`）与 Seccomp 未知返 `ENOSYS`。同时禁 Kubelet 匿名并强制 IMDSv2 `HopLimit=1` [[21]](https://kubernetes.io/docs/concepts/security/controlling-access/) [[22]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)，Agent 入微虚机并限出口 `<= 10 Mbps`（`SEC-19` 算例取值），洁净室 IRE 零公网/零生产 Peering 且区域主权 SCP 锁死跨辖区 PII `0 B`。
3. **供应链与变更可信（`60` 项，`SEC-04/15~17/19~22`）**：CI 锁 `40` 位 SHA、SLSA L3 + Sigstore 验签 [[7]](https://slsa.dev/spec/v1.0/)；模型全用 `.safetensors` 禁 Pickle；MCP 锁 `SHA-256`；WAF 锁 RE2 线性引擎且特征突变 `> 20%` 断路拒收 [[8]](https://swtch.com/~rsc/regexp/regexp1.html)。
4. **检测响应与防自锁（`70` 项，`SEC-03/05/09/12/13/15/17/21~23`）**：清零 `.ko`，高危阻断挂 LSM-BPF [[5]](https://docs.kernel.org/bpf/prog_lsm.html)（开销 `< 2%` CPU 是 `SEC-12` 预算），并用多维上下文克服基率谬误拉升 `PPV` [[4]](https://doi.org/10.1145/357830.357849)。同时采用 `ed25519-sk` 短期 SSH CA + `180 d` Compliance WORM 保险库、M-of-N 多方审批、KMS `30 d` 删除护栏、洁净室二分扫与抑制列表防复活，Webhook 硬豁免系统空间 [[6]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)。

### 2.2 逐章首选探针（First-Check）与核心阈值速查总表（`SEC-01`–`SEC-23`）

#### 2.2.1 密码与证书（`SEC-01`–`SEC-05`，`60` 项）

| 篇目与直达链接 | 主维度 | 典型症状或隐患 | 首选只读探针（First-Check） | 核心量化判据与阈值 |
|---|---|---|---|---|
| [SEC-01 · 工程密码学基础](./01-crypto-primitives-pitfalls.md) | 信任根与身份 | Nonce 碰撞、冷启熵阻塞、PQC 分片 | `lscpu \| grep -oE '\b(aes\|pclmulqdq)\b'`；查 DEK 计数 | 禁 CBC/ECB；`96-bit` 随机 Nonce `< 2^32` 次；混合 PQC 约 `4,472 B` 核 `IW10` |
| [SEC-02 · TLS 1.3 与 mTLS](./02-tls-mtls-handshake.md) | 信任根与身份 | 重连打满 CPU、Ticket 失效、0-RTT 重放 | `openssl s_client -connect <h>:443 -tls1_3 -brief </dev/null` | 禁 TLS `1.0/1.1`；主力 `ECDSA P-256`（`35 us`），按 `8x` 重连留核；非幂等禁 `0-RTT` |
| [SEC-03 · 内部 PKI 与吊销](./03-pki-ca-revocation.md) | 信任根 / 防自锁 | OCSP 阻塞首包、跨域乱签、单根断网 | `openssl x509 -in issuing.pem -noout -ext basicConstraints,nameConstraints` | 根 CA 离线；中间 CA 锁 `pathlen:0`；OCSP Stapling `> 99.5%`（回源降 `194.6x`） |
| [SEC-04 · 自动证书生命周期](./04-cert-rotation-outages.md) | 信任根 / 变更 | 漏 reload 吐旧证、时钟偏置拒新证 | `kubectl get certificate -A`；比对端口与磁盘序列号 | 镜像零私钥；剩 `1/3`（`720 h`） 续期（`6 h` 重试 `119` 次），偏置 `< 5 min` |
| [SEC-05 · HSM/KMS 信封加密](./05-kms-hsm-envelope.md) | 最小权限 / 防自锁 | 冷启动 KMS 限流、跨表密文剪切 | 查 KMS `ThrottleCount` 与本地 DEK 缓存命中率 | FIPS 140-3 L3；强传 AAD；DEK 缓存 `300 s` 降压 `37,500x`，冷启 `< 80%` 配额 |

#### 2.2.2 身份与机密（`SEC-06`–`SEC-09`，`48` 项）

| 篇目与直达链接 | 主维度 | 典型症状或隐患 | 首选只读探针（First-Check） | 核心量化判据与阈值 |
|---|---|---|---|---|
| [SEC-06 · 认证与令牌风控](./06-authn-oidc-token.md) | 信任根与身份 | 令牌跨服务越权、JWKS 缓存穿透致全站 `401` | `curl -fsS https://<idp>/.well-known/openid-configuration \| jq` | 强制 PKCE `S256` 与精确回调；验 `typ`/`aud`；`TTL <= 300 s`，JWKS 单飞双钥 |
| [SEC-07 · 零信任与 SPIFFE](./07-spiffe-zero-trust.md) | 信任根与身份 | 集群内部同网段横向漫游、签发拥塞 | `spire-agent healthcheck`；`openssl x509 -in svid.pem -noout -text` | 清零网段白名单；唯一 `spiffe://` URI SAN 且 `CA:FALSE`；`1 h` SVID 过半错峰续期 |
| [SEC-08 · 细粒度授权与 OPA](./08-iam-rbac-policy.md) | 最小权限与隔离 | 角色爆炸、撤权陈旧读、OPA 评估慢 | `aws accessanalyzer list-findings`；`opa bench` | 封死 `PassRole` 自提权；ReBAC 传 `Zookie` 防陈旧读；OPA 预编译 P99 `< 1 ms` |
| [SEC-09 · 动态凭据与 Vault](./09-secrets-vault-ha.md) | 防自锁 / 身份 | 仓库泄 AK/SK、动态账号打满 DDL 锁 | `gitleaks git --exit-code 1`；`vault status` | 静态云密钥清零改 OIDC；`3` 区 `5` 节点 Raft 自动解封 `< 5 s`；核算 `max_ttl` DDL/s |

#### 2.2.3 主机与内核（`SEC-10`–`SEC-13`，`48` 项）

| 篇目与直达链接 | 主维度 | 典型症状或隐患 | 首选只读探针（First-Check） | 核心量化判据与阈值 |
|---|---|---|---|---|
| [SEC-10 · Linux 最小特权](./10-linux-dac-capabilities.md) | 最小权限与隔离 | SUID 提权、`CAP_SYS_ADMIN` 挂载逃逸 | `grep -E '^(Uid\|Gid\|CapEff\|NoNewPrivs):' /proc/<pid>/status` | 镜像 SUID `= 0`；`UID >= 1000`、`CapEff = 0`、`NoNewPrivs: 1` |
| [SEC-11 · LSM 与 Seccomp](./11-lsm-selinux-seccomp.md) | 最小权限与隔离 | 越权读宿主机、升 `glibc` 报 `EPERM` | `getenforce && ausearch -m AVC,SECCOMP -ts recent` | `SELinux Enforcing`（AVC `> 99.9%`）；Seccomp 未知高号调用返 `ENOSYS` |
| [SEC-12 · eBPF 运行时检测](./12-ebpf-runtime-detection.md) | 检测 / 防自锁 | `kprobe` 软链绕过、误报刷屏、高 CPU | `lsmod` 查 `.ko`；`bpftool prog profile` | 第三方 `.ko = 0`；高危阻断挂 LSM-BPF；整机开销 `< 2%` CPU |
| [SEC-13 · 运维访问与审计](./13-bastion-ssh-audit.md) | 检测 / 身份 | 残留静态公钥、Agent 劫持、擦除日志 | `sshd -T \| grep -E '^(authorizedkeysfile\|trustedusercakeys)'` | 走 `ed25519-sk` 短期 SSH CA（`<= 8 h`）禁转发；审计写 `180 d` WORM |

#### 2.2.4 云原生与供应链（`SEC-14`–`SEC-17` 与 `SEC-23`，`60` 项）

| 篇目与直达链接 | 主维度 | 典型症状或隐患 | 首选只读探针（First-Check） | 核心量化判据与阈值 |
|---|---|---|---|---|
| [SEC-14 · K8s 控制面加固](./14-k8s-controlplane-security.md) | 最小权限与隔离 | `10250` 未授权、SSRF 偷云角色、明文 etcd | `kubectl auth can-i --list --as=system:anonymous` | Kubelet 禁匿名；封存 `system:masters`；etcd KMS 加密 + IMDSv2 `HopLimit=1` |
| [SEC-15 · 准入控制防死锁](./15-admission-webhook-resilience.md) | 防自锁 / 变更 | Webhook 拖死扩容、系统重建循环死锁 | `kubectl get validatingwebhookconfigurations -o yaml` | 静态规则迁原生 CEL；外置 `Fail` 必豁免 `kube-system` 与 `leases`，超时从默认 `10 s` 压至 `2–3 s` |
| [SEC-16 · 软件供应链安全](./16-supply-chain-slsa-sigstore.md) | 供应链与变更 | Action 劫持、依赖混淆、零日资产盲区 | `cosign verify --certificate-oidc-issuer ... <img@sha256>` | Action 锁 `40` 位 SHA；SLSA L3 + Sigstore 验签；禁 `:latest`，存全量 SBOM |
| [SEC-17 · WAF 与安全变更](./17-waf-bot-edge-guardrails.md) | 变更 / 防自锁 | 正则打满边缘 CPU、坏情报包崩网关 | 查 WAF 引擎类型与特征加载断路器指标 | `100%` 跑 RE2 / Hyperscan；令牌桶分级限流；特征突变 `> 20%` 自动拒收 |
| [SEC-23 · 破坏性攻击与合规韧性](./23-cyber-resilience-clean-room-compliance.md) | 防自锁 / 隔离 | 域控/KMS 失陷删备、脏快照二次感染、WORM 撞删除权 | ``aws backup list-backup-vaults --query 'BackupVaultList[?Locked==`false` \|\| !LockDate].BackupVaultName'``；`python3 calc/23.py --selftest` | Compliance WORM `>= 90–180 d`；KMS 删钥窗 `>= 30 d`；IRE 二分 RTO `<= 70.5 h`；加密擦除 + 抑制列表防复活且跨区 PII `0 B` |

#### 2.2.5 AI 安全韧性与全局索引（`SEC-18`–`SEC-22`，`60` 项）

| 篇目与直达链接 | 主维度 | 典型症状或隐患 | 首选只读探针（First-Check） | 核心量化判据与阈值 |
|---|---|---|---|---|
| [SEC-18 · 机密计算与 GPU TEE](./18-confidential-computing-gpu.md) | 最小权限 / 信任根 | 宿主转储窃取权重、调试态伪造证明 | `dmesg \| grep -iE 'tdx\|sev-snp'`；`nvidia-smi conf-compute -f` | TDX / SEV-SNP + H100 TEE；硬拒 `DEBUG != 0` Quote，绑 UKI + `dm-verity` |
| [SEC-19 · 模型供应链与防泄漏](./19-model-supply-weight-security.md) | 供应链 / 最小权限 | Pickle 反序列化 RCE、百 GiB 权重外泄 | 扫 `.pt/.pkl` 残留与 `weights_only=False` | 强制 `.safetensors` 预检首部 `8 B`；TEE 证明释放 KEK，出口限速 `<= 10 Mbps` |
| [SEC-20 · AI 网关与 Agent 安全](./20-agent-sandbox-llm-guardrails.md) | 最小权限 / 防自锁 | 间接提示词注入外传、长请求刷爆显存 | 查 `CSP img-src 'self'`、`mcp_tools.sha256` 与 TPM 配额 | 拆断危险三要素（Lethal Trifecta）；代码工具入微虚机；锁 MCP 指纹；双控 TPM 与并发槽位 |
| SEC-21 · Runbook 与案例库 | 四维统筹 / 防自锁 | 误操作二次自锁、季度演练流于形式 | 跑本章 `1.1` 节前 `60 s` 六条只读探针 | 前 `60 s` 保现场；`100%` 双轨轮换；每季实测第 6 章 `12` 项防自锁门禁 |
| [SEC-22 · 安全工程算术速查](./22-security-arithmetic.md) | 四维容量量化 | 经验估算设 TTL/超时致碰撞、过载或死锁 | `python3 tools/arith.py <subcmd> ...`；`python3 calc/23.py --selftest` | 上线前用 `22` 条算式与 `calc/23.py` 复核 Nonce、握手核数、KMS/Webhook、WORM/IRE 与 AI 槽位 |

---

## 第 3 章 · 六大高频安全与可用性症状反向定界树

本章从六个最常引发值班室混乱的线上表征切入，给出两步二分定界路径：

![六大安全与可用性异常按信号二分，两步锁定根因专章](assets/21-security-runbook-index/fig-04.svg)

### 3.1 症状 ①：TLS 握手批量断连或网关 CPU 迅速打满

禁盲目重启网关（清 Session Ticket 会把重连握手放大 `8`–`10x`），敲三行命令 `15 s` 定界：

```bash
$ echo | openssl s_client -connect <pod_ip>:8443 -servername <sn> 2>/dev/null | openssl x509 -noout -serial -dates
$ openssl x509 -in /etc/tls/tls.crt -noout -serial -dates
$ openssl s_client -connect <vip>:443 -servername <sn> -showcerts </dev/null 2>/dev/null | grep -c "BEGIN CERTIFICATE"
```

- **磁盘已续期但端口吐旧证**：Secret 已换但 Envoy SDS / Nginx 漏热重载（[SEC-04](./04-cert-rotation-outages.md)）。
- **浏览器通但 SDK 报 `unknown ca`**：链张数仅 `1`（缺中间 CA），或旧客户端死磕过期交叉根 `DST Root CA X3`（[SEC-03](./03-pki-ca-revocation.md)）。
- **网关 CPU 冲顶**：`10,000 conn/s` 配 `ECDSA P-256`（`35 us`）仅占 `0.35` 核，误退 `RSA-4096`（`1,800 us`）叠 `8x` 重连风暴（`80,000 conn/s`）即瞬吞 `144` 颗核（[SEC-02](./02-tls-mtls-handshake.md)）。

### 3.2 症状 ②：全站突发 `401` / `403` 风暴或 KMS 报限流超时

1. **同秒齐报 `401`**：轮换密钥时缺 Singleflight 与未知 `kid` 冷却窗，数千节点并发穿透 `jwks.json` 致合法令牌被拒（[SEC-06](./06-authn-oidc-token.md)）。
2. **扩容 KMS 报 `ThrottlingException`**：`kms_envelope 500000 4000 300 2` 复算得 `4,000` Pod 靠 `300 s` DEK 缓存常态仅 `13.33 QPS`（降 `37,500x`）。`2 s` 冷启动无缓存并发 `Decrypt` 则飙至 `2,000 QPS`，达本文算例假设的单密钥池 `1,500 QPS` 预算的 `133.3%`（[SEC-05](./05-kms-hsm-envelope.md)）。
3. **撤权仍可读或突发 `403`**：前者查 ReBAC `Zookie` 令牌，后者查刚改动的云 SCP 或权限边界（[SEC-08](./08-iam-rbac-policy.md)）。

### 3.3 症状 ③：Kubernetes 拒建一切 Pod 或集群扩容卡死

- **毫秒级返 `violates PodSecurity` 或验签失败**：控制面正常，按字段补 `runAsNonRoot` 或 Sigstore 签名，禁摘命名空间策略（[SEC-14](./14-k8s-controlplane-security.md)、[SEC-16](./16-supply-chain-slsa-sigstore.md)）。
- **挂满 `10 s` 报 `failed calling webhook`**：`webhook_avail 4 0.999 10 50` 得串联可用性 `99.6006%`。单个 `Fail` 钩子失联在 `50 QPS × 10 s` 下挂起 `500` 请求，按未启用 APF 时的旧式 `200` 写并发上限算达 `250.0%`，进而堵死 `Lease`。先豁免系统空间，再迁原生 CEL（[SEC-15](./15-admission-webhook-resilience.md)）。

### 3.4 症状 ④：边缘 WAF 节点 CPU 钉死 `100%` 并大面积返回 `502`

跑 `perf top -p $(pgrep -d, envoy\|nginx)`：卡在 `pcre2_match` 立退 Last-Known-Good 并改 `RE2`；伴 OOM 或正常 IP 误封则触发特征包读取侧断路器（[SEC-17](./17-waf-bot-edge-guardrails.md)）。

### 3.5 症状 ⑤：eBPF 告警日破万刷屏，或升镜像后容器报 `EPERM`

1. **基率谬误淹没真入侵** [[4]](https://doi.org/10.1145/357830.357849)：`base_rate 1e-6 0.99 0.0001 1e8` 得日均 `99.0` 真告警伴 `10,000.0` 误报，`PPV = 0.98%`。须在内核态串联入站谱系与凭据访问压低 `FPR`，`2,000,000 events/s × 350 ns` 在 `64` 核机仅占 `1.09%` CPU（`< 2%` 预算，[SEC-12](./12-ebpf-runtime-detection.md)）。
2. **升 `glibc 2.34+` 报 `EPERM`**：旧 Seccomp 对未知 `clone3` 错返 `EPERM` 阻断回退，须改返 `ENOSYS`（[SEC-11](./11-lsm-selinux-seccomp.md)）。

### 3.6 症状 ⑥：模型权重疑似外传，或单租户刷爆整池 GPU 槽位

- **异常外联回传**：防网页/文档埋入间接提示词注入诱使 Agent 外发私有库 [[28]](https://genai.owasp.org/llm-top-10/)。`weight_exfil 70 2 10 5` 得 `70B` 权重 `140.0 GB` 在 `<= 10 Mbps` 出口下全量外传需 `31.11 h`，`5 GiB` DLP 在 `71.6 min`（仅泄 `3.83%`）硬阻断（[SEC-19](./19-model-supply-weight-security.md)、[SEC-20](./20-agent-sandbox-llm-guardrails.md)）。
- **长上下文刷爆槽位**：`llm_quota 256 4096 64 2000000` 得单租户 `2,000,000 TPM`（驻留 `64.40 s`）可占 `524.1` 槽位（集群 `204.7%`），须双控 TPM 与最大并发槽位（[SEC-20](./20-agent-sandbox-llm-guardrails.md)）。

---

## 第 4 章 · 安全控制面反噬生产可用性的机理拆解

安全检查天然卡在连接建立、请求转发或系统启动的同步必经热路径上：一旦单次耗时失控，或变更跳过灰度直推全网，局部缺陷数秒内就会演变为全局死锁。

### 4.1 从 `35 us` 到 `10,000,000 us`：跨越五个数量级的阻塞放大

常态下硬件指令与内核缓存将安全校验压在微秒级；一旦缓存失效、跨网阻塞或回溯退化，开销将横跨五个数量级暴涨（横轴采用 `log10` 对数刻度，单位 `us`）：

![回溯与超时挂起会将微秒级安全开销放大五个数量级](assets/21-security-runbook-index/fig-05.svg)

1. **`ECDSA P-256` 签名（`35 us`）与 `OPA` 慢路径（`800 us`）**：单核每秒可签约 `28,571` 次 `ECDSA P-256`（`1 s / 35 us`）；若未预编译索引的深层 `OPA` 求值涨到示意值 `800 us`，每秒约 `1,250` 次即吃满整核。
2. **`TEE 64 MiB` 弹跳加密（`6027 us`）与 `OCSP` 无装订查询（`150000 us`）**：未开 TEE-IO 时按示意参数（弹跳加密 `14 GB/s`）估算，`64 MiB` 张量经 SWIOTLB 弹跳重加密需 `6.027 ms`（`6027 us`，较裸机 `1.198 ms` 慢 `5.03x`）。漏配 OCSP Stapling 则迫使客户端跨网同步阻塞 `150000 us`（`150 ms`）。
3. **`WAF PCRE 30 B` 回溯（`5368709 us`）与 `K8s` 准入超时（`10000000 us`）**：仅 `30 B` 恶意前缀下，线性 `RE2` 仅耗 `0.240 us`，而 `PCRE` 指数回溯飙至 `5368709 us`：

$$T_{\text{bt}}(n) = 2^n \cdot c_{\text{step}}, \qquad T_{\text{bt}}(30) = 2^{30} \times 5\text{ ns} \approx 5.3687\text{ s}\;(\approx 5.37\text{ s} = 5{,}368{,}709\text{ }\mu\text{s})$$

单请求独占物理核 `5.37 s`（慢 `22,369,621x`）[[8]](https://swtch.com/~rsc/regexp/regexp1.html)；外置 Webhook 超时 `10 s`（`10000000 us`）在 `50 QPS` 下囤积 `500` 个挂起请求，按未启用 APF 时的旧式 `200` 写并发上限估算即被占满 [[6]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)。

### 4.2 同步强依赖叠全网直推的自锁循环

当安全拦截层同时管辖修复它自身所需的控制通道或启动链，且采用 `100%` 全网秒级直推时，系统将丧失远程回滚能力：

![同步强依赖叠全网直推，单条坏规则即可锁死控制面](assets/21-security-runbook-index/fig-06.svg)

无论是 `failurePolicy=Fail` 的 Webhook 拦截 `kube-system` 重建（积压 `500` 请求，超过未启用 APF 时的旧式 `200` 写并发上限），还是 `Boot-start` 级 `Ring 0` 驱动在网卡就绪前越界蓝屏，都会切断远程修复通路。破局准则：空间上硬豁免引导链、系统空间与带外通道；时间上避免任何规则、证书或驱动绕过金丝雀分批灰度。

---

## 第 5 章 · 22 起安全与安全诱发可用性故障案例库（`2008`–`2024`）

按 `6` 个演进断代（`2008-2018` 至 `2024`）与五类放大机理，归档十六年间 `22` 起安全失守、勒索破坏与控制面停服案例（含基础 `18` 起 `①–⑱` 与 `SEC-23` 增补的 `4` 起勒索与控制面销毁案例 `⑲–㉒`）：

![十六年 18 起安全与控制面故障案例的六个演进断代](assets/21-security-runbook-index/fig-07.svg)

### 5.1 组一：弱密码熵源、证书过期与 PKI 吊销/信任链雪崩（案例 ①–⑤）

1. **① 【厂商公告】`2008-05` Debian OpenSSL 熵池误删致密钥坍缩至 `32,767`（`CVE-2008-0166`）** [[9]](https://security-tracker.debian.org/tracker/CVE-2008-0166)：为消 Valgrind 告警误删 `md_rand.c` 熵注入代码，随机种子仅剩 `15-bit` 非零 `PID`。两年内生成的 SSH/TLS 密钥每种位宽仅 `32,767` 种可能，数小时可离线穷举。防线：禁止私裁密码库，用内核 `getrandom()` 并在 CA 入口扫弱钥黑名单（[SEC-01](./01-crypto-primitives-pitfalls.md)）。
2. **② 【公开事故】`2018-12-06` Ericsson 核心网软件证书过期致英国 O2 等 `4G` 断网** [[10]](https://www.ericsson.com/en/press-releases/2018/12/update-on-software-issue-impacting-certain-customers)：爱立信当天声明称，多国部分客户核心网中两个特定软件版本的 SGSN-MME 出现故障，初步根因是一张软件证书过期，当天大部分客户已恢复。据媒体报道，英国 O2 约 `3,200 万`用户受影响、持续逾 `24 h`，日本 SoftBank 同日受影响。防线：清零二进制硬编码长周期证书，全量接入 ACME / `cert-manager` 自动水线（[SEC-04](./04-cert-rotation-outages.md)）。
3. **③ 【公开事故·媒体报道】`2020-02-03` Microsoft Teams 漏续期与 `2020-08-19` Spotify 疑似证书过期断流约 `1 h`** [[29]](https://www.theverge.com/2020/2/3/21120248/microsoft-teams-down-outage-certificate-issue-status) [[33]](https://web.archive.org/web/20210418021022/https://www.thousandeyes.com/blog/impacts-expired-tls-certificate)：Teams 中断近 `3 h`，微软故障通知确认原因是一张认证证书过期，但未发布复盘。Spotify 全球中断约 `1 h` 且未公布原因，ThousandEyes 从外部观测推测是 TLS 证书过期（子域 `wg.spotify.com` 证书当天换新）。防线：剩 `1/3` 寿命（`720 h`）自动续期，黑盒拨测比对端口吐出序列号与磁盘文件（[SEC-04](./04-cert-rotation-outages.md)）。
4. **④ 【公开事故·媒体报道】`2020-11-12` Apple macOS Gatekeeper 在线吊销检查拖慢应用启动** [[12]](https://web.archive.org/web/20201201111910/https://support.apple.com/en-us/HT202491)：大量 Mac 打开第三方应用时长时间无响应，外部分析把原因指向 Gatekeeper 同步查询 `ocsp.apple.com` 时服务端响应缓慢。Apple 未发布复盘或卡顿时长，随后在支持文档中承诺推出加密的 Developer ID 吊销检查协议、强服务端故障保护以及关闭选项。防线：服务端强开 OCSP Stapling（`> 99.5%`），客户端配严格软失败超时与离线增量列表（[SEC-03](./03-pki-ca-revocation.md)）。
5. **⑤ 【公开事故·媒体报道】`2021-09-30` Let's Encrypt `DST Root CA X3` 过期致旧版 OpenSSL 验链故障** [[13]](https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/)：交叉根 `DST Root X3` 到期当日，缺 `TRUSTED_FIRST` 的 OpenSSL `1.0.2` 客户端无视有效根 `ISRG Root X1`。这类旧客户端执意校验过期链并报 `certificate has expired`。防线：常态演练双根切换，清理冗余过期根并升级密码库（[SEC-03](./03-pki-ca-revocation.md)、[SEC-04](./04-cert-rotation-outages.md)）。

### 5.2 组二：安全规则与内核驱动跳过灰度反噬可用性（案例 ⑥–⑧）

6. **⑥ 【公开事故】`2019-07-02` Cloudflare 单条 WAF 正则回溯打满全球 CPU `100%` 停服 `27 min`** [[14]](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)：一项修改 XSS 检测规则的小变更数秒内直推全球，其中 `.*(?:.*=.*)` 在回溯型 PCRE 上使步数随输入长度超线性（多项式）增长。处理 HTTP/HTTPS 的 CPU 接近 `100%`、流量损失约 `80%`，`14:07 UTC` 全球关停 WAF 后 `14:09 UTC` 恢复，历时 `27 min`。防线：复盘整改计划改用 `re2` 或 Rust `regex` 这类有运行时保证的引擎，规则发布改为与软件相同的分阶段发布（[SEC-17](./17-waf-bot-edge-guardrails.md)）。
7. **⑦ 【公开事故】`2024-07-19` CrowdStrike Falcon `291` 号通道文件致全球 `850 万` 台主机启动死锁** [[15]](https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf)：`291` 号通道文件的 IPC 模板类型定义了 `21` 个输入字段，但 `Ring 0` 传感器调用内容解释器时只提供 `20` 个值，读第 `21` 项越界触发 `0x50` 蓝屏。Rapid Response Content 当时不做分批灰度，微软估计约 `850 万` 台 Windows 设备受影响 [[32]](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/)；驱动开机即崩，难以靠远程推送自愈。防线：用经 Verifier 强校验的 eBPF 替代裸驱动，动态特征走四级灰度与本地自动回退（[SEC-12](./12-ebpf-runtime-detection.md)、[SEC-17](./17-waf-bot-edge-guardrails.md)）。
8. **⑧ 【示意】Kubernetes 外置 `Fail` Webhook 拦截系统空间致冷启动死锁模式** [[6]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)：按官方动态准入文档归纳的典型模式，不对应单起公开事故。空 `namespaceSelector` 配 `failurePolicy: Fail` 下，掉电后策略引擎自身与 `CoreDNS` 重建反被失联的 Webhook 拒单，引发控制面冷启动自锁。防线：静态规则迁原生 CEL，外置钩子硬豁免 `kube-system`、`kube-node-lease` 与 `leases`（[SEC-15](./15-admission-webhook-resilience.md)）。

### 5.3 组三：软件供应链投毒、CI 机密失守与全网应急大轮换（案例 ⑨–⑬）

9. **⑨ 【公开事故】`2020-12` SolarWinds Orion `SUNBURST` 构建注入后门装进不足 `18,000` 家客户** [[16]](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)：攻击者在编译窗口动态注入后门并随官方合法代码签名分发，SolarWinds 估计实际装过带后门版本的客户少于 `18,000` 家 [[34]](https://www.sec.gov/Archives/edgar/data/1739942/000162828020017451/swi-20201214.htm)。防线：落地 SLSA Build L3+ 隔离短暂构建、可重现构建核验与硬件签名门限审批（[SEC-16](./16-supply-chain-slsa-sigstore.md)）。
10. **⑩ 【公开事故】`2021-04` Codecov Bash Uploader 遭篡改外传客户 CI 环境变量** [[17]](https://about.codecov.io/security-update/)：Docker 镜像构建流程错误让攻击者取得修改脚本的凭据，`2021-01-31` 起间断性篡改经 `curl | bash` 拉取的脚本并外传客户 CI `env`。直到 `04-01` 一位用 shasum 比对的客户才发现异常。防线：禁跑未验哈希远程脚本，Action 锁 `40` 位 SHA，CI 废除长密钥改走 `300 s` OIDC 联邦（[SEC-09](./09-secrets-vault-ha.md)、[SEC-16](./16-supply-chain-slsa-sigstore.md)）。
11. **⑪ 【公开事件·审计报告】`2021-12` Apache Log4j2 `Log4Shell`（`CVE-2021-44228`）零日与 SBOM 盲区** [[18]](https://www.cisa.gov/news-events/news/apache-log4j-vulnerability-guidance)：单行 `${jndi:ldap://...}` 触发 RCE，深埋多层 Fat JAR 的依赖令缺 SBOM 的团队难以快速盘点受影响实例。防线：构建自动归档签名 SBOM 实现分钟级检索，生产容器锁死出口白名单阻断回调（[SEC-16](./16-supply-chain-slsa-sigstore.md)）。
12. **⑫ 【公开事故】`2022-12` CircleCI 会话失守引发全平台客户机密紧急大轮换（`2023-01-04` 通知）** [[19]](https://circleci.com/blog/jan-4-2023-incident-report/)：`2022-12-16` 恶意软件盗取工程师已过 2FA 的 SSO 会话，`12-22` 导出客户环境变量、令牌与密钥，迫使全网客户紧急轮换。防线：运维强开 FIDO2 重认证，机密改短租约动态签发并常备双轨轮换脚本（[SEC-06](./06-authn-oidc-token.md)、[SEC-09](./09-secrets-vault-ha.md)）。
13. **⑬ 【公开事故】`2024-03` `xz-utils`（`CVE-2024-3094`）构建暗植后门劫持 `sshd`（`500 ms` 败露）** [[20]](https://www.openwall.com/lists/oss-security/2024/03/29/4)：发布归档包测试文件与 `m4` 宏夹带混淆载荷，借 systemd 间接链接篡改 `sshd` 验签。该后门因 `ssh` 登录占 CPU 偏高、墙钟时间从 `0.299 s` 涨到 `0.807 s`（CPU user 时间不变）而败露。防线：强对账发布包与 Git 源码树一致性，收敛动态链接面并用 eBPF 盯指令耗时（[SEC-12](./12-ebpf-runtime-detection.md)、[SEC-16](./16-supply-chain-slsa-sigstore.md)）。

### 5.4 组四：云控制面越权、签名密钥失窃、容器逃逸与 AI 集群沦陷（案例 ⑭–⑱）

14. **⑭ 【公开事故·媒体报道】`2018-02` Tesla Kubernetes 控制台无鉴权暴露致云凭据失窃挖矿** [[30]](https://www.wired.com/story/cryptojacking-tesla-amazon-cloud/)：据 RedLock 披露，Tesla 的 Kubernetes 控制台未设口令，其中一个 Pod 暴露了含遥测 S3 桶的 AWS 登录凭据。攻击者借此部署 Stratum 挖矿脚本并藏在 Cloudflare 代理后，Tesla 称影响限于内部工程测试车。防线：禁止控制面板公网裸露，关停匿名访问，静态 AK/SK 改走工作负载联邦身份（[SEC-09](./09-secrets-vault-ha.md)、[SEC-14](./14-k8s-controlplane-security.md)）。
15. **⑮ 【公开事故·媒体报道】`2019-07` Capital One WAF SSRF 穿透 EC2 IMDSv1 窃取宽泛 IAM 凭据** [[31]](https://web.mit.edu/smadnick/www/wp/2020-16.pdf)：据 FBI 起诉书与 MIT CISL 案例研究，攻击者借误配 WAF 发起 SSRF，请求 `169.254.169.254` 拿到 WAF 角色临时凭据，窃取约 `1.06 亿`人资料。Capital One 官方仅称利用了特定配置漏洞，AWS 的 IMDSv2 发布文 [[22]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/) 未提及此案。防线：全节点强制 IMDSv2 且 `HttpPutResponseHopLimit = 1`，按最小权限裁剪 IAM（[SEC-08](./08-iam-rbac-policy.md)、[SEC-14](./14-k8s-controlplane-security.md)）。
16. **⑯ 【厂商公告】`2019-02` `runc`（`CVE-2019-5736`）与 `2024-01` Leaky Vessels（`CVE-2024-21626`）容器逃逸** [[23]](https://www.openwall.com/lists/oss-security/2019/02/11/2) [[24]](https://labs.snyk.io/resources/leaky-vessels-docker-runc-container-breakout-vulnerabilities/)：分别借 `/proc/self/exe` 覆写宿主二进制与借泄露 fd 配 `WORKDIR /proc/self/fd/<n>` 逃出容器根。防线：开 UserNS、宿主 `/usr` 只读与 `SELinux Enforcing`，不可信负载入独立内核微虚机（[SEC-10](./10-linux-dac-capabilities.md)、[SEC-11](./11-lsm-selinux-seccomp.md)、[SEC-20](./20-agent-sandbox-llm-guardrails.md)）。
17. **⑰ 【公开事故】`2023-07` Microsoft `Storm-0558` 消费者签名密钥失窃与跨作用域伪造** [[25]](https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion)：攻击者获取 `2016` 年生成的 MSA 消费者签名私钥，叠加 Exchange Online 验签未隔离消费者与企业密钥作用域，离线伪造令牌入侵 `22` 家机构及逾 `500` 名个人的邮箱。Microsoft 2023-09 博文曾称私钥最可能源自崩溃转储，2023-11 向 CSRB 承认未找到含该密钥的转储，2024-03-12 才在博文中更正。防线：签名私钥锁入 FIPS 140-3 L3 HSM 不可导出槽并定期轮换，密钥页禁入 dump，验签严绑 `iss` 信任域（[SEC-05](./05-kms-hsm-envelope.md)、[SEC-06](./06-authn-oidc-token.md)）。
18. **⑱ 【公开事件·审计报告】`2024-03` Anyscale Ray `ShadowRay`（`CVE-2023-48022`）致数千台公网 Ray 服务器被攻破** [[26]](https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild)：Ray Jobs API 没有授权，Dashboard（`8265`）绑到公网后攻击者免密提交任务，窃取 Hugging Face 等令牌与生产凭据并植入挖矿程序。Oligo 称已发现数百个被攻破的集群，Anyscale 把 `CVE-2023-48022` 标为 disputed。防线：AI 控制面强制零信任 mTLS，权重经 TEE 证明解密，外部交互入受限微虚机（[SEC-07](./07-spiffe-zero-trust.md)、[SEC-19](./19-model-supply-weight-security.md)、[SEC-20](./20-agent-sandbox-llm-guardrails.md)）。

### 5.5 组五：勒索加密、破坏性擦除与单云控制面误删（`SEC-23` 增补案例 ⑲–㉒）

19. **⑲ 【公开事故·媒体报道】`2017-06` Maersk NotPetya 破坏性擦除致 `150` 台同步域控全灭** [[35]](https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/)：恶意软件经 M.E.Doc 更新在扁平全球网络横扫，多主实时互备的全球 `150` 台域控同步覆灭且无离线备份；仅靠加纳办公室一台因停电离线的域控硬盘经尼日利亚机场转运伦敦希思罗机场保住火种，被迫重建约 `4,000` 台服务器与 `45,000` 台 PC，核心设施耗时 `10 d`、估损 `2.5–3.0 亿美元`。防线：同步多活不是离线防破坏备份，核心目录须入独立组织 Compliance WORM 保险库并演练 Tier-0 AD 森林冷启动（[SEC-23](./23-cyber-resilience-clean-room-compliance.md)）。
20. **⑳ 【公开事故】`2019-03` Norsk Hydro LockerGoga 三个月潜伏与拒付赎金洁净重建** [[36]](https://www.hydro.com/en/global/media/on-the-agenda/cyber-attack/)：攻击者约三个月前潜入并夺取 AD 管理权借域控全网推送加密程序；Hydro 拒付赎金、果断隔离 IT 与工厂 OT 网络并 `24×7` 逐台清洗重建，官方估算总财务成本约 `8 亿挪威克朗`（`800 MNOK`）。防线：核心资产 WORM 留存须拉至 `180 d` 覆盖长潜伏，并在无公网 IRE 用二分法定位干净快照（[SEC-23](./23-cyber-resilience-clean-room-compliance.md)）。
21. **㉑ 【公开事故·媒体报道】`2023-09` MGM Resorts 网络攻击主动关停止血与约 `1 亿美元`损失** [[37]](https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm)：MGM 于 `2023-09-12` 发布公开声明披露遭遇网络安全事件并主动关停部分美国系统以阻断支付卡信息失窃，造成预订与房卡中断，SEC Form 8-K 披露对 `2023 Q3` 调整后物业 EBITDAR 造成约 `1 亿美元`负面影响。防线：独立恢复组织与 M-of-N 审批账号须彻底剥离常规帮助台重置流程，配离线硬件 FIDO2 破窗（[SEC-06](./06-authn-oidc-token.md)、[SEC-23](./23-cyber-resilience-clean-room-compliance.md)）。
22. **㉒ 【厂商公告】`2024-05` UniSuper Google Cloud GCVE 私有云误删与跨商备份救回** [[38]](https://www.unisuper.com.au/about-us/media-centre/2024/a-joint-statement-from-unisuper-and-google-cloud) [[39]](https://cloud.google.com/blog/products/infrastructure/details-of-google-cloud-gcve-incident)：内部部署工具留空参数触发默认 `1 年` 到期无预警自动删除，同一控制面下双地理区域冗余被同时清空，最终凭借未受影响的同区 GCS 备份与另一家独立服务商的异地备份救回超 `620,000` 名会员数据。防线：同控制面/同订阅双地域仍属单个故障域，黄金备份须跨账号、跨组织或跨服务商逻辑气隙隔离（[SEC-23](./23-cyber-resilience-clean-room-compliance.md)）。

### 5.6 四象限防御归纳：按「爆炸半径 × 恢复难度」部署隔离控制

将基础 `18` 起故障案例投射至四象限（左上 `4 起`、右上 `5 起`、左下 `5 起`、右下 `4 起`）；`SEC-23` 增补的 `4` 起勒索与控制面销毁案例中，Maersk（⑲）、Norsk Hydro（⑳）与 UniSuper（㉒）均兼具全网级爆炸半径与信任根/控制面重建难度（归入右上），MGM（㉑）归入左上深层身份与业务止血象限：

![按爆炸半径与恢复难度四象限归档 18 起安全故障案例](assets/21-security-runbook-index/fig-08.svg)

- **右上（全局自锁、供应链污染与域控/控制面毁灭，基础 `5 起` ① ⑦ ⑨ ⑪ ⑬ + 增补 `3 起` ⑲ ⑳ ㉒）**：涉及弱熵源（① `32,767` 弱钥）、构建投毒（⑨ ⑪ ⑬，如 `xz` 登录慢约 `0.5 s`）、启动级驱动（⑦ `850 万` 台）与域控/控制面覆灭（⑲ ⑳ ㉒），靠 SLSA L3 + 全量 SBOM + eBPF 替裸驱动 + 独立组织 `180 d` Compliance WORM + IRE 二分洁净重建截断。
- **右下（全网同步过期与规则打满，`4 起`：② ③ ④ ⑥）**：证书到期（② `3,200 万` 用户、③ 约 `1 h`）、吊销阻塞（④ 应用启动卡顿）与正则回溯（⑥ `27 min`），靠 `1/3` 自动续期 + OCSP Stapling + RE2 线性引擎收敛。
- **左上（深层凭据与集群沦陷，基础 `4 起` ⑧ ⑮ ⑰ ⑱ + 增补 `1 起` ㉑）**：越界触及控制面与身份要害（⑮ IMDSv1、⑰ `Storm-0558`、⑧ 准入自锁、⑱ ShadowRay、㉑ MGM 主动关停），靠 HSM 防导出 + IMDSv2 锁跳数 + 独立恢复组织 FIDO2 破窗 + 系统空间豁免兜底。
- **左下（单边界失守与逃逸，`5 起`：⑤ ⑩ ⑫ ⑭ ⑯）**：靠禁匿名面板（⑭）+ OIDC 无静态机密 CI（⑩ ⑫）+ 双根演练（⑤）+ 微虚机隔离（⑯）封住单点。

---

## 第 6 章 · Runbook：季度安全与韧性红蓝演练及防自锁总门禁清单

按五步韧性演练流程每季度将 `22` 起故障案例转化为实战演练，持续检验全书 `276` 项门禁，覆盖 `SEC-01`–`SEC-20` `240` 项、`SEC-23` `12` 项、本卷 `12` 项与 `SEC-22` `12` 项：

![把安全故障案例沉淀为季度防自锁演练的五步韧性闭环](assets/21-security-runbook-index/fig-09.svg)

- [ ] **1. 前 `60 秒` 只读探针与内存取证隔离实测**：抽检 `1.1` 节 `6` 条探针与 `nft` 封出口脚本。判据：`60 s` 内返回四维水位，`< 10 s` 封死单 Pod 外联并完整保留 `/proc` 与内存现场（见 `SEC-12/13`）。
- [ ] **2. 全网证书续期余量与端口序列号黑盒对账**：扫描 VIP 与网格证书链（`>= 2` 张）及 Stapling。判据：剩 `< 1/3` 寿命（`< 720 h`）数 `= 0`，端口与磁盘序列号 `100%` 一致，装订命中率 `> 99.5%`（见 `SEC-03/04`）。
- [ ] **3. 双信任根（CA）与双签名钥（JWKS）无损轮换演练**：每季实测中间 CA 切换与 OIDC `kid` 轮换。判据：切换期握手错误与 `401` 波动 `< 0.001%`，零 JWKS 穿透毛刺（见 `SEC-03/06/07`）。
- [ ] **4. HSM / KMS 冷启限流缓冲与防循环依赖核查**：校验 FIPS 140-3 L3 等级、DEK 缓存与 Vault 解封拓扑。判据：模拟全量冷启 KMS 峰值 `< 80%` 配额，密钥服务无自引用启动死锁（见 `SEC-05/09`）。
- [ ] **5. 代码仓、CI 与云环境静态长密钥清零巡检**：跑 `trufflehog --only-verified` 并审 IAM 与 `authorized_keys`。判据：存活静态 AK/SK、长效 SA Secret 与静态 SSH 公钥 `= 0`，全走 `300 s–3,600 s` 短期凭据（见 `SEC-09/13/14`）。
- [ ] **6. 容器最小特权、LSM 强制态与 `.ko` 清零审计**：扫运行态 `/proc/<pid>/status`、`getenforce` 与 `lsmod`。判据：`UID >= 1000`、`CapEff = 0`、`NoNewPrivs = 1`；`SELinux Enforcing`（AVC `> 99.9%`），第三方安全 `.ko = 0`，eBPF `< 2%` CPU（见 `SEC-10/11/12`）。
- [ ] **7. K8s 准入 Webhook 冷启动防死锁混沌演练**：演练集群将外置 Webhook 副本缩至 `0` 后重启 `CoreDNS` 与策略组件。判据：`kube-system` 与 `leases` `100%` 正常恢复，挂起请求 `< 200`；静态规则已迁原生 CEL（见 `SEC-15`）。
- [ ] **8. 云元数据 SSRF 封堵与 IAM 提权链验证**：抽检全节点 IMDS 与 IAM Access Analyzer。判据：`100%` 强制 `IMDSv2`（`HopLimit=1`），容器直连 `169.254.169.254` `100%` 拒单，零 `PassRole` 提权环（见 `SEC-08/14`）。
- [ ] **9. 软件与模型供应链验签及 `15 min` SBOM 定界演练**：抽检线上镜像与模型格式并模拟零日检索。判据：未签名镜像与 `.pkl`/`.pt` 拦截率 `100%`（全走 `.safetensors`），`< 15 min` 导出全网受影响工作负载（见 `SEC-16/19`）。
- [ ] **10. 边缘 WAF 线性引擎与坏特征断路器压测**：投喂畸形键值对与膨胀 `50%` 特征包。判据：`100%` 跑 `RE2 / Hyperscan` 单次 `< 100 us`，异常特征包 `100%` 被读取侧断路器拒收并保旧版配置（见 `SEC-17`）。
- [ ] **11. AI 机密计算证明、微虚机出口与双维配额压测**：注入 `DEBUG=1` Quote、外链图片注入与长上下文洪峰。判据：调试态 Quote `100%` 拒发密钥；Agent 微虚机出口 `<= 10 Mbps`、`CSP img-src 'self'` 生效；TPM 与槽位双限额零穿透（见 `SEC-18/19/20`）。
- [ ] **12. 安全变更四级灰度与 `180 d` WORM 防擦除核验**：审计季度规则/探针变更单，并用最高权限试删归档日志与核验逻辑气隙保险库 Vault Lock。判据：`100%` 经金丝雀分批推进带自动回退；WORM 桶删除请求 `100%` 被底层 Object Lock Compliance 拦截（留存 `>= 180 d`，KMS 删钥窗 `>= 30 d`，见 `SEC-12/13/17/23`）。

## 延伸阅读

- 📎 [SEC-00｜索引｜SRE-Security：地图、篇目与阅读路径](./README.md)：回到全书五阶段架构地图与岗位阅读路线。
- 📎 [SEC-22｜索引｜安全工程算术速查：七组公式、适用条件与复算脚本](./22-security-arithmetic.md)：用 `tools/arith.py` 复算 Nonce 余量、握手核数、OCSP/KMS/Vault QPS、贝叶斯 `PPV`、Webhook 饱和度与 AI 槽位配额。
- 📎 兄弟卷 [`SRE-System` SYS-21](https://zyaochen.github.io/sre-system/21-system-runbook-index/)、[`SRE-Network` NET-21](https://zyaochen.github.io/sre-network/21-runbook-outage-index/) 与 [`SRE-RunBook`](https://zyaochen.github.io/sre-runbook/)：分别衔接单机内核/GPU 排障、L3/L4 网络与 BGP 事故以及跨团队事故指挥方法论。

## 参考文献

[1] Morris Dworkin (NIST). SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC (2007) [https://doi.org/10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D)

[2] Josh Aas et al. Let's Encrypt: An Automated Certificate Authority to Encrypt the Entire Web (ACM CCS, 2019) [https://doi.org/10.1145/3319535.3363192](https://doi.org/10.1145/3319535.3363192)

[3] SPIFFE Project (CNCF). SPIFFE Overview (2024) [https://spiffe.io/docs/latest/spiffe-about/overview/](https://spiffe.io/docs/latest/spiffe-about/overview/)

[4] Stefan Axelsson. The Base-Rate Fallacy and the Difficulty of Intrusion Detection (ACM TISSEC, 2000) [https://doi.org/10.1145/357830.357849](https://doi.org/10.1145/357830.357849)

[5] Linux Kernel Documentation. LSM BPF Programs (2024) [https://docs.kernel.org/bpf/prog_lsm.html](https://docs.kernel.org/bpf/prog_lsm.html)

[6] Kubernetes Documentation. Dynamic Admission Control (2024) [https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)

[7] OpenSSF SLSA Community. Supply-chain Levels for Software Artifacts (SLSA) v1.0 Specification (2023) [https://slsa.dev/spec/v1.0/](https://slsa.dev/spec/v1.0/)

[8] Russ Cox. Regular Expression Matching Can Be Simple And Fast (2007) [https://swtch.com/~rsc/regexp/regexp1.html](https://swtch.com/~rsc/regexp/regexp1.html)

[9] Debian Security Tracker. `CVE-2008-0166` (DSA-1571-1): Predictable Random Number Generator in Debian OpenSSL (2008) [https://security-tracker.debian.org/tracker/CVE-2008-0166](https://security-tracker.debian.org/tracker/CVE-2008-0166)

[10] Ericsson. Update on Software Issue Impacting Certain Customers (Press release, 2018-12-06) [https://www.ericsson.com/en/press-releases/2018/12/update-on-software-issue-impacting-certain-customers](https://www.ericsson.com/en/press-releases/2018/12/update-on-software-issue-impacting-certain-customers)

[11] IETF RFC 8555. Automatic Certificate Management Environment (ACME) (2019) [https://datatracker.ietf.org/doc/html/rfc8555](https://datatracker.ietf.org/doc/html/rfc8555)

[12] Apple Inc. Safely Open Apps on Your Mac (HT202491, 2020-11-30 version, Wayback archive) (2020) [https://web.archive.org/web/20201201111910/https://support.apple.com/en-us/HT202491](https://web.archive.org/web/20201201111910/https://support.apple.com/en-us/HT202491)

[13] Let's Encrypt. DST Root CA X3 Expiration (September 2021) (Documentation, 2021; last updated 2024-02-05) [https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/](https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/)

[14] John Graham-Cumming. Details of the Cloudflare Outage on July 2, 2019 (WAF Regular Expression CPU Exhaustion) (2019) [https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)

[15] CrowdStrike Inc. External Technical Root Cause Analysis — Channel File 291 Incident (2024) [https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf](https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf)

[16] Mandiant (FireEye). Highly Evasive Attacker Leverages SolarWinds Supply Chain to Compromise Multiple Global Victims With SUNBURST Backdoor (2020) [https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)

[17] Codecov. Bash Uploader Security Update (2021-04-15, updated 2021-04-29) [https://about.codecov.io/security-update/](https://about.codecov.io/security-update/)

[18] CISA. Apache Log4j Vulnerability Guidance (`CVE-2021-44228` Log4Shell) (2021) [https://www.cisa.gov/news-events/news/apache-log4j-vulnerability-guidance](https://www.cisa.gov/news-events/news/apache-log4j-vulnerability-guidance)

[19] CircleCI. CircleCI Incident Report for January 4, 2023 Security Incident (2023) [https://circleci.com/blog/jan-4-2023-incident-report/](https://circleci.com/blog/jan-4-2023-incident-report/)

[20] Andres Freund. backdoor in upstream xz/liblzma leading to ssh server compromise (`CVE-2024-3094`, Openwall oss-security, 2024) [https://www.openwall.com/lists/oss-security/2024/03/29/4](https://www.openwall.com/lists/oss-security/2024/03/29/4)

[21] Kubernetes SIG-Auth. Controlling Access to the Kubernetes API (2024) [https://kubernetes.io/docs/concepts/security/controlling-access/](https://kubernetes.io/docs/concepts/security/controlling-access/)

[22] Colm MacCárthaigh (AWS Security Blog). Add Defense in Depth Against Open Firewalls, Reverse Proxies, and SSRF Vulnerabilities with Enhancements to the EC2 Instance Metadata Service (2019-11-19) [https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)

[23] Aleksa Sarai (oss-security). `CVE-2019-5736`: runc container breakout (all versions) (2019-02-11; discovered by Adam Iwaniuk & Borys Popławski) [https://www.openwall.com/lists/oss-security/2019/02/11/2](https://www.openwall.com/lists/oss-security/2019/02/11/2)

[24] Rory McNamara (Snyk Security Labs). Leaky Vessels: `CVE-2024-21626` runc Container Breakout Vulnerabilities (2024) [https://labs.snyk.io/resources/leaky-vessels-docker-runc-container-breakout-vulnerabilities/](https://labs.snyk.io/resources/leaky-vessels-docker-runc-container-breakout-vulnerabilities/)

[25] Cyber Safety Review Board (CISA CSRB). Review of the Summer 2023 Microsoft Exchange Online Intrusion (`Storm-0558`, Apr 2024) [https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion](https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion)

[26] Oligo Security Research. ShadowRay: First Known Attack Campaign Targeting AI Workloads Exploited In The Wild (2024-03-26) [https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild](https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild)

[27] NVIDIA Corporation (Rob Nertney). Confidential Compute on NVIDIA Hopper H100 (Whitepaper WP-11459-001, 2023) [https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf](https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf)

[28] OWASP Foundation. OWASP Top 10 for Large Language Model Applications v2025 (2024) [https://genai.owasp.org/llm-top-10/](https://genai.owasp.org/llm-top-10/)

[29] Tom Warren (The Verge). Microsoft Teams Goes Down After Microsoft Forgot to Renew a Certificate (Feb 2020) [https://www.theverge.com/2020/2/3/21120248/microsoft-teams-down-outage-certificate-issue-status](https://www.theverge.com/2020/2/3/21120248/microsoft-teams-down-outage-certificate-issue-status)

[30] Lily Hay Newman (Wired). Hackers Hijacked Tesla's Cloud to Mine Cryptocurrency (reporting RedLock disclosure, 2018-02-20) [https://www.wired.com/story/cryptojacking-tesla-amazon-cloud/](https://www.wired.com/story/cryptojacking-tesla-amazon-cloud/)

[31] Nelson Novaes Neto, Stuart Madnick, Anchises Moraes G. de Paula, Natasha Malara Borges (MIT CISL). A Case Study of the Capital One Data Breach (Revised), Working Paper CISL# 2020-16 (2020) [https://web.mit.edu/smadnick/www/wp/2020-16.pdf](https://web.mit.edu/smadnick/www/wp/2020-16.pdf)

[32] David Weston (Microsoft). Helping Our Customers Through the CrowdStrike Outage (2024-07-20) [https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/)

[33] ThousandEyes. Impacts of an Expired TLS Certificate (2020-08-19, Wayback archive) [https://web.archive.org/web/20210418021022/https://www.thousandeyes.com/blog/impacts-expired-tls-certificate](https://web.archive.org/web/20210418021022/https://www.thousandeyes.com/blog/impacts-expired-tls-certificate)

[34] SolarWinds Corporation. Form 8-K Current Report (2020-12-14) [https://www.sec.gov/Archives/edgar/data/1739942/000162828020017451/swi-20201214.htm](https://www.sec.gov/Archives/edgar/data/1739942/000162828020017451/swi-20201214.htm)

[35] Andy Greenberg. The Untold Story of NotPetya, the Most Devastating Cyberattack in History (WIRED, 2018-08-22) [https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/](https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/)

[36] Norsk Hydro ASA. Cyber-attack on Hydro (Official Incident Summary, updated 2024-05-15) [https://www.hydro.com/en/global/media/on-the-agenda/cyber-attack/](https://www.hydro.com/en/global/media/on-the-agenda/cyber-attack/)

[37] MGM Resorts International. Form 8-K Current Report (SEC EDGAR, 2023-10-05) [https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm](https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm)

[38] UniSuper & Google Cloud. A joint statement from UniSuper and Google Cloud (2024-05-08) [https://www.unisuper.com.au/about-us/media-centre/2024/a-joint-statement-from-unisuper-and-google-cloud](https://www.unisuper.com.au/about-us/media-centre/2024/a-joint-statement-from-unisuper-and-google-cloud)

[39] Google Cloud Blog. Details of Google Cloud GCVE incident (2024-05-24) [https://cloud.google.com/blog/products/infrastructure/details-of-google-cloud-gcve-incident](https://cloud.google.com/blog/products/infrastructure/details-of-google-cloud-gcve-incident)

---

上一篇：[SEC-23｜云原生与供应链｜破坏性攻击与合规韧性：勒索不可变保险库、洁净室恢复与数据主权治理](./23-cyber-resilience-clean-room-compliance.md) · [目录](./README.md) · 下一篇：[SEC-22｜索引｜安全工程算术速查：七组公式、适用条件与复算脚本](./22-security-arithmetic.md)
