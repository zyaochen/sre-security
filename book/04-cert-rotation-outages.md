# SEC-04｜密码与证书｜全自动证书生命周期：ACME/cert-manager 续期水线、双证书平滑轮换、时钟偏置与过期事故复盘

> 🎯 **这篇文档解决什么问题**：把 TLS 与内部 PKI 证书从「靠工单和日历提醒续签、到期当天全站断流」的脆弱人工模式，改造成端到端零停机的自动化控制环。全文拆解 CA/Browser Forum 将公信证书寿命从 `825` 天一路压到 `47` 天的底层动因，给出 ACME（RFC 8555 / RFC 8737 / RFC 9773 ARI）三种挑战的选型边界与 CNAME 最小权限委派架构，推导 `cert-manager` 三分之二寿命续期水线、重试逃生窗口与 Let's Encrypt 限流自锁的定量算术，穿透 Kubernetes Secret「磁盘已续期、进程内存仍握旧证」的静默陷阱、双根信任包（`Old Root + New Root`）重叠轮换时序以及 `notBefore` 时钟偏置引发的「尚未生效」拒连故障，并逐一复盘 Equifax、Ericsson/O2、Microsoft Teams、Spotify 与 SpaceX Starlink 五起公开证书事故的工程断链点。
>
> 使用方式：正在搭建公网网关或集群 `cert-manager` 续期体系的读者，直接看第 2 章与第 3 章；准备做根/中间 CA 无损迁移或治理时钟偏置拒连的读者，跳读第 4 章；遇到线上 `CERT_HAS_EXPIRED` 或 `CERT_NOT_YET_VALID` 紧急告警时，直接翻第 5 章五分钟分流树与第 6 章 12 条量化 Runbook。文中公开规范与事故数据核对于 2026 年 12 月。

## 导读 · 先给结论

证书过期是生产网年年重演的 P0 故障成因：密码学原语固若金汤，单个 X.509 字段 `notAfter` 越界 `1 s`，就能瞬间切断数千万终端的 TLS 握手。把根因归结为「值班漏看告警邮件」并试图拉长有效期，只会让故障更严重——轮换越低频，链路腐化越隐蔽；唯一可靠的工程解，是把续期、落盘、进程内存热加载与黑盒探针做成高频自愈闭环。

全篇四条核心结论如下：

1. **短周期证书已成硬约束，手工续签在数学上必败**：CA/Browser Forum Ballot SC-081v3 锁定了公信叶证书缩减时间表——`2026-03` 降至 `200` 天（`4,800 h`），`2027-03` 降至 `100` 天（`2,400 h`），`2029-03` 收紧至 `47` 天（`1,128 h`），域名控制权验证（DCV）复用期压至 `10` 天；Let's Encrypt 更推出了免除 OCSP/CRL 的 `160 h` 短期证。在 `47` 天周期与 `2/3` 寿命续期规则下，单证每年约轮换 `12` 次，靠工单与日历提醒必出断流事故。
2. **续期水线须预留 `1/3` 寿命对齐重试预算，防范崩溃循环触发 CA 限流**：经 `tools/arith.py cert_window` 复算，`90` 天（`2,160 h`）证在第 `1,440.0 h` 续期、扣除 `5 min` 偏置后有 `719.92 h` 余量（容忍 `119` 次 `6 h` 重试）；`47` 天（`1,128 h`）证降至 `375.92 h`（`62` 次重试），`160 h` 短期证仅剩 `53.25 h`（`8` 次重试）。若无状态容器崩溃重启并反复向 Let's Encrypt 申请同域名证书，触发「每 `168 h`（`7` 天）同域名集限签 `5` 张」配额后将直接自锁。
3. **「Secret 已更新」不等于「端口已生效」，盘新内存旧是头号静默杀手**：Kubernetes 更新 `Secret` 后，kubelet 在最长约「同步周期 + 缓存传播延迟」内原子切换 `..data` 符号链接，但不会通知进程重读内存。`subPath` 单文件挂载连磁盘 inode 都不更新；缺 `SIGHUP` 的 Nginx 与启动时一次性读入堆内存 `SSLContext` 的 Java/Go 服务，都会握着旧证直奔 `notAfter`。免重启正道是 Envoy SDS（Secret Discovery Service）或回调函数原子换指针。
4. **CA 换根与秒级热推须守住时间边界：先推双根包，再回拨 `5 min` 签发**：CA 轮换需按「推 `Old + New` 双根并 `100%` 覆盖 -> 切 `New CA` 签发 -> 等存量旧叶证（如 `30` 天 TTL）自然排空 -> 摘除 `Old Root`」四步走。同时 CA 应将 `notBefore` 回拨 `-5 min`（`-300 s`），配合节点 `chrony` 将时钟偏移压在 `< 50 ms`，防止新证 `2 s` 热推上线时撞上慢钟客户端报 `CERT_NOT_YET_VALID`。

围绕「锚信任根与身份」与「保检测响应与防自锁」两个维度，下文顺着签发、续期、热载与换根全链路逐层展开。

---

## 第 1 章 · 从 825 天到 47 天：为什么长周期手工证书必然引发全局断流

一年只换一次的证书，线上危险度远高于每天自动轮换上百次的短期证。当证书有效期长达 `1`–`2` 年时，最初配置网关、拼接证书链与申请 DNS 权限的工程师往往早已转岗，私钥散落在跳板机目录或手工创建的 `Secret` 中，连网关加载的是单张 `cert.pem` 还是完整 `fullchain.pem` 都无人敢动。等到 `notAfter` 归零告警响起时仓促重签，极易漏配中间证、贴错私钥或漏刷边缘节点。

### 1.1 公信证书寿命的十年压缩史与密码学敏捷性

强行压短证书寿命，是用密码学自然时间窗弥补在线吊销的固有缺陷。我们在 [SEC-03](./03-pki-ca-revocation.md) 算过：全量 CRL 动辄数十 `MiB`，在线查 OCSP 又受困于「硬失败可用性雪崩、软失败被绕过」的悖论。当叶证书本身仅存活几天甚至百余小时，即便私钥意外外泄且完全不查吊销，攻击窗口也被硬封死在极窄周期内，这与 [SEC-07](./07-spiffe-zero-trust.md) SPIFFE SVID 的短周期工作负载身份思想同源。

过去十年，CA/Browser Forum 连续三次砍掉公信 TLS 订阅者证书的最长有效期：

- **2018 年 3 月（Ballot 193）**：从 `39` 个月缩至 `825` 天 [[1]](https://cabforum.org/2017/03/17/ballot-193-825-day-certificate-lifetimes/)，当时企业仍依赖电子表格人工年审。
- **2020 年 9 月（Ballot SC31）**：腰斩至 `398` 天（`9,552 h`）[[2]](https://cabforum.org/2020/07/16/ballot-sc031-browser-alignment/)，跨年证终结，超期新证在浏览器握手时直接报 `ERR_CERT_VALIDITY_TOO_LONG`。
- **2025 年 4 月通过的阶梯终局（Ballot SC-081v3）**：确立分三步迈向 `47` 天证书的强制时间表 [[3]](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)：
  1. **`2026-03`（2026 年 3 月 15 日）**：最长寿命降至 `200` 天（`4,800 h`）；
  2. **`2027-03`（2027 年 3 月 15 日）**：减半至 `100` 天（`2,400 h`），逼近 Let's Encrypt 的 `90` 天（`2,160 h`）基线；
  3. **`2029-03`（2029 年 3 月 15 日）**：终局锁在 `47` 天（`1,128 h`），域名控制权验证（DCV）复用期同步缩至 `10` 天 [[3]](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)。
- **免吊销短期证演进（`160 h`）**：Let's Encrypt 在 2025 年关停传统 OCSP [[4]](https://letsencrypt.org/2024/12/05/ending-ocsp)，并于 2026 年 1 月正式开放 `160 h`（约 `6.67` 天）短期证书 [[24]](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability)；这类证书不带 OCSP 与 CRL URL [[23]](https://letsencrypt.org/2025/01/16/6-day-and-ip-certs)，靠短寿命替代吊销查询。

![公信证书寿命从 825 天缩至 47 天倒逼自动续期](assets/04-cert-rotation-outages/fig-01.svg)

高频轮换还赋予系统真正的密码学敏捷性（Crypto-Agility）：无论是应对 CA 合规瑕疵触发的 `24 h`–`120 h` 批量重签，还是按 [SEC-01](./01-crypto-primitives-pitfalls.md) 从 RSA-2048 升级到 ECDSA P-256 与后量子混合签名，全自动管道只需改一行 Issuer 模板即可在一个周期内无感换完。

### 1.2 手工轮换的失效率算术：为什么 `47` 天周期不留侥幸空间

在 `47` 天（`1,128 h`）上限下，按 `2/3` 寿命（第 `31.3` 天、`752.0 h`）触发续期，单证每年需完成 $`365 / (47 \times 2/3) \approx 11.65`$ 次、即约 `12` 次轮换；叠加 DCV 复用期缩至 `10` 天 [[3]](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)，每次续签都需重新执行实时域名挑战。若某中型生产网维护 $`M = 150`$ 张网关证书，全年将产生 $`150 \times 12 = 1,800`$ 次五步变更单。即便单次人工操作失误率低至 $`p_{\text{err}} = 0.2\%`$，全年至少出一次生产事故的概率仍高达：

$$P_{\text{outage}} = 1 - (1 - p_{\text{err}})^{1800} = 1 - (1 - 0.002)^{1800} \approx 97.28\%$$

`97.28%` 的年度故障率证明：继续保留人类介入的续签环节极易引发断流，唯一出路是把验证、签发、落盘与热加载全部收拢进协议控制环。

---

## 第 2 章 · ACME 协议与 cert-manager 续期水线：挑战选型、三分之二算术与限流自锁

IETF 在 RFC 8555 中标准化的 ACME（Automatic Certificate Management Environment） 协议 [[5]](https://datatracker.ietf.org/doc/html/rfc8555)，把原本需要人工提交工单、邮件确认与网页下载 CSR 的证书签发流程，变成了一套基于 HTTPS + JWS（JSON Web Signature）签名的状态机 API。客户端首先用账户密钥对（Account Key）向 CA 注册账户，随后提交包含目标域名列表（Identifiers）的 `newOrder` 请求；CA 为每个域名返回一组待完成的授权挑战（Authorizations / Challenges）；客户端部署好挑战应答后通知 CA 校验，全部通过后生成全新的证书密钥对并向 `finalize` 端点提交 PKCS#10 CSR，最终拉取签发好的完整证书链 `fullchain.pem`。

在协议落地的每一个环节，网络拓扑隔离、DNS 写权限爆炸半径、续期提前量算术以及异常退避限流，都藏着足以绊倒生产集群的工程细节。

### 2.1 三种 ACME 挑战（HTTP-01 / DNS-01 / TLS-ALPN-01）与 CNAME 最小权限委派

ACME 验证申请者确实控制目标域名的核心凭证叫做 Key Authorization，它由 CA 下发的随机 `token` 与客户端账户公钥指纹（JWK Thumbprint，SHA-256 Base64url 编码）拼接而成：`keyAuthz = token || "." || base64url(Thumbprint(accountKey))` [[5]](https://datatracker.ietf.org/doc/html/rfc8555)。根据证明通道的不同，RFC 8555 与扩展标准 RFC 8737 [[6]](https://datatracker.ietf.org/doc/html/rfc8737) 定义了三种挑战机制，它们在防火墙暴露面、通配符支持与凭据权限边界上截然不同：

![ACME 三种挑战按网络暴露面与通配符需求分工选型](assets/04-cert-rotation-outages/fig-02.svg)

1. **HTTP-01 挑战（RFC 8555 §8.3）**：要求在目标域名明文 TCP `80` 端口 `/.well-known/acme-challenge/<token>` 路径返回 `keyAuthz` [[5]](https://datatracker.ietf.org/doc/html/rfc8555)。无需触碰 DNS 权限，但不支持签发 `*.example.com` 通配符；且在封禁 `80` 端口的高安全边界或独立部署的 Anycast 多活集群中（CA 多地域回源命中未同步节点返回 `404`）极易失败。
2. **TLS-ALPN-01 挑战（RFC 8737）**：专为禁 `80` 端口、仅开 TCP `443` 端口的边缘网关设计 [[6]](https://datatracker.ietf.org/doc/html/rfc8737)。CA 握手时携带 `acme-tls/1` ALPN 标识，L7 代理在内存中动态返回含 `id-pe-acmeIdentifier`（`SHA-256(keyAuthz)`）扩展的自签验证证。同样不支持 `*.example.com` 通配符与无公网入站的私网服务。
3. **DNS-01 挑战与 CNAME 最小权限委派（RFC 8555 §8.4）**：在 `_acme-challenge.<domain>` 写入 `base64url(SHA-256(keyAuthz))` 的 TXT 记录，经 UDP/TCP `53` 权威解析验证 [[5]](https://datatracker.ietf.org/doc/html/rfc8555)，同时支持 `*.example.com` 通配符与零公网暴露的隔离网集群。

裸用 DNS-01 最大的「最小权限与隔离」隐患，是把主域 `example.com` 的根 Zone 读写 Token 直接挂进业务集群——一旦集群失守，攻击者即可篡改根域 `A`/`MX`/`NS` 记录劫持全站流量。标准解法是 DNS-01 CNAME 挑战委派 [[8]](https://www.eff.org/deeplinks/2018/02/technical-deep-dive-securing-automation-acme-dns-challenge-validation)：在受控主域 Zone 中一次性静态配置只读 CNAME，将验证记录指向独立的低权限专用验证域：

```dns
; 在高安全主域 example.com Zone 中静态配置一次（业务集群零写权限）
_acme-challenge.api.example.com.  3600  IN  CNAME  api-cluster-01.acme-auth.example-validation.net.
```

随后仅为 `cert-manager` 下发限死在 `acme-auth.example-validation.net` 子区改 `TXT` 的最小 IAM 凭据，并配置 `cnameStrategy: Follow` [[25]](https://cert-manager.io/docs/configuration/acme/dns01/)。同时，为防御单点 BGP 路由劫持骗签 [[9]](https://www.usenix.org/conference/usenixsecurity18/presentation/birge-lee)，现代公信 CA 强制执行多视角域名验证（Multi-Perspective Validation），并发从全球多 ASN 查询权威 NS；`cert-manager` 也会先做本地传播自检，确认各权威节点返回一致的 `Key Authorization` 摘要后再触发 `POST challenge`。

### 2.2 ARI（RFC 9773）动态续期协同与 `cert-manager` 状态机

静态水线有两个固有短板：一是整点 `cron` 会让百万客户端同时把公信 CA 的签名 HSM 打出尖峰；二是 CA 遭遇编码合规瑕疵需在 `24 h`–`120 h` 内紧急吊销重签时，缺乏协议级唤醒通道。2025 年发布的 IETF RFC 9773（ACME Renewal Information，ARI） 补齐了这一环 [[7]](https://datatracker.ietf.org/doc/html/rfc9773)：客户端将当前证书授权密钥标识符（AKI）与序列号拼为 `certID = base64url(AKI) || "." || base64url(Serial)`，定期轮询 `GET /ari/renewalInfo/<certID>` 获取服务端建议窗口：

```json
{
  "suggestedWindow": {
    "start": "2026-12-18T03:12:00Z",
    "end": "2026-12-20T03:12:00Z"
  },
  "explanationURL": "https://ca.example.org/ari-load-smoothing"
}
```

客户端在 `[start, end]` 内随机挑时间点发起 `POST newOrder` 并附带 `"replaces": "<certID>"` [[7]](https://datatracker.ietf.org/doc/html/rfc9773)。遇到应急重签事件，CA 只需后台前移 `suggestedWindow` 即可唤醒全网控制器提前换证；RFC 9773 允许 CA 自行决定是否让这类订单绕过限流；Let's Encrypt 的做法是携带合法 `replaces` 并命中 ARI 窗口的续期订单豁免全部速率限制 [[11]](https://letsencrypt.org/docs/rate-limits/)。

![cert-manager 联动 ARI 在三分之二寿命处自动续期](assets/04-cert-rotation-outages/fig-03.svg)

在 Kubernetes 中，`cert-manager` 通过四级 CRD 驱动该闭环：到达 `2/3` 寿命水线或命中 ARI 窗口时，`issuing` 控制器先在内存生成新私钥（配 `rotationPolicy: Always` 禁跨周期复用旧私钥 [[10]](https://cert-manager.io/docs/usage/certificate/)）并建 `CertificateRequest`；ACME 控制器拆出 `Order` 与 `Challenge`，写入委托域 `TXT`、通过多视角核验并提交 `finalize`；拿到回拨 `5 min` `notBefore` 的新证书链后，才原子覆写业务挂载的目标 `Secret`（`tls.crt` / `tls.key`）并清理 TXT 记录。签发途中即便受阻数小时，目标 `Secret` 内旧证依旧完好承接流量。

### 2.3 三分之二寿命续期算术与逃生窗口复算（`arith.py cert_window`）

`renewBefore`（距离过期提前多久发起续期）究竟该设多大？设得太晚（例如 `90` 天证临到期前 `24 h` 才续），一旦赶上周末 DNS 服务商变更冻结或上游网络故障，重试几次就直接跌穿 `notAfter`；设得太早（例如刚签出来过 `1` 天就续），又会白白放大 CA 签名负载并频繁触碰周度配额。

ACME 生态与 `cert-manager` 的通行准则是按总寿命的三分之二（`2/3`）触发续期，预留剩余三分之一（`1/3`）寿命作为故障自愈与人工兜底的逃生窗口 [[10]](https://cert-manager.io/docs/usage/certificate/)。设证书总有效期为 $`L`$（单位 `h`），触发续期时的剩余寿命占比为 $`f_{\text{left}} \in (0, 1)`$（标准取 $`f_{\text{left}} = 1/3`$），两端最大容忍时钟偏置为 $`\Delta_{\text{skew}}`$（单位 `min`，典型取 `5 min`），续期失败后的指数退避稳态重试间隔为 $`I_{\text{retry}}`$（单位 `h`，例如遭遇外部依赖故障或配额冷却时每 `6 h` 重试一轮）。则首次发起续期的时刻 $`T_{\text{renew}}`$、扣除时钟偏置后的净逃生时间余量 $`M_{\text{outage}}`$，以及在证书彻底失效前最多可完成的完整重试次数 $`N_{\text{retry}}`$ 满足：

$$T_{\text{renew}} = L \cdot (1 - f_{\text{left}}), \qquad M_{\text{outage}} = \max\!\left(0,\; L \cdot f_{\text{left}} - \frac{\Delta_{\text{skew}}}{60}\right), \qquad N_{\text{retry}} = \left\lfloor \frac{M_{\text{outage}}}{I_{\text{retry}}} \right\rfloor$$

仓库内的标准复算脚本 `tools/arith.py cert_window` 精确实现了这组算式。我们把第 1 章梳理的五档典型证书周期——`200` 天（`4,800 h`）、`100` 天（`2,400 h`）、`90` 天（`2,160 h`）、`47` 天（`1,128 h`）以及 Let's Encrypt `160 h` 短期证——按 $`f_{\text{left}} = 1/3`$（输入 `0.333333`）、$`I_{\text{retry}} = 6\text{ h}`$、$`\Delta_{\text{skew}} = 5\text{ min}`$ 逐一代入复算：

```bash
$ python3 tools/arith.py cert_window 4800 0.333333 6 5
renew at 3200.0 h, margin 1599.92 h, 266 retries before expiry

$ python3 tools/arith.py cert_window 2400 0.333333 6 5
renew at 1600.0 h, margin 799.92 h, 133 retries before expiry

$ python3 tools/arith.py cert_window 2160 0.333333 6 5
renew at 1440.0 h, margin 719.92 h, 119 retries before expiry

$ python3 tools/arith.py cert_window 1128 0.333333 6 5
renew at 752.0 h, margin 375.92 h, 62 retries before expiry

$ python3 tools/arith.py cert_window 160 0.333333 6 5
renew at 106.7 h, margin 53.25 h, 8 retries before expiry
```

把这五组输出拉成横向对比，续期容错边界的陡峭收缩一目了然：

![按三分之二寿命续期时 6 小时重试次数随周期骤降](assets/04-cert-rotation-outages/fig-04.svg)

| 证书档位（总寿命 $`L`$） | 发起续期时刻 $`T_{\text{renew}}`$ | 提前量（`renewBefore`） | 净逃生余量 $`M_{\text{outage}}`$ | `6 h` 间隔最大重试 $`N_{\text{retry}}`$ | 运维值班体感与SLO要求 |
|---|---|---|---|---|---|
| `200` 天证（`4,800 h`） | `3,200.0 h`（第 `133.3` 天） | `1,600 h` | `1,599.92 h` | `266` 次 | 逾两个月缓冲，从容跨过长假变更冻结 |
| `100` 天证（`2,400 h`） | `1,600.0 h`（第 `66.7` 天） | `800 h` | `799.92 h` | `133` 次 | 约 `33` 天缓冲，常规周度巡检可兜底 |
| `90` 天证（`2,160 h`） | `1,440.0 h`（第 `60.0` 天） | `720 h` | `719.92 h` | `119` 次 | 整整 `30` 天缓冲，ACME 经典稳态基线 |
| `47` 天证（`1,128 h`） | `752.0 h`（第 `31.3` 天） | `376 h` | `375.92 h` | `62` 次 | 约 `15.7` 天缓冲，续期失败超 `48 h` 必须升 P1 |
| `160` 小时短期证（`160 h`） | `106.7 h`（第 `4.4` 天） | `53.3 h` | `53.25 h` | `8` 次 | 仅约 `2.2` 天缓冲。周五晚断签周日即全站断流 |

看清最后两行的数字至关重要：在 `90` 天周期下习惯了「续期报错挂着不管也能撑一个月」的团队，一旦切入 `47` 天特别是 `160 h` 短期证，逃生窗口会直接压缩到 `375.92 h` 乃至 `53.25 h`（仅够 `8` 次 `6 h` 重试）。因此，监控告警绝不能只盯「距离过期还剩多少天」，必须拆成两道独立防线：

1. **控制面续期滞后告警（Ticket / P2）**：一旦当前时间越过 $`T_{\text{renew}} + 24\text{ h}`$（对 `160 h` 短期证收紧至 $`T_{\text{renew}} + 6\text{ h}`$）而 `cert-manager` 的 `Ready` 状态仍为 `False` 或最新 `Order` 处于 `invalid`/`errored`，立即派单排查 DNS 凭据或网络连通性，绝不等剩余寿命掉进危险区。
2. **数据面端口到期硬红线告警（Page / P0）**：对 `90` 天与 `47` 天证书，实测端口剩余寿命跌破 `14` 天（`336 h`）发高级别预警、跌破 `7` 天（`168 h`）直接唤醒值班工程师；对 `160 h` 短期证，剩余寿命跌破 `36 h` 即刻唤醒值班并自动切往热备 CA 通道。

### 2.4 Crash-Loop 触发 Let's Encrypt 限流自锁（Rate-Limit Lockout）与防御配置

自动续期最凶险的「自锁」故障，是崩溃循环耗尽公信 CA 配额。每次签发都要消耗硬件 HSM 算力并写入公开 CT 日志（见 [SEC-03](./03-pki-ca-revocation.md)），Let's Encrypt 生产环境因此执行严格限流 [[11]](https://letsencrypt.org/docs/rate-limits/)：

- **重复证书限流（Duplicate Certificates）**：完全相同域名集，每 `168 h`（`7` 天）限签 `5` 张；
- **注册主域总限流（Certificates per Registered Domain）**：同一 eTLD+1 主域每 `168 h`（`7` 天）限签 `50` 张；
- **新建订单速率（New Orders）**：单账户每 `3 h` 限建 `300` 个订单；
- **验证失败惩罚（Failed Validations）**：同账户同主机名每 `1 h` 限失败 `5` 次。

典型事故剧本是：内置 ACME 客户端的网关 Pod 漏挂持久化卷（或启动脚本误写 `kubectl delete secret`），又因探针报错陷入 `CrashLoopBackOff`。前 `5` 次重启各自签出新证并随容器销毁丢失；第 `6` 次重启直接撞上 HTTP `429`（`too many certificates (5) already issued for this exact set of domains in the last 168h0m0s`），旧证已毁，而该限额按每 `34 h` 恢复 `1` 张的速度回填，最快也要等约 `34 h` 才能再签出一张。防自锁需守住四条红线：

1. **测试与 CI 指向 Staging**：演练一律连 `acme-staging-v02`（重复配额 `30,000` 张/`168 h`），绿灯后再切生产 `ClusterIssuer`。
2. **避免删 `Secret` 触发重签**：手动重签统一敲 `cmctl renew <cert>`（保留现网 `Secret`），并用 RBAC 回收非控制器账号对 TLS `Secret` 的 `delete` 权限。
3. **保留失败冷却退避**：维持 `cert-manager` 对终态失败的默认指数退避（`1`–`32 h`，由 `--certificate-request-minimum-backoff-duration` / `--certificate-request-maximum-backoff-duration` 控制），禁写外部脚本高频重建 `Order`。
4. **预配跨 CA 热备 Issuer**：常备第二个独立公信 ACME CA（如 Google Trust Services 或商业 EAB 端点），主 CA 限流时修改 `issuerRef.name` 即可在 `2 min` 内切流恢复。

生产级 `ClusterIssuer`（DNS-01 CNAME 委派）与 `Certificate`（`47` 天上限、`376 h` 续期、自动轮换 ECDSA 私钥）配置如下：

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-prod-dns01
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: sre-pki-alerts@example.com
    privateKeySecretRef:
      name: letsencrypt-prod-account-key
    solvers:
      - dns01:
          # 跟随 _acme-challenge.api.example.com -> acme-auth.example-validation.net 的 CNAME 委派
          cnameStrategy: Follow
          route53:
            region: us-east-1
            hostedZoneID: Z0987654321DELEGATED  # 仅授权限于隔离验证域 Zone
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-edge-tls
  namespace: ingress-gateway
spec:
  secretName: api-edge-tls-secret
  duration: 1128h       # 对齐 47 天（1,128 h）目标上限
  renewBefore: 376h     # 精确预留 1/3 寿命（376 h），在第 752.0 h 发起续期
  privateKey:
    algorithm: ECDSA
    size: 256
    rotationPolicy: Always  # 禁止跨周期复用旧私钥
  dnsNames:
    - "api.example.com"
    - "*.api.example.com"
  issuerRef:
    name: letsencrypt-prod-dns01
    kind: ClusterIssuer
```

日常巡检或收到续期滞后告警时，一行命令即可穿透 `Certificate -> CertificateRequest -> Order -> Challenge` 四级状态链定位卡点：

```bash
# 查看证书续期目标时间（Renewal Time）、就绪态及底层 ACME Order / Challenge 卡点原因
$ kubectl get certificate,certificaterequest,order,challenge -n ingress-gateway -o wide
$ kubectl get certificate api-edge-tls -n ingress-gateway -o jsonpath='{.status.renewalTime}{"\n"}'
2027-01-03T11:34:00Z
```

如果 `READY` 长时间停留在 `False` 或距离 `RENEWAL TIME` 已过去超过 `24 h` 仍未推进，紧接着用 `kubectl describe challenge -n ingress-gateway` 即可直接看到是 IAM 写 `TXT` 报 `AccessDenied`、权威 NS 传播未对齐，还是撞上了 HTTP `429` 配额拦截。但即便 `Certificate` 显示绿色的 `READY = True`、`Secret` 里躺着崭新的证书，流量就一定安全了吗？接下来第 3 章要拆解的，正是让许多团队在显示「续期成功」整整一个月后依然断流的内存静默陷阱。

---

## 第 3 章 · 盘新内存旧：为什么 Secret 更新后网关与微服务照样过期断流

生产网最隐蔽的断流，发生时 `certmanager_certificate_ready_status` 全绿、`Secret` 里的新证距到期还有 `60` 天，唯独真实监听端口在同一秒报出 `CERT_HAS_EXPIRED`。这种「盘新内存旧」的静默背离，源自把 Kubernetes 卷落盘同步误当成了进程内存 `SSL_CTX` 热加载。

### 3.1 kubelet `..data` 符号链接原子切换与三种内存锁死陷阱

`Secret` 更新后，节点 `kubelet` 通过双缓冲符号链接完成目录级原子切换，延迟最长可达 kubelet 同步周期（`syncFrequency` 默认 `1 min`）加缓存传播延迟（默认 Watch 策略下为 Watch 传播延迟） [[13]](https://kubernetes.io/docs/concepts/configuration/secret/)：先建时间戳新目录写入新版 `tls.crt`/`tls.key`，再用 `rename` 将隐藏符号链接 `..data` 原子指向新目录。但从磁盘切链到端口生效，横亘着三道经典陷阱：

![Secret 落盘更新后三类静态挂载让进程握着过期旧证](assets/04-cert-rotation-outages/fig-05.svg)

- **陷阱一：`subPath` 单文件挂载锁死磁盘 inode**。配置 `subPath: tls.crt` 时，底层是容器创建瞬间对当时具体文件 inode 执行的一次性 `bind mount` [[13]](https://kubernetes.io/docs/concepts/configuration/secret/)。此后无论宿主机 `..data` 切多少轮，容器内单文件连磁盘内容都永远锁死在启动那一刻。
- **陷阱二：Nginx / HAProxy 静态加载缺 `SIGHUP`**。`ssl_certificate` 仅在 Master 启动或收到 `SIGHUP`（`nginx -s reload`）时解析 PEM 进内存 [[15]](https://nginx.org/en/docs/control.html)；缺重载触发器时，Worker 始终返回旧 `SSL_CTX` 直至过期。
- **陷阱三：JVM `SSLContext` 与 Go 静态切片锁死堆内存**。Java 启动读入 `KeyStore` 构造不可变 `SSLContext`，或 Go 直接往 `tls.Config.Certificates` 塞静态切片，均只在启动时读盘一次（且监听单文件 `IN_MODIFY` 抓不到 `..data` 重命名，需监听挂载父目录的 `IN_MOVED_TO`）。

### 3.2 免重启热加载的两种正道：回调函数原子换指针与 Envoy SDS

实现零闪断热加载有两条标准路径。第一，自研微服务改为按次握手读取原子指针回调（如 Go `GetCertificate` / `GetClientCertificate`）：

```go
type CertReloader struct {
    current atomic.Pointer[tls.Certificate]
    crtPath, keyPath string
}

func (r *CertReloader) ReloadIfChanged() error {
    pair, err := tls.LoadX509KeyPair(r.crtPath, r.keyPath)
    if err != nil {
        return err // 解析失败保留内存旧证，防脏文件破坏线上流量
    }
    r.current.Store(&pair)
    return nil
}

tlsCfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
        return reloader.current.Load(), nil
    },
}
```

第二，南北向网关与网格 Sidecar 全面采用 Envoy SDS（Secret Discovery Service） [[14]](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret)：控制面通过鉴权的 xDS gRPC 流（同机 UDS 或 mTLS）将新证与私钥直推 Envoy 内存，Envoy 无需重新部署即改用新证，原子替换线程本地 `SslSocketFactory` 指针，免落盘、免 `fork` 双倍 Worker 内存毛刺、零长连接中断。同时，监控需双向对账 `Secret` 与真实端口序列号 [[22]](https://github.com/prometheus/blackbox_exporter)：

```bash
# 对账 K8s Secret 序列号与真实 443 端口吐出的证书序列号及到期时间
$ diff -u \
  <(kubectl get secret api-edge-tls-secret -n ingress-gateway -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -serial -enddate) \
  <(echo | openssl s_client -servername api.example.com -connect 203.0.113.10:443 2>/dev/null | openssl x509 -noout -serial -enddate)
```

续期完成逾 `30 min` 而 `diff` 非空即触发「盘新内存旧」告警，提前几十天消除隐患。

---

## 第 4 章 · 双根平滑换锚与时钟偏置：CA 轮换四阶段重叠与 `notBefore` 回拨

叶证书轮换仅改服务端密钥；一旦升级到内部 PKI 根/中间 CA 换锚，或是秒级热推新证上线时，分布式节点的传播延迟与时钟偏置就会正面对撞。

### 4.1 根与中间 CA 轮换的四阶段双根重叠（`Old Root + New Root`）

在双向 mTLS 中，若同时切换 CA 签发密钥与验证端信任包，未同步完 `New Root` 的节点遇新叶证必报 `UNKNOWN_CA`，而提前删掉 `Old Root` 的节点遇存量旧叶证同样立即断连。参照 SPIRE 本地 CA 的 prepare → activate → revoke 流程（新 CA 证书先注入信任包，激活后才用于签发，最后把旧 CA 从信任包移除）[[16]](https://spiffe.io/docs/latest/deploying/spire_server/)，换锚需拆开「信任分发」与「签发切流」，走完四阶段双根重叠。以总跨度 `90` 天、存量叶证最长 TTL `30` 天为例（刻度 `0`、`15`、`30`、`45`、`60`、`75`、`90` 天）：

![CA 轮换必须先推全量双根信任包再切换新签发流](assets/04-cert-rotation-outages/fig-06.svg)

1. **阶段一（第 `0`–`15` 天，准备并注入新根）**：离线生成 `New Root`，维持 `Old CA` 签发；第 `15` 天经 `trust-manager` 向全网推送并存 `Old Root + New Root` 的双根包。
2. **阶段二（第 `15`–`45` 天，双根覆盖 `100%` 对账）**：在 `30` 天窗口内不让 `New CA` 签发生产叶证，专心核验所有在线服务、批处理与 SDK 的双根热载覆盖率达 `100%`。
3. **阶段三（第 `45`–`75` 天，切换签发与旧叶证排空）**：第 `45` 天切流至 `New CA` 签发；因存量旧叶证 TTL `<= 30` 天，经第 `60` 天半程巡检至第 `75` 天，旧叶证自然耗尽归零。
4. **阶段四（第 `75`–`90` 天，摘除旧根）**：确认线上零 `Old CA` 证书链后，第 `75` 天摘除 `Old Root`，第 `90` 天完成单根收敛与旧根销毁。（对无法更新根库的公网旧终端，则采用 `Legacy Root` 对新 CA 做交叉签名中间证平滑过渡。）

### 4.2 `notBefore` 左界陷阱：两端时钟偏置与 `-5 min` 回拨签发

按 RFC 5280 §4.1.2.5 [[12]](https://datatracker.ietf.org/doc/html/rfc5280)，X.509 校验要求验证端本地时间满足 $`\text{notBefore} \le T_{\text{now}} \le \text{notAfter}`$。若私有 CA 在 `12:00:00` UTC 零回拨出证（`0 s` 缓冲），SDS 在 `+2 s`（`2 s` 内）热推至网关，而某客户端因 NTP 失步慢了 `-180 s`（本地 `11:57:02` UTC），就会因 `11:57:02 < 12:00:00` 当场报 `X509_V_ERR_CERT_NOT_YET_VALID`（验证码 `9`）拒连。

![两端时钟偏置会让刚签发的新证书触发未生效拒连](assets/04-cert-rotation-outages/fig-07.svg)

根治左界毛刺需双侧设防：签发侧统一配置 `notBefore` 回拨 `-5 min`（`-300 s`，如 Vault `not_before_duration = "5m"`、`step-ca` `backdate: 5m`）；主机侧按 RFC 5905 [[17]](https://datatracker.ietf.org/doc/html/rfc5905) 运行 `chronyd` 监控 `node_timex_offset_seconds`，将集群时钟偏置卡在 `< 50 ms`（超 `1 s` 告警隔离）。

---

## 第 5 章 · 五起证书过期故障复盘与五分钟止血分流

复盘 `2017–2023` 年间五起典型证书过期事故，背后的共同规律非常清晰：已公开的原因集中在三类：流量探针证书过期后静默放行（Equifax）、软件版本内带的证书到期（爱立信 SGSN-MME），以及服务证书过期未及时更换（Teams、Spotify、Starlink；后三起没有公开复盘，漏续的具体原因不详）。

![五起公开证书事故均败在续期断链或内存未热重载](assets/04-cert-rotation-outages/fig-08.svg)

### 5.1 五起证书过期事故的断链解剖

1. **【公开事故】Equifax 流量解密探针证书过期盲飞事故（`2017`）**：据美国众议院监督委员会调查报告 [[19]](https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf)，2017 年攻击者利用 Apache Struts 漏洞潜入后，在长达 `76 天`窗口内经加密通道窃走约 `1.48 亿`人敏感数据。期间网络流量检测设备（SSL Visibility）之所以全程零告警，直接根因是设备内置的解密审查证书自 `2016-01-31` 起已过期 `19 个月`（全公司积压逾 `300` 张过期证书）。直到 2017 年 7 月 29 日手工换上新证，解密恢复当天即触发异常外连告警。教训：安全探针凭据失效时不应静默旁路，需触发探针失效告警（Dead-Man's Switch）。
2. **【公开事故】Ericsson / 英国 O2 蜂窝核心网软件证书过期断网事故（`2018-12`）**：2018 年 12 月 6 日，英国 O2 突发全国 4G 断网，波及约 `3,200 万`移动用户并持续逾 `24 h`（日本 SoftBank 同日受影响）。爱立信当天发布的声明 [[18]](https://www.ericsson.com/en/press-releases/2018/12/update-on-software-issue-impacting-certain-customers) 称：多国部分客户核心网中两个特定软件版本的 `SGSN-MME` 出现故障，初步根因分析指向这些软件版本中的一张证书过期，故障软件将下线，完整根因分析仍在进行；12 月 6 日当天大部分受影响客户已恢复服务。教训：不应在容器镜像、SDK 二进制或固件包内硬编码有限寿命证书。
3. **【公开事故·媒体报道】Microsoft Teams 认证证书过期中断事故（`2020-02`）**：2020 年 2 月 3 日，Teams 中断近 `3 h`：微软在故障通知中确认原因是一张认证证书过期，美东时间 11:20 开始推送修复，12:00 前多数用户恢复，16:27 确认修复全部部署完成 [[20]](https://www.theverge.com/2020/2/3/21120248/microsoft-teams-down-outage-certificate-issue-status)。微软没有发布公开复盘，这张证书为何漏续不详。
4. **【公开事故·媒体报道】Spotify 疑似 TLS 证书过期中断事故（`2020-08`）**：2020 年 8 月 19 日，Spotify 全球服务中断约 `1 h`，Spotify 在 Twitter 上确认中断但未公布原因；ThousandEyes 从外部观测推测是 TLS 证书过期，并发现子域 `wg.spotify.com` 的证书当天换新 [[21]](https://web.archive.org/web/20210418021022/https://www.thousandeyes.com/blog/impacts-expired-tls-certificate)。面向专有客户端的内部接入域名需与主站域名同等纳入 ACME 自动续期与端口黑盒拨测。
5. **【公开事故·媒体报道】SpaceX Starlink 地面站证书过期中断（`2023-04`）**：2023 年 4 月 7–8 日，Starlink 全球中断约 `40–60 min`，事后归因于地面站证书过期（仅见社交媒体与媒体转述，未见 SpaceX 正式复盘），证书为何没有按时更换不详。

### 5.2 证书握手故障五分钟止血分流树

当值班工程师在凌晨收到大面积 TLS 握手失败告警时，最忌讳的盲目操作就是上来先敲 `kubectl delete secret` 或批量重启全集群网关——前者极易像 2.4 节分析的那样撞在 CA `168 h` 重复证书配额上，后者则会瞬间打断全部存量长连接。正确的处置动作是在 5 分钟内用 `openssl s_client` 抓出真实监听端口吐出的证书链与错误枚举，按下面三路分支精准止血：

![证书握手故障按报错码五分钟分流至续期或热载止血](assets/04-cert-rotation-outages/fig-09.svg)

```bash
# 第一时间实测故障端点：看 Verify return code、notBefore / notAfter 与完整证书链层级
$ echo | openssl s_client -servername api.example.com -connect 203.0.113.10:443 -showcerts 2>&1 \
  | awk '/Certificate chain/,/---/ {print} /Verify return code:/ {print}'
```

1. **分支 A：报错 `CERT_HAS_EXPIRED`（`Verify return code: 10 (certificate has expired)`）**
   - 先用第 3.2 节的 `diff` 命令核对 `Secret` 与端口：若 `Secret` 已是新证、端口仍是旧证，说明续期水线完好，纯粹是热载断链；对 Nginx 执行平滑 `nginx -s reload`（`SIGHUP`），对静态挂载或 `subPath` 工作负载执行受控 `kubectl rollout restart deployment/<name>`，分钟级即可恢复，全程无需请求 CA 重签。
   - 若 `Secret` 本身已过期，立刻执行 `kubectl describe order,challenge` 看失败根因：如果是主用公信 CA 报 `429 rateLimited` 或上游故障，立即把 `Certificate.spec.issuerRef.name` 切向预配好的第二公信热备 `ClusterIssuer`，绕开配额在 `2 min` 内签出新证止血。
2. **分支 B：报错 `CERT_NOT_YET_VALID`（`Verify return code: 9 (certificate is not yet valid)`）**
   - 检查报错客户端或对端容器宿主机的时间状态 `chronyc tracking`：若 `System time` 偏移达数十秒甚至数分钟，立即修复上游 NTP 可达性并在维护保护下执行 `chronyc makestep` 纠偏；同时在内部 CA 配置中补上 `backdate: 5m`（`-5 min` 回拨签发）重签叶证兜底。
3. **分支 C：报错 `UNKNOWN_CA`，或 `Verify return code` 为 `20`（`unable to get local issuer certificate`）/ `21`（`unable to verify the first certificate`）**
   - 若仅部分严格校验客户端（如 `curl`、Go/Java 微服务、Android）报错而桌面浏览器偶然正常（桌面浏览器会通过 AIA `Authority Information Access` 扩展自动拉取缺失中间证，而服务端 SDK 不拉取），多半是网关把单张叶证书 `cert.pem` 配成了证书链，立即替换为包含中间 CA 的完整 `fullchain.pem`。
   - 若发生在内部 CA 换根期间，说明有验证端漏推了 `Old + New` 双根信任包而签发流已提前切至 `New CA`；立即将签发流回滚至 `Old CA` 重签受影响叶证止血，待补齐双根覆盖率 `100%` 后再重新推进第 4.1 节的第三阶段。

---

## 第 6 章 · Runbook：全自动证书续期、热加载与换根防断流检查清单

将以下 12 条量化检查项逐一固化到集群准入策略、Prometheus 告警规则与季度演练脚本中，可系统消除证书过期与轮换自锁隐患：

- [ ] **清零手工长周期与镜像硬编码证书**：执行仓库与镜像扫描 `trivy fs --scanners secret .` 并盘点负载均衡器配置；判定阈值：任何代码仓、容器镜像或固件包内包含 `.key` 私钥或硬编码业务 `.crt` 数为 `0`，全量生产 TLS 证书 `100%` 纳入 `cert-manager` / SPIRE / 云托管 ACM 自动化纳管。
- [ ] **对齐三分之二寿命续期水线（`renewBefore`）**：执行 `kubectl get certificate -A -o json` 校验 `spec.renewBefore / spec.duration` 比值并用 `python3 tools/arith.py cert_window` 复算；判定阈值：`renewBefore` 严格大于等于总寿命的 `1/3`（如 `90` 天证 `>= 720h`、`47` 天证 `>= 376h`、`160h` 短期证 `>= 54h`），低于阈值立即修正清单。
- [ ] **每次续期自动轮换私钥**：检查 `kubectl get certificate -A -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.privateKey.rotationPolicy}{"\n"}{end}'`；判定阈值：全部返回 `Always`（禁止 `Never` 跨周期复用同一把旧私钥），不合规项立即补齐并触发一次滚动重签。
- [ ] **开启 ACME ARI 动态续期窗口**：检查 `cert-manager` 控制器启动参数与版本（`>= v1.21` 以实验特性支持 RFC 9773 ARI，需开启 `ACMEUseARI` feature gate）及日志中的 `renewalInfo` 轮询记录；判定阈值：公信 ACME 证书 `100%` 启用 ARI 调度并在续期订单中携带 `replaces` 字段，确保紧急合规重签自动豁免重复证书限流。
- [ ] **隔离 DNS-01 挑战写权限（CNAME 委派）**：核查 `ClusterIssuer` 挂载的云 IAM 策略与生产主域 Zone 权限边界；判定阈值：业务集群持有的 DNS API Token 对生产根域 Zone 写权限为 `0`，全部 `_acme-challenge` 记录 `100%` 通过静态 `CNAME` 委派至独立低权限验证专用域。
- [ ] **拦截 CI/Staging 误连生产 CA 与 `Secret` 误删**：用 Kyverno / CEL `ValidatingAdmissionPolicy` 审计非生产命名空间的 `issuerRef` 与 `Secret` `DELETE` 权限；判定阈值：测试环境 `100%` 指向 `acme-staging-v02`，生产集群除 `cert-manager` ServiceAccount 外对核心 TLS `Secret` 的直接 `delete` 权限数为 `0`。
- [ ] **预配跨 CA 第二热备 `ClusterIssuer`**：在生产集群实测使用备用 ACME CA（如 Google Trust Services 或商业 EAB ACME 端点）签发一张探活测试证书；判定阈值：备用 `ClusterIssuer` 状态保持 `Ready=True` 且端到端签发耗时 `< 120 s`，确保主 CA 限流或故障时 `2 min` 内可切流恢复。
- [ ] **封堵 `subPath` 挂载 TLS `Secret`**：扫描全集群工作负载 `kubectl get deploy,ds,sts -A -o json | jq '.. | objects | select(.subPath != null)'`；判定阈值：对 `kubernetes.io/tls` 或 CA 信任包卷使用 `subPath` 单文件挂载的 Pod 数为 `0`，统一改为整目录挂载或 Envoy SDS 内存推送。
- [ ] **双通道对账「控制面 `Secret` vs 端口实测证书」**：同时配置 `certmanager_certificate_ready_status{condition="True"} == 0` 持续 `> 6 h` 告警，以及 `blackbox_exporter` 实测 `probe_ssl_earliest_cert_expiry - time()` 阈值告警并比对端口序列号；判定阈值：`Secret` 更新后 `> 30 min` 端口序列号未同步即报「热加载失效」P2 告警，实测端口距到期 `< 14 d`（`160 h` 短期证 `< 36 h`）直接触发 P0 传呼。
- [ ] **校验公网端口完整证书链（防漏中间证）**：对所有公网入口执行无缓存链验证 `openssl s_client -servername <host> -connect <ip>:443 </dev/null`；判定阈值：`Verify return code` 为 `0 (ok)` 且证书链深度 `>= 2`（含叶证书与中间 CA），避免出现仅靠浏览器 AIA 补全才能通过的裸 `cert.pem` 配置。
- [ ] **压制节点时钟偏置并开启 CA `-5 min` 回拨**：在全节点采集 `abs(node_timex_offset_seconds)` 并检查内部 CA（Vault / `step-ca`）签发模板；判定阈值：节点 NTP 时钟偏移 `p99 < 50 ms`（超过 `1 s` 立即告警摘流），且所有内部 CA 签发策略显式配置 `notBefore` 回拨 `>= 5 min`（`-300 s`）。
- [ ] **遵守 CA 换根四阶段双根门禁**：任何根或中间 CA 轮换变更前核查双根覆盖率遥测；判定阈值：未达成验证端 `Old + New` 双根信任包 `100%` 加载生效前不切换新 CA 签发；存量旧叶证在线连接数未降至 `0` 前不摘除 `Old Root`。

---

## 延伸阅读

- 想深入核算 TLS 1.3 握手时 ECDSA P-256 与 RSA-2048 的 CPU 核数预算，以及 Session Ticket 加密密钥（STEK）小时级轮换不慎退化全网会话的机制，回看 [SEC-02｜TLS 1.3 与双向 mTLS 工程](./02-tls-mtls-handshake.md)。
- 想理解为什么传统 CRL 与在线 OCSP 吊销在流量洪峰下必然引发软硬失败两难，以及证书透明度（CT）如何实时监控域名的越权冒签，回看 [SEC-03｜内部 PKI 与吊销雪崩](./03-pki-ca-revocation.md)。
- 如果要把东西向微服务的证书有效期进一步压到 `1 h` 甚至分钟级、彻底消灭文件挂载，请接着读 [SEC-07｜零信任网络与工作负载身份：SPIFFE/SPIRE 短周期签发与跨集群身份联邦](./07-spiffe-zero-trust.md)。
- `cert-manager` 自身依赖 Kubernetes Admission Webhook 校验资源，若 Webhook 证书过期或配置 `failurePolicy: Fail` 导致集群 API Server 自锁，排障与防死锁设计详见 [SEC-15｜准入控制护栏与防死锁设计](./15-admission-webhook-resilience.md)。
- 本文的续期窗口公式与五起证书事故已统一收录进 [SEC-21｜安全与韧性 Runbook 总表与安全故障案例库](./21-security-runbook-index.md) 与 [SEC-22｜安全工程算术速查](./22-security-arithmetic.md)。

## 参考文献

[1] CA/Browser Forum. *Ballot 193: 825-day Certificate Lifetimes* (2017) [https://cabforum.org/2017/03/17/ballot-193-825-day-certificate-lifetimes/](https://cabforum.org/2017/03/17/ballot-193-825-day-certificate-lifetimes/)

[2] CA/Browser Forum. *Ballot SC031: Browser Alignment* (2020) [https://cabforum.org/2020/07/16/ballot-sc031-browser-alignment/](https://cabforum.org/2020/07/16/ballot-sc031-browser-alignment/)

[3] CA/Browser Forum. *Ballot SC-081v3: Introduce Schedule of Reducing Validity and Data Reuse Periods (47-day Certificates)* (2025) [https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)

[4] Let's Encrypt. *Ending OCSP Support in 2025 & Introducing Six-Day / Short-Lived Certificates* (2024) [https://letsencrypt.org/2024/12/05/ending-ocsp](https://letsencrypt.org/2024/12/05/ending-ocsp)

[5] Barnes R, Hoffman-Andrews J, McCarney D, Kasten J. *RFC 8555: Automatic Certificate Management Environment (ACME)* (2019) [https://datatracker.ietf.org/doc/html/rfc8555](https://datatracker.ietf.org/doc/html/rfc8555)

[6] Shoemaker R. *RFC 8737: Automated Certificate Management Environment (ACME) TLS Application-Layer Protocol Negotiation (ALPN) Challenge Extension* (2020) [https://datatracker.ietf.org/doc/html/rfc8737](https://datatracker.ietf.org/doc/html/rfc8737)

[7] Gable A. *RFC 9773: Automated Certificate Management Environment (ACME) Renewal Information (ARI) Extension* (2025) [https://datatracker.ietf.org/doc/html/rfc9773](https://datatracker.ietf.org/doc/html/rfc9773)

[8] Electronic Frontier Foundation (EFF). *A Technical Deep Dive: Securing the Automation of ACME DNS Challenge Validation* (2018) [https://www.eff.org/deeplinks/2018/02/technical-deep-dive-securing-automation-acme-dns-challenge-validation](https://www.eff.org/deeplinks/2018/02/technical-deep-dive-securing-automation-acme-dns-challenge-validation)

[9] Birge-Lee H, Sun Y, Edmundson A, Rexford J, Mittal P. *Bamboozling Certificate Authorities with BGP* (USENIX Security, 2018) [https://www.usenix.org/conference/usenixsecurity18/presentation/birge-lee](https://www.usenix.org/conference/usenixsecurity18/presentation/birge-lee)

[10] CNCF cert-manager Project. *Certificate Lifecycle, Renewal Windows (renewBefore) and Private Key Rotation Documentation* (2025) [https://cert-manager.io/docs/usage/certificate/](https://cert-manager.io/docs/usage/certificate/)

[11] Let's Encrypt. *Rate Limits Documentation (Duplicate Certificates, Orders, and Failed Validations)* (2025) [https://letsencrypt.org/docs/rate-limits/](https://letsencrypt.org/docs/rate-limits/)

[12] Cooper D, Santesson S, Farrell S, Boeyen S, Housley R, Polk W. *RFC 5280: Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile* (2008) [https://datatracker.ietf.org/doc/html/rfc5280](https://datatracker.ietf.org/doc/html/rfc5280)

[13] Kubernetes Project. *Distribute Credentials Securely Using Secrets & Mounted Secret Auto-Update Mechanics* (2025) [https://kubernetes.io/docs/concepts/configuration/secret/](https://kubernetes.io/docs/concepts/configuration/secret/)

[14] CNCF Envoy Proxy Project. *Secret Discovery Service (SDS) & Dynamic TLS Certificate Rotation* (2025) [https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret)

[15] NGINX Documentation. *Controlling NGINX Processes at Runtime (SIGHUP Graceful Reload)* (2025) [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)

[16] SPIFFE / SPIRE Project. *SPIRE Server Configuration Reference (localauthority x509 prepare / activate / revoke)* (2026) [https://spiffe.io/docs/latest/deploying/spire_server/](https://spiffe.io/docs/latest/deploying/spire_server/)

[17] Mills D, Martin J, Burbank J, Kasch W. *RFC 5905: Network Time Protocol Version 4: Protocol and Algorithms Specification* (2010) [https://datatracker.ietf.org/doc/html/rfc5905](https://datatracker.ietf.org/doc/html/rfc5905)

[18] Ericsson. *Update on software issue impacting certain customers* (Press release, 2018-12-06) [https://www.ericsson.com/en/press-releases/2018/12/update-on-software-issue-impacting-certain-customers](https://www.ericsson.com/en/press-releases/2018/12/update-on-software-issue-impacting-certain-customers)

[19] U.S. House Committee on Oversight and Government Reform. *The Equifax Data Breach Majority Staff Report* (2018) [https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf](https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf)

[20] Warren T. *Microsoft Teams goes down after Microsoft forgot to renew a certificate* (The Verge, 2020-02-03) [https://www.theverge.com/2020/2/3/21120248/microsoft-teams-down-outage-certificate-issue-status](https://www.theverge.com/2020/2/3/21120248/microsoft-teams-down-outage-certificate-issue-status)

[21] ThousandEyes (Cisco). *Impacts of an Expired TLS Certificate (Analysis of the August 2020 Spotify Outage)* (2020) [https://web.archive.org/web/20210418021022/https://www.thousandeyes.com/blog/impacts-expired-tls-certificate](https://web.archive.org/web/20210418021022/https://www.thousandeyes.com/blog/impacts-expired-tls-certificate)

[22] Prometheus Community. *Blackbox Exporter TLS Probe Metrics (`probe_ssl_earliest_cert_expiry`)* (2025) [https://github.com/prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter)

[23] Aas J. *Announcing Six Day and IP Address Certificate Options in 2025* (Let's Encrypt, 2025-01-16) [https://letsencrypt.org/2025/01/16/6-day-and-ip-certs](https://letsencrypt.org/2025/01/16/6-day-and-ip-certs)

[24] McPherrin M. *6-day and IP Address Certificates are Generally Available* (Let's Encrypt, 2026-01-15) [https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability)

[25] cert-manager Project. *DNS01: Delegated Domains for DNS01* (2026) [https://cert-manager.io/docs/configuration/acme/dns01/](https://cert-manager.io/docs/configuration/acme/dns01/)

---

上一篇：[SEC-03｜密码与证书｜内部 PKI 与吊销雪崩：根与中间 CA 离线分层、证书透明度、CRL 膨胀与 OCSP 软硬失败风暴](./03-pki-ca-revocation.md) · [目录](./README.md) · 下一篇：[SEC-05｜密码与证书｜硬件安全模块与信封加密：HSM/KMS 密钥分层、DEK/KEK 轮换算术、解密限流与冷启动自锁防护](./05-kms-hsm-envelope.md)
