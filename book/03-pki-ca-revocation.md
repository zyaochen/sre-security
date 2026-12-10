# SEC-03｜密码与证书｜内部 PKI 与吊销雪崩：根与中间 CA 离线分层、证书透明度、CRL 膨胀与 OCSP 软硬失败风暴

> 🎯 **这篇文档解决什么问题**：公钥基础设施（PKI）在生产环境最致命的故障，往往败在信任链耦合与吊销设施反噬——把根 CA 私钥挂在联网签发机上导致失守后需全集群换根；在旧版 OpenSSL 1.0.2 或 GnuTLS 客户端面前保留过期交叉签名证书导致微服务集体断流；或盲开 OCSP 硬失败与 `Must-Staple`，在状态源站抖动时把每秒二十万次 TLS 握手拖入雪崩。本文拆解离线根分层、X.509 路径与名字约束、交叉签名剪枝、证书透明度（CT）Merkle 审计、CRL 膨胀、OCSP 软硬失败悖论、CRLite 级联布隆过滤与 `≤ 7 d` 短周期免吊销证书，给出可复算回源边界与防自锁加固清单。
>
> 使用方式：搭建企业私有 PKI 或网格 CA 重点读第 1 章；排查 `CERT_HAS_EXPIRED` 跨版本报错或建设暗签监控翻阅第 2 章；评估边缘网关 OCSP Stapling、吊销策略与短命证书改造时，结合第 3–4 章定量公式与五起公开故障复盘（`2016–2025`），并逐条核对第 6 章 12 项 Runbook 门禁。

## 导读 · 先给结论

1. **根 CA 的职责是「物理断网冬眠」而非直接签叶证书**：一旦写入数万台主机与镜像的根 CA 私钥泄露，没有任何在线吊销协议能废止一颗自签名信任锚；需用 `10–20 yr` 气隙根配合 `3-of-5` 门限分片，签发寿命 `1–3 yr`、带 `pathlen:0` 与名字约束的在线中间 CA，把失守半径锁死在单域内[[1]](https://datatracker.ietf.org/doc/html/rfc5280)[[2]](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf)。
2. **X.509 验证是图搜索而非单链表遍历，未剪枝交叉签名链会在旧库上触发「有效叶证书被过期老根拖死」**：Sectigo `AddTrust` 与 Let's Encrypt `DST Root CA X3` 过期事故证明，缺少 `X509_V_FLAG_TRUSTED_FIRST` 的 OpenSSL 1.0.2 及早期 GnuTLS 会死磕交叉签名路径撞上过期老根，即便本地早已信任 `2035` 年到期的 `ISRG Root X1`[[6]](https://docs.openssl.org/master/man3/X509_VERIFY_PARAM_set_flags/)[[8]](https://www.agwa.name/blog/post/fixing_the_addtrust_root_expiration)[[9]](https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/)。
3. **事前靠 DNS CAA 限权，事中靠证书透明度（CT）把全网 CA 关进公开 Merkle 树**：单颗公网 CA 默认可签任意域名；要求叶证书内嵌至少 `2` 家独立运营方的签名证书时间戳（SCT，承诺 `≤ 24 h` 最大合并延迟 MMD），配合 `5 min` 级 CT 监控比对，才能及时捕获暗签[[5]](https://datatracker.ietf.org/doc/html/rfc8659)[[10]](https://datatracker.ietf.org/doc/html/rfc6962)[[12]](https://googlechrome.github.io/CertificateTransparency/ct_policy.html)。
4. **传统在线吊销在安全性与可用性上天然互斥**：同步拉取 CRL（IMC 2015 测得按证书加权中位约 `51 KB`、个别达 `76 MB`）会推高冷启动带宽；客户端直连 OCSP 既暴露隐私又陷入两难——软失败（Soft-Fail）在主动中间人丢包面前形同虚设，硬失败（Hard-Fail）或盲开 `Must-Staple` 则把业务可用性死绑在第三方 OCSP 源站上[[13]](https://datatracker.ietf.org/doc/html/rfc6960)[[15]](https://datatracker.ietf.org/doc/html/rfc7633)[[16]](https://conferences.sigcomm.org/imc/2015/papers/p183.pdf)。
5. **网关 OCSP Stapling 漏装订 `5%`（命中率跌至 `95%` / `95.0%`）即放大 `361` 倍回源，终局是 CRLite 推送加 `≤ 7 d` 免吊销证**：`200,000 QPS` 握手下，`500` 台网关管 `200` 张证书（每 `3,600 s` 刷新）在 `100%` 命中时仅产生 `27.8 QPS` 回源（降载 `7,200.0x`）；命中率跌至 `95.0%` 时回源升至 `10027.8 QPS`。行业正用浏览器 CRLite 级联布隆过滤（论文原型全量约 `10 MB`、日增约 `580 KB`）与 `RFC 9608` `noRevAvail` 短命证（RFC 不规定时长，本文建议公网 `TTL ≤ 7 d`、网格 `≤ 24 h`）摘除握手期外网依赖[[17]](https://ieeexplore.ieee.org/document/7958597)[[18]](https://datatracker.ietf.org/doc/html/rfc9608)[[19]](https://letsencrypt.org/2024/12/05/ending-ocsp)。

---

## 第 1 章 · 信任根与爆炸半径：离线根 CA、短周期中间 CA 与 X.509 路径名字约束

把企业私有根 CA 私钥直接放进联网签发服务（Vault PKI、step-ca 或 Kubernetes `cert-manager` Secret）内存，是内部 PKI 头号反模式。SEC-01 与 SEC-02 确立了非对称签名与 mTLS 握手的密码学边界，但验签只回答「叶证书是否由某把私钥签出」，而「这把公钥凭什么代表信任起点」完全取决于验证端本地信任库（Trust Store）里的自签名根证书集合[[1]](https://datatracker.ietf.org/doc/html/rfc5280)。根证书 `Subject` 与 `Issuer` 相同，没有上级机构能为它签发吊销列表；一旦单层联网根失守，就需要生成新根、推进数万台主机与基础镜像、全量重签证书并二次发布清退旧根，极易引发东西向断流。

### 1.1 四层 PKI 寿命阶梯与气隙根门限管控

遵循锚信任根与身份和锁最小权限与隔离两个维度，生产级私有 PKI 需把静态信任锚与高频在线签名器物理拆离。参照 NIST SP 800-57 Part 1 Rev. 5 与 CA/Browser Forum 基线要求，内部 PKI 采用四层寿命阶梯[[2]](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf)[[4]](https://cabforum.org/working-groups/server/baseline-requirements/documents/)：

![离线根与短命中间 CA 把私钥失守半径锁在单域内](assets/03-pki-ca-revocation/fig-01.svg)

1. **气隙信任根（Offline Root CA，TTL `10–20 yr`）**：私钥生成与签名全程在物理断网的 `FIPS 140-3 Level 3` HSM 内完成[[3]](https://csrc.nist.gov/pubs/fips/140-3/final)，激活需经 `3-of-5` 智能卡门限与双人复核。离线根绝不签发叶证书，每年受控唤醒 `≤ 2` 次签发策略中间 CA 或刷新根级 CRL；客户端信任库初始化时同步预埋一颗独立冷备根 CA。
2. **策略中间层（Policy Intermediate CA，TTL `3–5 yr`）**：多地域或多安全域架构中的半离线缓冲层，设 `CA:TRUE, pathlen:1`，按地域或环境派生在线签发 CA 并按中间 CA 拆分 CRL 分发点（中小型组织可合并为三层）。
3. **在线签发层（Issuing Intermediate CA，TTL `1–3 yr`）**：接入 ACME、SPIRE Server 或 `cert-manager` 签发 CSR，私钥驻留网络版 HSM 或云 KMS 签名槽位（私钥不出卡、限速审计，详见 SEC-05），全部锁死 `pathlen:0` 与名字白名单。
4. **叶证书层（Leaf Certificates，TTL `24 h – 7 d`）**：公网网关证书收敛至 `≤ 7 d`（过渡期 `< 90 d`），网格工作负载 SVID（见 SEC-07）压至 `TTL ≤ 24 h`，并正交分离 `Extended Key Usage`（Web 边缘只给 `serverAuth`，不混授 `clientAuth`）。

### 1.2 用 `pathLenConstraint` 与 `Name Constraints` 焊死越权代签

分层只解决「吊销中间 CA 不用换根」，但默认情况下任何链向受信根的中间 CA 都拥有无差别全域签发权[[1]](https://datatracker.ietf.org/doc/html/rfc5280)。要阻止失守的边缘中间 CA 伪造核心域证书或私自派生子 CA，需在 X.509 扩展上将 IETF RFC `5280` 第 4.2.1.9 与 4.2.1.10 节定义的两道护栏标记为 `critical`：

![路径长度与名字约束在 X.509 验签期封死越权代签](assets/03-pki-ca-revocation/fig-02.svg)

- **基本约束与路径长度上限（`basicConstraints` / `pathLenConstraint`）**[[1]](https://datatracker.ietf.org/doc/html/rfc5280)：叶证书强制写 `critical, CA:FALSE`；`pathLenConstraint` 限定当前 CA 之下最多允许再出现几层非自签名中间 CA（叶证书不计入）。离线根设 `pathlen:2`、策略中间 CA 设 `pathlen:1`、所有在线签发 CA 焊死 `critical, CA:TRUE, pathlen:0`，任何伪造 `CA:TRUE` 次级 CA 的企图都会在路径遍历时越界报错。
- **名字约束（`nameConstraints`）**[[1]](https://datatracker.ietf.org/doc/html/rfc5280)：上级 CA 通过 `permittedSubtrees` 与 `excludedSubtrees` 将允许签发的 `DNS`、`URI`（SPIFFE ID）与 `IP` 网段写死在中间 CA 证书内。例如边缘签发 CA 限定 `.prod.example.com`、网格签发 CA 限定 `spiffe://prod.mesh/`；即便边缘 CA 私钥被盗，越界签出的 `db.corp.example.net` 也会在客户端 `X509_verify_cert()` 时触发 `X509_V_ERR_PERMITTED_VIOLATION` 硬拦截。

下面给出使用 OpenSSL 3.x 在受控环境中签发一颗带 `pathlen:0`、名字约束与明确扩展用途限制的在线签发中间 CA，并用真实命令验证越界拦截效果的完整操作与输出判读：

```ini
# issuing-ca-ext.cnf —— 策略 CA 签发「边缘在线签发 CA」时的强制 X.509v3 扩展模板
[ v3_issuing_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, digitalSignature, keyCertSign, cRLSign
extendedKeyUsage       = serverAuth
nameConstraints        = critical, @nc_section
crlDistributionPoints  = URI:http://crl.pki.example.org/policy-ca-g1.crl

[ nc_section ]
permitted;DNS.1 = prod.example.com
permitted;DNS.2 = .prod.example.com
excluded;DNS.1  = .corp.example.net
excluded;IP.1   = 0.0.0.0/0.0.0.0
excluded;IP.2   = 0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0
```

编写模板需严防三个 RFC `5280` 边界细节：一是 OpenSSL 与 Go `crypto/x509` 中无前导点 `prod.example.com` 与带前导点 `.prod.example.com` 对裸域匹配语义不同，建议并列声明或禁用裸域；二是名字约束仅检查已声明的子树类型，必须显式写入 `excluded;IP` 全零网段（IPv4/IPv6），否则失守 CA 仍可签发裸 IP SAN 证书绕过限制；三是签发端必须拒绝无 `subjectAltName`（SAN）的 CSR，阻断老客户端回退读取 `CN` 造成的约束错位。

签出证书后，运维人员应在 CI 流水线中跑一次正向与负向路径校验测试：

```bash
# 1. 正向验证：检查 api.prod.example.com 叶证书链（预期输出 OK）
openssl verify -CAfile offline-root.pem \
  -untrusted <(cat policy-ca.pem edge-issuing-ca.pem) \
  good-api-leaf.pem
# 输出：good-api-leaf.pem: OK

# 2. 负向验证：用同一颗边缘签发 CA 越界签发 db.corp.example.net（预期触发名字约束违例）
openssl verify -CAfile offline-root.pem \
  -untrusted <(cat policy-ca.pem edge-issuing-ca.pem) \
  rogue-corp-leaf.pem
# 输出：
# CN = db.corp.example.net
# error 47 at 0 depth lookup: permitted subtree violation
# error rogue-corp-leaf.pem: verification failed

# 3. 巡检线上中间 CA 是否确实焊死了 critical 的 pathlen:0 与 Name Constraints
openssl x509 -in edge-issuing-ca.pem -noout -text | grep -A 8 -E "Basic Constraints|Name Constraints"
```

看到 `error 47 ... permitted subtree violation`（对应 `X509_V_ERR_PERMITTED_VIOLATION`）与若强签子 CA 时的 `error 25 ... path length constraint exceeded`（对应 `X509_V_ERR_PATH_LENGTH_EXCEEDED`），才证明密码学隔离边界真正在客户端验证层闭环生效。

---

## 第 2 章 · 信任库与暗签防御：交叉签名过期陷阱与证书透明度（CT）Merkle 审计

许多 SRE 习惯把 TLS 握手证书链当成单向链表：只要叶证书与中间 CA 未过期，握手就理应成功。这一直觉在 2020 年 5 月 30 日与 2021 年 9 月 30 日两次老根到期事件中被打破——大批叶证书仍在有效期内且本地已安装新根的后端微服务、Webhook 与嵌入式网关，在同一秒集体抛出 `certificate has expired` 断连[[7]](https://medium.com/@sleevi_/path-building-vs-path-verifying-the-chain-of-pain-9fbab861d7d6)[[8]](https://www.agwa.name/blog/post/fixing_the_addtrust_root_expiration)[[9]](https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/)。

### 2.1 交叉签名（Cross-Signing）与旧版验证器的路径构建死胡同

当新公网 CA（如 ISRG 于 2015 年生成的自签名根 `ISRG Root X1`，`2035` 年到期）进入主流系统信任库时，数亿台停止升级的旧设备（如 Android 7.0 及更早版本）本地并无该根。为兼容存量终端，新 CA 会请预装在旧设备中的老牌根（IdenTrust `DST Root CA X3`），对同一把 `ISRG Root X1` 公钥和相同 Subject 再签一张交叉签名中间证书[[9]](https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/)。在 X.509 图模型里，公钥与 Subject 是节点，每张证书是有向边[[7]](https://medium.com/@sleevi_/path-building-vs-path-verifying-the-chain-of-pain-9fbab861d7d6)，向上回溯同时存在两条路径：

![交叉签名双路径在旧版 OpenSSL 1.0.2 下因过期根短路报错](assets/03-pki-ca-revocation/fig-03.svg)

故障在老根到期时集中触发：
- **`2020-05`（2020 年 5 月 30 日）**：Sectigo 依赖的交叉老根 `AddTrust External CA Root` 过期。凡服务端 `fullchain.pem` 仍夹带 `AddTrust` 桥接证，运行 OpenSSL `1.0.2`（CentOS 7 早期包、Ubuntu 16.04 遗留镜像）与旧版 GnuTLS 的客户端当场断流，即便本地已有 2038 年到期的 `USERTrust` 根[[8]](https://www.agwa.name/blog/post/fixing_the_addtrust_root_expiration)。
- **`2021-09`（`2021-09-30`）**：Let's Encrypt 为兼容忽略根 `notAfter` 的旧 Android，默认链尾保留了 `DST Root CA X3` 签发的交叉证。`DST Root CA X3` 到期瞬间，所有未开启信任库优先短路的 OpenSSL `1.0.2`、旧版 LibreSSL 及未打补丁的静态编译运行时集体失联[[9]](https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/)。

根源在于「图路径构建（Path Building）」与「贪心单链验证」的分歧[[6]](https://docs.openssl.org/master/man3/X509_VERIFY_PARAM_set_flags/)[[7]](https://medium.com/@sleevi_/path-building-vs-path-verifying-the-chain-of-pain-9fbab861d7d6)：现代验证器（Chrome、Go `crypto/x509`、Mozilla `moz::pkix` 与 OpenSSL `≥ 1.1.0`）默认启用 `X509_V_FLAG_TRUSTED_FIRST`，检查 `R3` 签发者时优先命中本地未过期的自签 `ISRG Root X1`（`2035` 年到期）并立即短路放行；而 OpenSSL `1.0.2` 默认关闭该标志，顺着服务端下发链一路追到已过期的 `DST Root CA X3` 且不回溯，直接报 `CERT_HAS_EXPIRED`。早期 GnuTLS 同样因链尾锚向过期根拒绝剪枝。线上可用两条命令快速复现定界：

```bash
# 1. 查看远端网关实际下发了哪几级证书、链尾是否夹带了即将或已经过期的交叉签名证
openssl s_client -connect api.example.org:443 -servername api.example.org -showcerts </dev/null 2>/dev/null \
  | openssl crl2pkcs7 -nocrl -certfile /dev/stdin \
  | openssl pkcs7 -print_certs -noout

# 2. 模拟无 TRUSTED_FIRST 的贪心校验 vs 显式开启 -trusted_first 的短路校验
openssl s_client -connect api.example.org:443 -servername api.example.org \
  -CAfile /etc/ssl/certs/ca-certificates.crt -trusted_first </dev/null
```

止血动作分服务端与客户端两头推进：服务端在确认无需照顾十年前的远古 Android 终端后，直接在 ACME 客户端（如 `certbot --preferred-chain "ISRG Root X1"` 或 `lego --preferred-chain`）切换下发不含交叉签名的短链，且切勿把自签名根证书本身拼进 `fullchain.pem`（多余的根不仅白耗每次冷握手的 TCP 初始拥塞窗口字节预算，还会干扰部分客户端路径剪枝）；客户端则需清查基础镜像，将密码库升级至 OpenSSL `≥ 3.0`（最低 `≥ 1.1.1`），并从系统信任锚目录（如 `/etc/ca-certificates.conf` 或 `/etc/pki/ca-trust/source/blacklist/`）中拉黑清退已过期的老根证书。

### 2.2 DNS CAA 与证书透明度（CT）：把全网公网 CA 关进只追加 Merkle 树

开放互联网的浏览器信任库装有上百颗公网根 CA 及数百颗无名字约束的通用中间 CA——任何一家受信 CA 一旦遭遇 BGP 路由劫持欺骗域名验证（DCV）、代码缺陷或内部渗透，都能为你的核心域名签出全网放行的真证书[[10]](https://datatracker.ietf.org/doc/html/rfc6962)。防御该风险依赖三层联动：

第一层是 DNS CAA（RFC 8659）事前限权[[5]](https://datatracker.ietf.org/doc/html/rfc8659)：权威 DNS 发布 `CAA` 记录声明允许签发普通证（`issue`）与通配符证（`issuewild`）的白名单 CA 及告警地址（`iodef`）。公网 CA 签发前须递归核查 CAA，但这防不住 CA 自身验证逻辑缺陷或私钥失窃后的离线暗签。

第二、三层是重塑 Web PKI 治理的 证书透明度（Certificate Transparency，RFC `6962` / RFC 9162）[[10]](https://datatracker.ietf.org/doc/html/rfc6962)[[11]](https://datatracker.ietf.org/doc/html/rfc9162)：浏览器要求每张公网证书被信任前，先登记进全球公开、只追加（Append-Only）的二叉哈希 Merkle 树日志。

![RFC 6962 预证书与多源 SCT 把错误签发暴露在公开 Merkle 树下](assets/03-pki-ca-revocation/fig-04.svg)

RFC `6962` 组合了三项机制兼顾秒级签发与防篡改审计[[10]](https://datatracker.ietf.org/doc/html/rfc6962)[[12]](https://googlechrome.github.io/CertificateTransparency/ct_policy.html)：
1. **毒丸预证书与内嵌 SCT**：CA 过完 CAA 校验后，先构造带关键毒丸扩展（OID `1.3.6.1.4.1.11129.2.4.3`）的 `Precertificate` 提交给多家独立 CT 日志，换回承诺在最大合并延迟（MMD，`≤ 24 h`）内并入树头的签名证书时间戳（SCT），随后剥离毒丸并将多枚 SCT 写入叶证书 `X.509v3` 扩展（OID `1.3.6.1.4.1.11129.2.4.2`）签出。
2. **多源独立 SCT 硬门禁**：Chrome 与 Apple 策略规定缺合规 SCT 直接弹 `ERR_CERTIFICATE_TRANSPARENCY_REQUIRED` 阻断；`≤ 180 d` 叶证书须内嵌至少 `2` 枚来自不同独立运营方的 SCT，防止单日志退役或合谋[[12]](https://googlechrome.github.io/CertificateTransparency/ct_policy.html)。
3. **对数级包含证明与一致性证明**：规模 $`N`$ 的二进制 Merkle 树区分叶子前缀 `0x00` 与内部节点 `0x01` 向上哈希出签名树头（STH）。验证某张证书入树只需 $`\lceil \log_2 N \rceil`$ 个节点做包含证明（$`N = 2^{27}`$ 时仅 `864 B`）；第三方监控器对比先后两个 STH 只需 $`O(\log N)`$ 一致性证明即可确认历史只增不改、无分叉视图。

工程落地需抓牢一正一反两点：一方面为核心主域部署 CT 监控器（如 `certspotter`），发现非授权 CA 签出预证书时 `5 min` 内告警并在 `24 h` 内要求吊销；另一方面切勿为私有网络微服务主机名申请独立公网证书，否则 Precertificate 会把内部拓扑永久公开在 `crt.sh` 上。线上核查内嵌 SCT 命令如下：

```bash
# 直接解析线上证书内嵌的 X.509v3 CT Precertificate SCTs 扩展
openssl s_client -connect www.example.org:443 -servername www.example.org </dev/null 2>/dev/null \
  | openssl x509 -noout -ext ct_precert_scts
# 典型合规输出应至少展示 ≥ 2 个独立 Log ID、Version: v1(0) 及 Timestamp，且无验证警告
```

---

## 第 3 章 · 在线吊销雪崩算术：CRL 带宽风暴、OCSP 软硬失败悖论与 Stapling 漏装订击穿

签出一张证书只需要 CA 私钥做一次毫秒级的本地非对称签名，但在证书自然过期前「安全、实时且高可用地废止它」，却是困扰了密码工程界三十年的分布式难题。在保检测响应与防自锁维度上，吊销机制一旦设计失当，要么在真正遭遇私钥泄露时沦为摆设，要么在平时因为第三方状态源站一次几秒钟的网络抖动直接把全站生产流量掐断。

### 3.1 全量 CRL、直连 OCSP 与软硬失败（Soft-Fail vs Hard-Fail）死结

早期 RFC `5280` 给出了证书吊销列表（CRL）[[1]](https://datatracker.ietf.org/doc/html/rfc5280)：CA 定期签发包含所有未过期被吊销序列号的黑名单，客户端按 `crlDistributionPoints` 下载。IMC 2015 的测量显示，按证书加权的 CRL 中位大小为 `51 KB`，个别 CRL 可达 `76 MB`（Apple 托管）[[16]](https://conferences.sigcomm.org/imc/2015/papers/p183.pdf)，冷缓存并发拉取容易占满 CDN 带宽并拖慢弱网握手。

为此 IETF 定义了在线证书状态协议（OCSP，最早为 1999 年的 RFC 2560，现行版本 RFC `6960`）[[13]](https://datatracker.ietf.org/doc/html/rfc6960)：客户端发送百字节 `CertID` 请求，换回 `1–4 KiB` 签名响应（`good` / `revoked` / `unknown`）。

![全量 CRL、OCSP 直连与 OCSP Stapling 的可用性与隐私对比](assets/03-pki-ca-revocation/fig-05.svg)

然而「客户端直连 OCSP」埋下了三颗结构性炸弹[[13]](https://datatracker.ietf.org/doc/html/rfc6960)[[16]](https://conferences.sigcomm.org/imc/2015/papers/p183.pdf)：
1. **首包时延劣化**：每次冷握手串行增加 `1` 次跨网 DNS+HTTP RTT（OCSP 走明文 HTTP 以免递归死锁），平白拉高 `50–300 ms` 尾部延迟。
2. **暴露访问隐私**：CA 实时获知全球每个终端源 IP 与正在访问的目标证书序列号。
3. **软硬失败（Soft-Fail vs Hard-Fail）死结**：当 OCSP 查询超时拿不到响应时——选硬失败（Hard-Fail）等于把 `99.99%` 业务网关与 `99.9%` 外部明文 OCSP 串联成单点，建连成功率跌至 $`0.9999 \times 0.999 \approx 99.89\%`$；选软失败（Soft-Fail，超时默认放行）虽保住了可用性，却在主动中间人面前沦为摆设——劫持流量的攻击者盗用已吊销私钥时，只需顺手 `DROP` 掉发往 `ocsp.*:80` 的报文即可诱使客户端超时放行[[16]](https://conferences.sigcomm.org/imc/2015/papers/p183.pdf)。

### 3.2 OCSP Stapling 漏装订风暴算术与 `Must-Staple` 自锁陷阱

IETF RFC `6066` 第 8 节通过 OCSP Stapling（`status_request`） 把外联移出客户端路径[[14]](https://datatracker.ietf.org/doc/html/rfc6066)：由服务端网关后台周期拉取 `1–4 KiB` 签名票据并在握手时随链装订下发，客户端 `0` 次第三方外联，CA 仅见网关预取 IP。

但在大规模集群中，第一个暗礁是冷启动漏装订引发回源风暴。用 `tools/arith.py ocsp_storm` 建模：设全网每秒新建握手 $`Q_{\text{hs}}`$，共 $`N_{\text{edge}}`$ 台网关各管 $`C_{\text{cert}}`$ 张证书，每 $`T_{\text{refresh}}`$ 秒后台刷新一次；装订命中率为 $`h\%`$，其余 $`1 - h/100`$ 穿透触发客户端直连回源，则源站总负载 $`Q_{\text{total}}`$ 与降载比 $`R_{\text{red}}`$ 为：

$$Q_{\text{leak}} = Q_{\text{hs}} \cdot \left(1 - \frac{h}{100}\right), \qquad Q_{\text{refresh}} = \frac{N_{\text{edge}} \cdot C_{\text{cert}}}{T_{\text{refresh}}}$$

$$Q_{\text{total}} = Q_{\text{leak}} + Q_{\text{refresh}}, \qquad R_{\text{red}} = \frac{Q_{\text{hs}}}{Q_{\text{total}}}$$

代入一组典型大型公网或金融网关集群参数：$`Q_{\text{hs}} = 200,000\text{ QPS}`$，$`N_{\text{edge}} = 500`$ 台边缘网关，每台托管 $`C_{\text{cert}} = 200`$ 张多租户证书，后台刷新间隔 $`T_{\text{refresh}} = 3,600\text{ s}`$（即 `3600` 秒，`1 h`）。用仓库自带的复算工具直接跑出四档命中率下的源站水位：

```bash
python3 tools/arith.py ocsp_storm 200000 100 500 200
# responder 27.8 QPS (leak 0.0 + staple 27.78), 7200.0x reduction
python3 tools/arith.py ocsp_storm 200000 99.5 500 200
# responder 1027.8 QPS (leak 1000.0 + staple 27.78), 194.6x reduction
python3 tools/arith.py ocsp_storm 200000 95 500 200
# responder 10027.8 QPS (leak 10000.0 + staple 27.78), 19.9x reduction
python3 tools/arith.py ocsp_storm 200000 0 0 1
# responder 200000.0 QPS (leak 200000.0 + staple 0.00), 1.0x reduction
```

把这四组严格复算的数字画在对数坐标轴上，非线性击穿效应一目了然：

![200,000 QPS 握手下 Stapling 漏装订会把 OCSP 源站打穿](assets/03-pki-ca-revocation/fig-06.svg)

观察算式揭示的残酷对比：
- 当网关做到 `100%` 命中时，客户端穿透流量为 `0.0 QPS`，`500` 台网关各自后台刷新 `200` 张证书仅产生 $`100,000 / 3,600 = 27.78\text{ QPS}`$（合计 `27.8 QPS`），把原本 `200000.0 QPS`（`1.0x` 原生洪峰）压缩了整整 `7,200.0x`（`7200.0x`）。两台普通内部 OCSP 节点即可轻松扛住。
- 一旦网关滚动重启或配置懒加载导致哪怕 `0.5%` 漏装订（`99.5%` 命中），穿透流量 `1000.0 QPS` 立刻反客为主，总回源跳涨至 `1027.8 QPS`（降载比缩水至 `194.6x`）。
- 若因 Nginx 默认懒加载机制叠加短连接高峰使命中率从 `100%` 跌至 `95%`（`95.0%`，即 `5%` 漏回源），穿透查询升至 `10000.0 QPS`，总回源达 `10027.8 QPS`（仅降载 `19.9x`），相比 `100%` 命中时的 `27.78 QPS` 放大了 `361` 倍。对于内部 HSM 签名卡或限流的公网 OCSP 端点，这一脉冲足以触发连锁超时。

第二个暗礁是盲目给叶证书签入 `OCSP Must-Staple`（RFC 7633，OID `1.3.6.1.5.5.7.1.24`）[[15]](https://datatracker.ietf.org/doc/html/rfc7633)：该扩展强制要求握手附带有效装订票据，缺失即硬失败断连。然而原装开源 Nginx 每个 Worker 进程启动时装订内存是空的——收到第 1 个 `ClientHello` 时仅触发异步拉取，对首批访客直接返回无票据裸证书。一旦开了 `Must-Staple`，每次网关扩容、`reload` 或上游 OCSP 抖动都会演变成 `MOZILLA_PKIX_ERROR_REQUIRED_TLS_FEATURE_MISSING` 全站自锁。线上核查装订稳定性与上游状态命令如下：

```bash
# 1. 连测 5 次线上网关，确认每次握手均稳定返回 OCSP Response Status: successful (0x0) 与 Cert Status: good
for i in 1 2 3 4 5; do
  openssl s_client -connect api.example.org:443 -servername api.example.org -status </dev/null 2>/dev/null \
    | grep -E "OCSP Response Status|Cert Status|This Update|Next Update"
done

# 2. 提取证书内的 OCSP URI 并直接诊断上游 OCSP Responder 响应健康度与签名合法性
OCSP_URI=$(openssl x509 -in leaf.pem -noout -ocsp_uri)
openssl ocsp -issuer issuing-ca.pem -cert leaf.pem -url "$OCSP_URI" \
  -CAfile full-trust-chain.pem -resp_text -noverify | head -n 25
```

---

## 第 4 章 · 吊销范式重构与公开故障复盘：从 CRLite 推送过滤、≤7 d 免吊销证书到五起真实事故

既然「客户端拉全量 CRL 太重、直连 OCSP 泄密且软失败无效、开启 Must-Staple 又极易自锁」，行业到底靠什么走出这个三难困局？2017 年至 2025 年间，浏览器厂商与头部公网 CA 逐步推动一场架构转向：把吊销状态同步从「TLS 握手关键路径上的实时拉取」重构为「依托 CT 全集的终端压缩增量推送 + 服务端超短周期免吊销证书」。

### 4.1 级联布隆过滤器（CRLite）与 `≤ 7 d` 短周期免吊销证书

传统客户端之所以压缩不了 CRL，是因为客户端只知道「黑名单集合 $`R`$」（被吊销的序列号），不知道全网到底签发了哪些「正常未过期证书集合 $`S`$」——如果直接把 $`R`$ 塞进单层布隆过滤器（Bloom Filter），由于布隆过滤器存在固有假阳性（False Positive），就必然会把集合 $`S`$ 里的某张正常生产大站证书误判成「已吊销」造成误杀断网。

证书透明度（CT）的全量普及彻底改变了数学前提：既然未过期的公网受信证书基本都能从公开的 CT 日志里拿到（CRLite 原型另用 Rapid7 与密歇根大学的全网扫描补全），中心聚合节点就可以每 `6–24 h` 把 CT 全集与各家 CA 分片发布的 CRL 对齐，拿到精确且封闭的正负样本全集 $`R`$（已吊销）与 $`S`$（正常有效）。Larisch 等人在 IEEE S&P `2017` 提出的 CRLite（现已在 Mozilla Firefox 生产全量运行，并与 Apple `Valid`、Chrome `CRLSets` 共同构成终端本地吊销底座）利用这一确定全集构造了级联布隆过滤器（Cascade of Bloom Filters）[[17]](https://ieeexplore.ieee.org/document/7958597)[[24]](https://blog.mozilla.org/security/2020/01/09/crlite-part-1-all-web-pki-revocations-compressed/)：

![终端布隆过滤推送与 ≤7 d 短周期证书终结握手期在线查询](assets/03-pki-ca-revocation/fig-07.svg)

其压缩闭环如上图所示：
1. 第 1 层布隆过滤器 $`B_1`$ 装入全部已吊销集合 $`R`$（天然保证零假阴性，即被吊销的证书绝不漏网）；接着拿已知的全网正常证书集 $`S`$ 扫一遍 $`B_1`$，挑出所有发生哈希碰撞被误伤的正常证书子集 $`S_{\text{fp}} \subset S`$。
2. 第 2 层布隆过滤器 $`B_2`$ 专门装入这批被误伤的正常证书 $`S_{\text{fp}}`$（白名单纠偏）；再拿 $`R`$ 去扫 $`B_2`$，挑出在白名单里又发生二次碰撞的已吊销子集塞入第 3 层 $`B_3`$……由于每一层假阳性率按常数因子指数衰减，仅需数层迭代直至集合为空，论文原型用约 `10 MB` 表示了当时 3,000 多万张有效证书的吊销状态（Mozilla 2020 年称可把 `300 MB` 吊销数据压到约 `1 MB`），实现数学上严格的零漏报、零误杀。
3. 客户端在后台拉取增量更新（论文原型日均约 `580 KB`；Mozilla 2020 年每天更新 4 次数据集）；等到真正发起 TLS 握手时，只需在本地内存里做几次微秒级的 `O(1)` 位图查表，彻底消灭了外网同步 RTT、隐私上报与 OCSP 源站单点。

另一条平行演进的终极防线，是直接把叶证书寿命压短到比传统应急吊销窗口还要短。IETF 在 2024 年正式发布 RFC 9608（`noRevAvail` 扩展，OID `2.5.29.56`）[[18]](https://datatracker.ietf.org/doc/html/rfc9608)：RFC 本身不规定有效期门槛：CA 不为某张证书发布吊销信息时（典型是短周期证书，本文建议公网 `TTL ≤ 7 d`、内部网格 SPIFFE SVID `≤ 24 h`）可写入 `noRevAvail` 扩展，此时不得再写 CRL 分发点或带 OCSP 的 AIA，依赖方看到该扩展即跳过吊销检查；Let's Encrypt 的 `6 d`（160 h）短期证书 2025-02 首发、2026-01 正式开放，不含 OCSP 与 CRL URL[[18]](https://datatracker.ietf.org/doc/html/rfc9608)[[19]](https://letsencrypt.org/2024/12/05/ending-ocsp)。全球最大公网 CA Let's Encrypt 于 2024-12 公布时间表：`2025-05-07` 起签发的证书不再含 OCSP URL，`2025-08-06` 关停 OCSP 响应器，此后只经 CRL 发布吊销信息；官方给出的理由是 OCSP 的隐私风险与维护成本，而不是 CRLite 或短周期证书[[19]](https://letsencrypt.org/2024/12/05/ending-ocsp)。

### 4.2 五起公开 PKI 与吊销生产事故深度复盘（`2016–2025`）

回看 `2016–2025` 年间公开发布的五起标志性 PKI 与吊销故障，每一场事故都精准印证了前文拆解的耦合陷阱：

![五起公开 PKI 与吊销故障暴露在线验证链与固定时钟死线的脆弱性](assets/03-pki-ca-revocation/fig-08.svg)

#### 事故一：【公开事故】GlobalSign OCSP 交叉证书误判与多级缓存污染导致正常站点报「已吊销」（`2016-10`）
GlobalSign 约在 2016 年 10 月 7 日移除一张交叉证书并在 CRL 中列出；因编制 OCSP 响应时的技术错误，10 月 13 日约 11:10 GMT 起其 OCSP 响应器对多颗中间 CA 返回错误状态，部分浏览器据此判定这些中间 CA 已吊销。错误响应有效期为 `4 d`，GlobalSign 修正后仍被其 OCSP 所用的第三方 CDN 与客户端操作系统缓存，部分客户端最长受影响约 `4 d`[[20]](https://www.fastly.com/blog/globalsign-tls-certificate-revocation-errors)。并非所有浏览器都会在访问前校验 OCSP，报错（如 `NET::ERR_CERT_REVOKED`）呈零星分布、只波及部分用户，Fastly 未观察到客户整体流量明显下降。教训：网关更新装订文件前应先验签并确认 `good`。

#### 事故二：【公开事故】Let's Encrypt CAA 循环校验缺陷与 `3,048,289` 张证书强拆危机（`2020-03`）
2020 年 2 月 29 日，Let's Encrypt 签发引擎 Boulder 曝出 Go 循环变量引用缺陷：多 SAN 订单重验 CAA 时把同一域名重复检查 $`k`$ 遍而漏检其余 $`k-1`$ 个域名，波及 `3,048,289` 张（逾 `304 万` 张）活跃证书[[21]](https://community.letsencrypt.org/t/2020-02-29-caa-rechecking-bug/114591)。合规吊销死线是 2020-03-05 03:00 UTC（约 `5 d`）。不到 48 h 内已有逾 170 万张证书完成替换，其中 1,706,505 张连同 445 张当时 CAA 已禁止 Let's Encrypt 签发的证书在死线前吊销；但仍有逾 100 万张来不及替换，Let's Encrypt 判断强行吊销会让大量站点中断，决定不在死线前吊销这部分证书，靠 90 d 有效期让它们自然退出[[21]](https://community.letsencrypt.org/t/2020-02-29-caa-rechecking-bug/114591)。教训：即使以自动化为主，`5 d` 的合规吊销期内仍有大量证书无法按时换新。

#### 事故三：【公开事故·媒体报道】Apple macOS Gatekeeper 在线吊销检查拖慢应用启动（`2020-11`）
2020 年 11 月 12 日，大量 Mac 打开第三方应用时长时间无响应；外部分析把原因指向 Gatekeeper 经明文 HTTP 同步查询 `ocsp.apple.com` 时服务端响应缓慢。Apple 没有发布事故复盘，也没有给出卡顿时长。Apple 随后在支持文档中说明 Gatekeeper 会在线检查开发者签名证书是否被吊销，并承诺一年内推出加密的 Developer ID 证书吊销检查协议、针对服务器故障的强保护，以及允许用户关闭这些检查的选项[[22]](https://web.archive.org/web/20201201111910/https://support.apple.com/en-us/HT202491)。教训：进程启动与 RPC 热路径切勿塞入同步外部状态查询。

#### 事故四：【公开事故·媒体报道】Sectigo `AddTrust`（`2020-05`）与 Let's Encrypt `DST Root CA X3`（`2021-09`）交叉根过期雪崩
如第 2.1 节剖析[[8]](https://www.agwa.name/blog/post/fixing_the_addtrust_root_expiration)[[9]](https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/)，两次老根到期时主流现代浏览器基本不受影响，中断主要出现在 OpenSSL 1.0.x、GnuTLS、LibreSSL 等旧 TLS 库上的非浏览器客户端（Sleevi 举了 Debian apt、macOS 自带 cURL、LG 智能电视与 Roku 设备）[[7]](https://medium.com/@sleevi_/path-building-vs-path-verifying-the-chain-of-pain-9fbab861d7d6)，以及不信任 ISRG Root X1 的旧设备。教训：`ca-certificates` 与 OpenSSL（`≥ 1.1.1` / `3.x`）应纳入基础镜像月度自动重建。

#### 事故五：【公开事故】DigiCert DCV 下划线缺陷触发 `83,267` 张证书强制吊销（`2024-07`）与 Let's Encrypt OCSP 退场（`2025-08`）
`2024-07`（2024 年 7 月 29 日），DigiCert 在 Mozilla Bugzilla 披露：迁到微服务后，CNAME 方式 DCV 有一条路径没有给用作子域的随机值加前导下划线（`_`）。因涉及域名验证，基线要求 `24 h` 内吊销；DigiCert 称部分关键基础设施、电信、云与医疗客户无法及时换证，另有客户申请到法院临时禁令（7 月 30 日），最终于 8 月 3 日 20:47 UTC 吊销完毕，波及 `6,807` 家客户的 `83,267` 张证书，DigiCert 就延迟吊销另开 Bug 1910805[[23]](https://bugzilla.mozilla.org/show_bug.cgi?id=1910322)。此后 Let's Encrypt 按 2024-12 公布的时间表，`2025-05-07` 起不再在证书里写 OCSP URL，`2025-08-06` 关停 OCSP 响应器，改为只经 CRL 发布吊销信息[[19]](https://letsencrypt.org/2024/12/05/ending-ocsp)；它给出的理由是 OCSP 的隐私风险与维护成本，与 DigiCert 事件无关。

---

## 第 5 章 · 防自锁 PKI 架构落地：网关预取守护、双轨 CA 热备与平滑吊销控制环

综合前四章的密码约束、算术边界与事故复盘，高可用生产系统建设内部 PKI 与管理公网边缘证书时，需把所有单点脆弱面关进一套事前强约束、事中离线化预取、事后自动切流的六步防自锁闭环：

![高韧性 PKI 依靠分层约束、透明监控与短命双轨消除吊销雪崩](assets/03-pki-ca-revocation/fig-09.svg)

落地该闭环有三条应写进代码与基础设施配置的硬工程准则：

1. **用「守护进程预校验写盘 + `ssl_stapling_file`」根治网关冷启动漏装订与坏票污染**：针对第 3.2 节揭示的 Nginx Worker 懒加载空窗与 GlobalSign 坏响应污染问题，对于仍在使用传统周期（`30–90 d`）且需启用 OCSP Stapling 的公网网关，不宜依赖 Worker 被动触发拉取。正确做法是用独立 `systemd.timer` 守护脚本在票据剩余有效期还有 `30%` 时提前拉取上游 OCSP，先在本地执行严格密码学验签并确认 `Cert Status: good` 且 `Next Update` 大于当前时间，校验全部通过后才通过原子 `mv` 替换 `ssl_stapling_file` 并执行平滑 `nginx -s reload`（或通过 OpenResty `lua-resty-core` / Envoy SDS 热更新内存票据）；若上游 OCSP 宕机或返回异常，脚本保留磁盘上仍在有效期内的旧票据并仅触发告警，实现 `100%` 命中率与上游故障零传染：

```bash
#!/usr/bin/env bash
# prewarm-ocsp.sh —— 预校验拉取 OCSP 票据，绝不用异常响应覆盖线上有效缓存
set -euo pipefail
CERT="/etc/nginx/ssl/leaf.pem"
ISSUER="/etc/nginx/ssl/issuing-ca.pem"
CHAIN="/etc/nginx/ssl/trust-chain.pem"
OUT="/var/cache/nginx/ocsp.der"
TMP="${OUT}.tmp.$$"

URI=$(openssl x509 -in "$CERT" -noout -ocsp_uri)
VERIFY_OUT=$(openssl ocsp -issuer "$ISSUER" -cert "$CERT" -url "$URI" \
  -CAfile "$CHAIN" -respout "$TMP" -timeout 5 2>&1)

if echo "$VERIFY_OUT" | grep -q "${CERT}: good"; then
  mv -f "$TMP" "$OUT"
  nginx -t && systemctl reload nginx
else
  rm -f "$TMP"
  echo "ERROR: OCSP refresh failed or not good, keeping existing staple: $VERIFY_OUT" >&2
  exit 1
fi
```

2. **内部服务网格抛弃在线 OCSP/CRL，改用 `TTL ≤ 24 h` 短命身份加网关主动黑名单推送**：在东西向微服务之间切勿架设握手期同步查询的私有 OCSP 服务器——那等于给全集群每一次 RPC 重连绑上一颗单点隐患。对于常态轮换，直接由 SPIRE 或 `cert-manager` 签发 `1–24 h` 极短周期 X.509-SVID 并打上 `noRevAvail`；对于极少数「发现某台宿主机被入侵，需在 10 秒内立刻摘除其尚未过期的 `24 h` 凭据」的应急场景，通过控制面配置通道（如 Envoy xDS SDS 推送一份极小的千字节级紧急序列号黑名单 CRL，仅包含当前仍在 `24 h` 窗口内的数张高危失守证书）在本地内存秒级阻断，体积恒定可控在几 KiB 以内。
3. **建立跨 CA 敏捷性（CA Agility）与双根预埋机制**：正如 DigiCert `2024-07` 的强制吊销事故所示，任何单一公网 CA 都可能发来紧急吊销重签通知。生产边缘网关的自动化续期控制器（将在下一篇 [SEC-04](./04-cert-rotation-outages.md) 深入展开）应预置至少两家独立公网 ACME CA 账号（如 Let's Encrypt 与 Google Trust Services / ZeroSSL），DNS `CAA` 记录同时放行主备两家 CA；内部私有 PKI 则在所有客户端信任包中常驻「当前活跃根 + 离线冷备根」双锚，每半年在预发集群演练一次 `24 h` 内切换在线签发中间 CA 与备用 ACME 源。

---

## 第 6 章 · Runbook：内部 PKI 加固、信任库排障与吊销雪崩应急清单

以下 12 项检查均可直接粘贴命令或接入巡检流水线执行，涵盖事前分层加固、信任链排障与吊销风暴止血：

- [ ] **1. 核查根 CA 物理气隙隔离与门限状态**：审计内部根 CA 私钥载体与联网暴露面（检查在线签发节点密钥槽 `pkcs11-tool --list-objects` 是否仅含中间 CA）；判定阈值：在线主机或集群 Secret 中出现自签名 Root 私钥计数为 `0`，离线根 HSM 启用至少 `3-of-5` 门限分片且每年唤醒签名 `≤ 2` 次；若发现联网根私钥，立即按双根迁移预案新建离线根预埋并排期退役旧根。
- [ ] **2. 校验所有在线签发中间 CA 的 `pathlen:0` 强约束**：对线上全部中间 CA 执行 `openssl x509 -in issuing.pem -noout -ext basicConstraints`；判定阈值：输出同时包含 `critical`、`CA:TRUE` 与 `pathlen:0`；若缺少 `pathlen:0` 或未标 `critical`，由上级策略 CA 重签新中间 CA 并在流量切走后吊销旧中间 CA。
- [ ] **3. 校验中间 CA 的 `Name Constraints` 命名空间隔离与 IP 封堵**：执行 `openssl x509 -in issuing.pem -noout -ext nameConstraints` 并用越界测试证书跑 `openssl verify`；判定阈值：跨域域名与未授权 IP SAN `100%` 返回 `error 47: permitted subtree violation`；若未限制 `excluded;IP` 全零网段，立即补齐扩展模板重签。
- [ ] **4. 严控叶证书有效周期与扩展密钥用途（EKU）正交分离**：扫描接入网关与网格工作负载证书 `openssl x509 -noout -dates -ext extendedKeyUsage`；判定阈值：内部 mTLS 证书 `TTL ≤ 24 h`，公网自动化边缘证书逐步收敛至 `TTL ≤ 7 d`（过渡期严格 `< 90 d`），且公网 Web 叶证书不混带 `clientAuth`（除非专用于双向网关）；超标证书纳入自动续期缩短窗口改造。
- [ ] **5. 清理服务端下发链中的多余自签根与过期交叉签名证**：执行 `openssl s_client -connect <host>:443 -servername <host> -showcerts </dev/null` 统计链条层级；判定阈值：服务端 `fullchain.pem` 只允许包含「叶证书 + 活跃中间 CA」，自签名根证书数量为 `0`，已过期或距到期 `< 90 d` 的交叉签名桥接证书数量为 `0`；违例时立即切换 `--preferred-chain` 重装证书链。
- [ ] **6. 普查客户端基础镜像 OpenSSL 版本与僵尸过期根清理**：在全部工作负载镜像内执行 `openssl version` 并扫描 `/etc/ssl/certs` 中 `notAfter` 早于当前时间的锚文件；判定阈值：OpenSSL 版本 `≥ 1.1.1`（推荐 `≥ 3.0`，确保默认开启 `X509_V_FLAG_TRUSTED_FIRST`），`1.0.2` 实例数为 `0`，信任包内已过期老根（如 `DST Root CA X3`、`AddTrust`）残留数为 `0`；发现旧库立即升级基础镜像并运行 `update-ca-certificates`。
- [ ] **7. 配置权威 DNS `CAA` 白名单并覆盖主备双 CA**：执行 `dig +short CAA example.com` 检查主域及关键子域；判定阈值：显式声明 `0 issue "<primary-ca>"`、`0 issue "<backup-ca>"`、`0 issuewild` 与 `0 iodef` 告警邮箱，不可留空任由全网百余家 CA 自由签发；变更后用测试环境异构 CA 验证拒签生效。
- [ ] **8. 验证公网证书多源独立 SCT 内嵌与 `5 min` 级 CT 暗签监控**：执行 `openssl x509 -in leaf.pem -noout -ext ct_precert_scts` 并核查 CT 告警通道延迟；判定阈值：每张公网叶证书内嵌 `≥ 2` 枚独立运营方有效 SCT，且针对自有域名的未登记 CA 预证书告警端到端延迟 `≤ 5 min`；告警触发后立即核查 DNS NS/CAA 篡改并在 `24 h` 内向涉事 CA 发起紧急吊销。
- [ ] **9. 禁用生产叶证书盲目签入 `OCSP Must-Staple`**：执行 `openssl x509 -in leaf.pem -noout -ext tlsfeature` 检查是否含 `status_request`（`1.3.6.1.5.5.7.1.24`）；判定阈值：未配备 100% 预热共享缓存守护的边缘网关叶证书不宜携带 `Must-Staple`（检出数为 `0`）；若误签入且遇上游 OCSP 抖动报错，立即用不带 `tlsfeature` 的 CSR 紧急重签替换止血。
- [ ] **10. 监控边缘网关 OCSP Stapling 装订命中率与源站回源 QPS**：在网关侧采集 `ssl_stapling` 下发比率并用 `python3 tools/arith.py ocsp_storm` 核算源站水位；判定阈值：使用含 OCSP 扩展证书的网关装订命中率 `≥ 99.9%`（理想 `100%` 预热），票据在剩余寿命 `30%` 时提前异步刷新且失败保留旧有效票据；命中率跌破 `99.5%` 时立即排查 `ssl_stapling_file` 守护脚本与 Worker 共享内存。
- [ ] **11. 阻断应用程序与宿主机热路径上的同步明文 OCSP/CRL 阻塞**：用 `ss -tupn` 或出口流量审计排查工作负载进程向公网 `80` 端口 `ocsp.*` / `*.crl` 发起的同步连接；判定阈值：核心交易 RPC 与容器启动热路径对外部公网 CRL/OCSP 的同步强依赖计数为 `0`；若语言 SDK 默认开启同步检查，切换为网关终止、本地短周期免吊销证（`RFC 9608`）或带 `≤ 500 ms` 硬上限的后台异步刷新。
- [ ] **12. 每半年执行一次 `24 h` 应急批量重签与双轨 CA 切换演练**：模拟主公网 CA 触发类似 DigiCert 的 `24 h` 强制吊销令或内部某颗在线签发中间 CA 私钥失守；判定阈值：不改任何业务代码、不中断线上长连接，在 `< 4 h`（红线 `< 24 h`）内通过 ACME 切换备用 CA 或启用预埋冷备中间 CA 完成全量网关叶证书热替换，并将旧内部中间 CA 写入策略层 CRL 下发。

---

## 延伸阅读

- **密码原语与签名开销底座**：非对称签名算法（RSA vs ECDSA P-256 vs Ed25519）的算力成本与后量子混合证书体积膨胀，回看 [SEC-01｜工程密码学底座](./01-crypto-primitives-pitfalls.md) 与 [SEC-02｜TLS 1.3 与双向 mTLS 工程](./02-tls-mtls-handshake.md)。
- **短周期证书全自动续期水线**：本文确立了用 `≤ 7 d` 短命证书替代在线吊销的方向，而短命证书一旦遭遇续期任务静默卡死会更快过期，其 ACME 水线计算、双证书平滑切换与时钟偏置防护紧接着在下一篇 [SEC-04｜全自动证书生命周期](./04-cert-rotation-outages.md) 完整展开。
- **在线签发 CA 的硬件私钥保护与服务网格身份**：中间 CA 私钥驻留 HSM/KMS 的限流防自锁见 [SEC-05｜硬件安全模块与信封加密](./05-kms-hsm-envelope.md)；东西向 `TTL ≤ 24 h` X.509-SVID 自动签发与跨集群联邦见 [SEC-07｜零信任网络与工作负载身份](./07-spiffe-zero-trust.md)；本文公式汇总见 [SEC-22｜安全工程算术速查](./22-security-arithmetic.md)。

## 参考文献

[1] Cooper, D., Santesson, S., Farrell, S., Boeyen, S., Housley, R., & Polk, W. *Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile*, IETF RFC 5280 (2008) [https://datatracker.ietf.org/doc/html/rfc5280](https://datatracker.ietf.org/doc/html/rfc5280)

[2] Barker, E. *Recommendation for Key Management: Part 1 – General*, NIST Special Publication 800-57 Part 1 Rev. 5 (2020) [https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf)

[3] National Institute of Standards and Technology. *Security Requirements for Cryptographic Modules*, FIPS PUB 140-3 (2019) [https://csrc.nist.gov/pubs/fips/140-3/final](https://csrc.nist.gov/pubs/fips/140-3/final)

[4] CA/Browser Forum. *Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates* (2024) [https://cabforum.org/working-groups/server/baseline-requirements/documents/](https://cabforum.org/working-groups/server/baseline-requirements/documents/)

[5] Hallam-Baker, P., Stradling, R., & Hoffman-Andrews, J. *DNS Certification Authority Authorization (CAA) Resource Record*, IETF RFC 8659 (2019) [https://datatracker.ietf.org/doc/html/rfc8659](https://datatracker.ietf.org/doc/html/rfc8659)

[6] OpenSSL Project. *X509_VERIFY_PARAM_set_flags Documentation* (2023) [https://docs.openssl.org/master/man3/X509_VERIFY_PARAM_set_flags/](https://docs.openssl.org/master/man3/X509_VERIFY_PARAM_set_flags/)

[7] Sleevi, R. *Path Building vs Path Verifying: The Chain of Pain* (2020) [https://medium.com/@sleevi_/path-building-vs-path-verifying-the-chain-of-pain-9fbab861d7d6](https://medium.com/@sleevi_/path-building-vs-path-verifying-the-chain-of-pain-9fbab861d7d6)

[8] Ayer, A. *Fixing the Breakage from the AddTrust External CA Root Expiration*, agwa.name (2020) [https://www.agwa.name/blog/post/fixing_the_addtrust_root_expiration](https://www.agwa.name/blog/post/fixing_the_addtrust_root_expiration)

[9] Aas, J. *DST Root CA X3 Expiration (September 2021)*, Let's Encrypt Documentation (2021) [https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/](https://letsencrypt.org/docs/dst-root-ca-x3-expiration-september-2021/)

[10] Laurie, B., Langley, A., & Kasper, E. *Certificate Transparency*, IETF RFC 6962 (2013) [https://datatracker.ietf.org/doc/html/rfc6962](https://datatracker.ietf.org/doc/html/rfc6962)

[11] Laurie, B., Messeri, E., & Stradling, R. *Certificate Transparency Version 2.0*, IETF RFC 9162 (2021) [https://datatracker.ietf.org/doc/html/rfc9162](https://datatracker.ietf.org/doc/html/rfc9162)

[12] Google Chromium Project. *Chrome Certificate Transparency Policy* (2024) [https://googlechrome.github.io/CertificateTransparency/ct_policy.html](https://googlechrome.github.io/CertificateTransparency/ct_policy.html)

[13] Santesson, S., Myers, M., Ankney, R., Malpani, A., Galperin, S., & Adams, C. *X.509 Internet Public Key Infrastructure Online Certificate Status Protocol - OCSP*, IETF RFC 6960 (2013) [https://datatracker.ietf.org/doc/html/rfc6960](https://datatracker.ietf.org/doc/html/rfc6960)

[14] Eastlake, D. *Transport Layer Security (TLS) Extensions: Extension Definitions*, IETF RFC 6066 (2011) [https://datatracker.ietf.org/doc/html/rfc6066](https://datatracker.ietf.org/doc/html/rfc6066)

[15] Hallam-Baker, P. *X.509v3 Transport Layer Security (TLS) Feature Extension*, IETF RFC 7633 (2015) [https://datatracker.ietf.org/doc/html/rfc7633](https://datatracker.ietf.org/doc/html/rfc7633)

[16] Liu, Y., Tome, W., Zhang, L., Choffnes, D., Levin, D., Maggs, B., Mislove, A., Schulman, A., & Wilson, C. *An End-to-End Measurement of Certificate Revocation in the Web's PKI*, ACM Internet Measurement Conference (IMC) (2015) [https://conferences.sigcomm.org/imc/2015/papers/p183.pdf](https://conferences.sigcomm.org/imc/2015/papers/p183.pdf)

[17] Larisch, J., Choffnes, D., Levin, D., Maggs, B. M., Mislove, A., & Wilson, C. *CRLite: A Scalable System for Pushing All TLS Revocations to All Browsers*, IEEE Symposium on Security and Privacy (S&P) (2017) [https://ieeexplore.ieee.org/document/7958597](https://ieeexplore.ieee.org/document/7958597)

[18] Housley, R., Okubo, T., & Mandel, J. *No Revocation Available for X.509 Public Key Certificates*, IETF RFC 9608 (2024) [https://datatracker.ietf.org/doc/html/rfc9608](https://datatracker.ietf.org/doc/html/rfc9608)

[19] Gable, A. *Ending OCSP Support in 2025*, Let's Encrypt Engineering Blog (2024) [https://letsencrypt.org/2024/12/05/ending-ocsp](https://letsencrypt.org/2024/12/05/ending-ocsp)

[20] Fastly Security Team. *GlobalSign TLS Certificate Revocation Errors* (2016) [https://www.fastly.com/blog/globalsign-tls-certificate-revocation-errors](https://www.fastly.com/blog/globalsign-tls-certificate-revocation-errors)

[21] Aas, J., & Hoffman-Andrews, J. *2020.02.29 CAA Rechecking Bug Incident Report*, Let's Encrypt Community (2020) [https://community.letsencrypt.org/t/2020-02-29-caa-rechecking-bug/114591](https://community.letsencrypt.org/t/2020-02-29-caa-rechecking-bug/114591)

[22] Apple Inc. *Safely open apps on your Mac*, Apple Support HT202491（2020-11-30 版，Wayback 存档）(2020) [https://web.archive.org/web/20201201111910/https://support.apple.com/en-us/HT202491](https://web.archive.org/web/20201201111910/https://support.apple.com/en-us/HT202491)

[23] DigiCert. *Bug 1910322: DigiCert: Random value in CNAME without underscore prefix*, Mozilla Bugzilla (2024) [https://bugzilla.mozilla.org/show_bug.cgi?id=1910322](https://bugzilla.mozilla.org/show_bug.cgi?id=1910322)

[24] Jones, J. C. *Introducing CRLite: All of the Web PKI's Revocations, Compressed*, Mozilla Security Blog (2020) [https://blog.mozilla.org/security/2020/01/09/crlite-part-1-all-web-pki-revocations-compressed/](https://blog.mozilla.org/security/2020/01/09/crlite-part-1-all-web-pki-revocations-compressed/)

---

上一篇：[SEC-02｜密码与证书｜TLS 1.3 与双向 mTLS 工程：握手时延与 CPU 开销、Session Ticket 轮换、0-RTT 重放与密码套件治理](./02-tls-mtls-handshake.md) · [目录](./README.md) · 下一篇：[SEC-04｜密码与证书｜全自动证书生命周期：ACME/cert-manager 续期水线、双证书平滑轮换、时钟偏置与过期事故复盘](./04-cert-rotation-outages.md)
