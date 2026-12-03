# SEC-07｜身份与机密｜零信任网络与工作负载身份：BeyondCorp 去边界架构、SPIFFE/SPIRE 短周期签发与跨集群身份联邦

> 🎯 **这篇文档解决什么问题**：完成客户端到网关的 OAuth 2.1 / OIDC 与 FIDO2 强认证（见 [SEC-06](./06-authn-oidc-token.md)）后，流量一旦跨过南北向入口进入生产 VPC 或 Kubernetes 集群，传统「边界防火墙内默认互信」的假设便成为横向移动的高速公路——容器销毁后 `5 s` 内旧 Pod IP 即可被其他租户复用，SNAT 网关抹平了源地址语义，而手工往容器里塞静态共享密钥或 `365 d` 证书又陷入「用什么凭证去领第一把凭证」的零号机密（Secret Zero）死结。本文拆解 BeyondCorp 与 NIST SP 800-207 去边界模型、SPIFFE/SPIRE 基于硬件与 Linux 内核 `SO_PEERCRED` 的零机密两级证明、五万实例短周期 SVID 续期算术、Envoy SDS 本地热推、跨云信任域联邦及无 Sidecar 四层隧道工程。
>
> 使用方式：规划企业办公去 VPN 或微服务零信任架构先读「导读」与第 1–2 章；核算 SPIRE 控制面容量、设计无重启轮换或跨云多集群联邦看第 3–4 章；复盘公开失守与网格断流事故或执行上线验收直接对照第 5–6 章的 12 条量化 Runbook。

## 导读 · 先给结论

东西向零信任落地的真正难点不在双向 TLS 握手的几微秒 CPU 开销，而在于**身份脱离易变 IP、首枚凭证免预置签发、短周期轮换不压垮控制面也不锁死数据面**：

1. **网络位置不代表身份，每次调用都必须核验密码学工作负载身份与设备态势**：在容器网络中，Pod 销毁后 `5 s` 内旧 IP 即可被其他命名空间复用，节点 SNAT 更把数百个容器折叠为同一源地址。按 Google BeyondCorp 与 NIST SP 800-207 [[1]](https://csrc.nist.gov/pubs/sp/800/207/final) [[2]](https://www.usenix.org/system/files/login/articles/login_dec14_02_ward.pdf)，策略执行点（PEP）必须剥离 `10.0.0.0/8` 网段隐式特权，逐请求组合核验密码学身份、终端 `TPM 2.0` 证明与上下文风险。
2. **SPIRE 用「节点硬件/平台证明 + 内核 `SO_PEERCRED` 反查」清零零号机密（Secret Zero）落盘**：SPIFFE 将身份编码为与 IP 解耦的 `spiffe://<trust-domain>/<path>` URI [[6]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md)。直连链路首选 `3600 s`（`1 h`）且仅含唯一 `1` 条 URI SAN 的 `X.509-SVID`（经 TLS 1.3 防重放）[[7]](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)；穿透七层代理或消息队列时选用必填 `aud` 的 `300 s`（`5 min`）`JWT-SVID` [[8]](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md)。容器挂载 `0` 个预置密钥，由本地套接字经 Linux 内核返回真实 `PID/UID` 取证 [[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/) [[13]](https://man7.org/linux/man-pages/man7/unix.7.html)。
3. **短周期 SVID 靠 `1/2 TTL` 预刷与随机抖动兼顾低签发率与 `30 min` 容灾窗口**：经 `tools/arith.py spiffe_renew` 复算，`50,000` 个工作负载采用 `3600 s` SVID 并在 `1800 s` 续期时，稳态签发负载仅 `27.78 sign/s`，且留出 `30.0 min`（`1800 s`）控制面故障宽限窗；针对 `30 s` 同步冷启动高达 `1666.7 sign/s` 的突发峰值，必须注入 `±10%`（`±180 s`）抖动并由内存中间 CA 签发。
4. **多云集群严禁共享根私钥，数据面正从每 Pod Sidecar 下沉至节点级四层隧道**：跨信任域通过 `:8443` 端点（每 `300 s` 轮询）仅交换公开 `Trust Bundle`（`24–168 h` 刷新），`0` 私钥跨域共享且失陷秒级断交 [[10]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md) [[18]](https://spiffe.io/docs/latest/architecture/federation/readme/)；配合 Envoy SDS 热推与 Istio Ambient `ztunnel` 的 `15008` 端口 HBONE 隧道，可削减 `> 70%` 代理内存开销 [[17]](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret) [[19]](https://istio.io/latest/docs/ambient/architecture/)。

---

## 第 1 章 · 为什么 IP 边界失守：东西向横向移动、NAT/Pod IP 复用与 BeyondCorp 架构

传统数据中心建立在「护城河与城堡」假设之上：南北向架设防火墙与 VPN，一旦流量进入办公网或生产 VPC（如 `10.0.0.0/8` 私有网段），内部服务便仅凭源 IP 白名单甚至明文通信。在高密度容器编排与多云环境下，这套假设已成为横向渗透的放大器 [[1]](https://csrc.nist.gov/pubs/sp/800/207/final) [[12]](https://spiffe.io/book/)。

### 1.1 东西向横向移动与云原生 IP 地址的身份失格

把四层源 IP 或子网当作鉴权凭据，在云原生基础设施中存在三处硬伤：

1. **单点突破即全网沦陷**：攻击者经钓鱼攻陷终端或借边缘 SSRF 拿到低敏前端容器 Shell 后，只要内部存储与 RPC 端口对 `10.0.0.0/8` 敞开，即可自由实施端口扫描、元数据窃取与横向移动 [[1]](https://csrc.nist.gov/pubs/sp/800/207/final) [[21]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)。
2. **Pod IP 秒级漂移与 SNAT 地址折叠**：在 CNI 高频扩缩容下，高权限 Pod 销毁后 `5 s` 内旧 IP 即可能分配给新拉起的低信任 Pod；防火墙异步收敛的时间差直接造成越权。此外，跨 VPC 或宿主机出口普遍存在 SNAT，目标端 `accept()` 仅见宿主机 IP，同机数百个容器被折叠为单一网络身份。
3. **预置长效密钥把风险转移到落盘配置**：用共享 API Key 或手工签发 `365 d` 静态证书替代 IP 白名单，迫使运维将私钥塞进 K8s `Secret` 或环境变量；一旦快照或日志泄露，攻击者即可在长周期内离线冒充合法服务 [[12]](https://spiffe.io/book/)。

![网络位置白名单难防横向移动而密码学身份逐跳验真](assets/07-spiffe-zero-trust/fig-01.svg)

在生产节点上执行以下两条只读命令，即可定位「源 IP 折叠」与「长效静态凭据」暴露面：

```bash
# 1. 检查宿主机 SNAT / MASQUERADE 规则：容器出向源 IP 被折叠为宿主机网卡地址
nft list ruleset | grep -E 'masquerade|snat' -B 2 -A 2

# 2. 扫描命名空间内静态挂载的 TLS Secret 有效期与 SAN 扩展
kubectl get secrets -n prod-payments --field-selector type=kubernetes.io/tls -o json | \
  jq -r '.items[] | .data["tls.crt"] | @base64d' | \
  openssl x509 -noout -subject -dates -ext subjectAltName
```

### 1.2 BeyondCorp 与 NIST SP 800-207：从网络位置转向逐次请求动态评估

2009 年极光行动暴露办公网隐式信任缺陷后，Google 于 2014–2017 年发表 BeyondCorp 系列论文，确立三条去边界公理 [[2]](https://www.usenix.org/system/files/login/articles/login_dec14_02_ward.pdf) [[3]](https://www.usenix.org/system/files/login/articles/login_spring16_06_osborn.pdf) [[4]](https://www.usenix.org/system/files/login/articles/login_summer17_09_cittadini.pdf)：**所连接的物理或逻辑网络不赋予任何访问特权**；**访问权限唯一取决于对人员身份、受管设备态势或工作负载密码学身份的核验**；**所有访问必须全链路加密并逐请求动态授权**。

NIST SP 800-207 §2.1 将该模型标准化为分离的**策略判定点（PDP，含策略引擎 PE 与策略管理器 PA）**和**策略执行点（PEP）** [[1]](https://csrc.nist.gov/pubs/sp/800/207/final)：

![BeyondCorp 与 NIST SP 800-207 按逐次请求动态评估信任](assets/07-spiffe-zero-trust/fig-02.svg)

南北向与东西向流量统一收敛至四层准入链：

1. **持续信源层**：实时汇聚 IdP 的 OIDC 与 FIDO2 `AAL3` 认证断言（见 [SEC-06](./06-authn-oidc-token.md)）、设备清点库的硬件 `TPM 2.0` 证书与补丁基线 [[3]](https://www.usenix.org/system/files/login/articles/login_spring16_06_osborn.pdf) [[15]](https://trustedcomputinggroup.org/resource/tpm-library-specification/)，以及时区突变与 CVE 风险分。
2. **策略判定层 PDP**：PE 按每次调用的主体身份、资源等级与设备健康度动态计算准入结论，由 PA 下发短周期会话令牌或实时断连指令 [[1]](https://csrc.nist.gov/pubs/sp/800/207/final)。
3. **策略执行层 PEP**：南北向由无 VPN 的身份感知代理（IAP）拦截未验真报文 [[4]](https://www.usenix.org/system/files/login/articles/login_summer17_09_cittadini.pdf)；东西向由 Envoy 或节点级 `ztunnel` 强制双向 mTLS 与 SAN 校验。
4. **零隐式信任资源区**：隐式信任半径收缩至单进程——前端容器即便被远程代码执行攻陷，因无匹配身份也在首跳握手时被 K8s API、核心交易库与 KMS 同步拒止 [[1]](https://csrc.nist.gov/pubs/sp/800/207/final) [[5]](https://www.cisa.gov/zero-trust-maturity-model)。

### 1.3 网络微隔离与密码学工作负载身份的工程分工

按 CISA《Zero Trust Maturity Model v2.0》纵深防御原则 [[5]](https://www.cisa.gov/zero-trust-maturity-model)，三四层 `NetworkPolicy` 与传输层密码学身份互不替代：**三四层微隔离**通过默认拒绝阻断容器对 `169.254.169.254` 元数据地址、宿主机网段及无关端口的扫描包，避免非法流量触发用户态 TLS 握手消耗 CPU（见 [SEC-02](./02-tls-mtls-handshake.md)、[SEC-14](./14-k8s-controlplane-security.md)）；**密码学工作负载身份**则在跨 NAT、多集群与多云专线上提供不可伪造的 `principal` 断言，驱动细粒度授权引擎（见 [SEC-08](./08-iam-rbac-policy.md)）[[6]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md)。

---

## 第 2 章 · SPIFFE 标准与 SPIRE 两级证明：消灭零号机密落盘

跨裸金属与多朵公有云运行时，AWS IAM ARN、GCP Service Account 与 Kubernetes SA 各自割裂。CNCF 毕业项目 **SPIFFE** 与其生产实现 **SPIRE** 统一了异构平台的工作负载命名法与零预置密钥自举机制 [[6]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) [[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/) [[12]](https://spiffe.io/book/)。

### 2.1 SPIFFE ID 命名法与 X.509-SVID / JWT-SVID 密码学契约

每个工作负载由最大长度 `2048 B`、不含查询参数 `?`、片段 `#` 或端口号的标准 URI 唯一标识 [[6]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md)：

$$
\texttt{spiffe://}\underbrace{\texttt{prod-aws.example.internal}}_{\text{信任域 Trust Domain}}\texttt{/}\underbrace{\texttt{ns/payments/sa/checkout-api}}_{\text{域内工作负载路径}}
$$

**信任域（Trust Domain）** 对应一套独立根 CA，生产域与预发域必须硬隔离 [[10]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md)。SPIFFE 定义三类密码学构件：

![X.509-SVID 与 JWT-SVID 按传输层是否透传分场景选型](assets/07-spiffe-zero-trust/fig-03.svg)

协议实现必须严守四项硬约束 [[7]](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) [[8]](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) [[16]](https://datatracker.ietf.org/doc/html/rfc5280)：

1. **直连与网格优先选 `X.509-SVID`（推荐 TTL `3600 s` 即 `1 h`）**：叶子证书 SAN 扩展**必须包含且仅包含唯一 `1` 条 URI 条目**（若塞入 `2` 条 URI SAN，验签端无法判定当前主体）[[7]](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)。验签器忽略 `Subject CN`，强校验 `CA:FALSE` 与 `digitalSignature`，借 TLS 1.3 `CertificateVerify` 私钥签名天然防截获重放 [[24]](https://datatracker.ietf.org/doc/html/rfc8446)。
2. **跨七层代理终止 TLS、消息队列或兑换云 OIDC 角色才用 `JWT-SVID`（推荐 TTL `300 s` 即 `5 min`）**：Bearer 令牌无传输通道绑定，规范强制携带短 `exp` 与精确消费方 `aud` 列表，验签端严禁跳过 `aud` 核验 [[8]](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md)。
3. **`Trust Bundle` 合装 X.509 根与 JWT 公钥并独立刷新（`24–168 h`）**：扩展 RFC 7517 JWK Set 的 `spiffe_sequence` 与 `spiffe_refresh_hint`，仅含公开材料、不含任何私钥字节 [[10]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md)。
4. **用短周期续签替代在线 CRL / OCSP**：将叶子证书压至 `3600 s`，靠摘除注册条目停止续签规避 OCSP 软硬失败风暴（见 [SEC-03](./03-pki-ca-revocation.md)）[[7]](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)。

使用 `openssl` 核验落盘或内存导出的 `X.509-SVID` 合规性：

```bash
# 核验 X.509-SVID 的 3600 s 有效期、CA:FALSE 约束与唯一 1 条 URI SAN
openssl x509 -in /run/spire/certs/svid.0.pem -noout \
  -dates -ext basicConstraints,keyUsage,subjectAltName
# notBefore=Dec  3 12:00:00 2026 GMT  /  notAfter=Dec  3 13:00:00 2026 GMT
# X509v3 Basic Constraints: critical -> CA:FALSE
# X509v3 Key Usage: critical         -> Digital Signature
# X509v3 Subject Alternative Name:   -> URI:spiffe://prod-aws.example.internal/ns/payments/sa/checkout-api
```

### 2.2 破解「零号机密（Secret Zero）」死结：第一级节点证明（Node Attestation）

业务容器想领短期证书，若依赖预置静态 Bootstrap Token 自证身份，偷走这枚「零号机密」即可无限换签短期凭证 [[12]](https://spiffe.io/book/)。SPIRE 用**两级证明链**剪断静态初始密钥：集中式 **SPIRE Server** 管注册表与中间 CA，每节点运行 **SPIRE Agent**；先由硬件或云底座证明「节点是谁」，再由本机内核证明「进程是谁」[[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/)。

第一级 **节点证明** 依据宿主环境采用三类免预置信任根 [[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/)：

1. **裸金属 `TPM 2.0` 硬件证明**：芯片出厂内置不可导出背书密钥（`EK`）或 `DevID` [[15]](https://trustedcomputinggroup.org/resource/tpm-library-specification/)。Agent 在芯片内派生证明密钥 `AK`，Server 用 `EK` 公钥加密挑战（`MakeCredential`），唯有真机 `TPM 2.0` 能 `ActivateCredential` 解密回传，并可联检安全启动 PCR 度量值。
2. **公有云实例身份文档（`aws_iid` / `gcp_iit`）**：AWS 节点经强制 `IMDSv2` 拉取超管签名的实例身份文档 [[21]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)，Server 离线验签并反查 EC2 API 标签且限制首次注册（防克隆重放）。
3. **Kubernetes 投影令牌（`k8s_psat`）**：Kubelet 为 Agent 动态注入绑定 `aud: ["spire-server"]` 且 TTL 仅 `600 s` 的投影令牌 [[14]](https://kubernetes.io/docs/concepts/storage/projected-volumes/)；Server 调 API Server `TokenReview` 核实真实 `node-name` 与 `pod-uid` 后签发节点证书。

### 2.3 内核态无欺骗鉴别：第二级工作负载证明与 `SO_PEERCRED` 机制

按照 SPIFFE Workload API 规范 [[9]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md)，业务容器经本地 Unix Domain Socket（UDS）调用 `FetchX509SVID` 时**无需传递任何密钥或身份参数**，因为 Linux 内核协议栈直接提供不可伪造的调用方进程描述符 [[13]](https://man7.org/linux/man-pages/man7/unix.7.html)：

![节点硬件证明与内核凭据反查消除零号机密落盘](assets/07-spiffe-zero-trust/fig-04.svg)

本机微秒级完成的四步工作负载核验链如下 [[9]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) [[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/) [[13]](https://man7.org/linux/man-pages/man7/unix.7.html)：

1. **内核态 `SO_PEERCRED` 提取**：容器连接 `/run/spire/sockets/agent.sock` 后，`SPIRE Agent` 调用 `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &ucred, &len)`。据 `unix(7)` 手册，内核在握手瞬间填入调用方真实 `pid / uid / gid`，普通容器进程无法伪造 [[13]](https://man7.org/linux/man-pages/man7/unix.7.html)。
2. **`SO_PEERPIDFD` 封堵 PID 回绕竞态**：防止恶意短命进程连接后瞬间退出诱发 `PID` 复用错配，新版 SPIRE 结合内核 `SO_PEERPIDFD`（锁死特定内核 `struct pid` 实例）与进程单调启动时钟戳比对，彻底消除 TOCTOU 窗口 [[13]](https://man7.org/linux/man-pages/man7/unix.7.html)。
3. **Cgroup 与 Kubelet 交叉验真**：Agent 读取 `/proc/<pid>/cgroup` 定位容器 ID，向本机 Kubelet `10250` 安全端口与 CRI 接口核实命名空间、SA、Pod 标签与镜像摘要，产出选择器集（如 `k8s:ns:payments`、`k8s:sa:checkout-api`、`unix:uid:10001`）[[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/)。
4. **交集匹配下发 SVID**：实测选择器满足注册条目**全部**要求（逻辑 `AND`）时，Agent 从本地内存流式返回 `3600 s` SVID、私钥与 `Trust Bundle`；失配直返 `PermissionDenied` [[9]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md)。

注册复合选择器条目并在 `0` 预置密钥容器内拉取 SVID 的实操命令：

```bash
# 1. 注册工作负载条目：正交锁定命名空间、SA、非 root UID 与 Pod 标签（联动 SEC-16 镜像验签）
spire-server entry create \
  -spiffeID spiffe://prod-aws.example.internal/ns/payments/sa/checkout-api \
  -parentID spiffe://prod-aws.example.internal/spire/agent/k8s_psat/prod-eks/4a9c2f10-81e2 \
  -selector k8s:ns:payments -selector k8s:sa:checkout-api \
  -selector unix:uid:10001 -selector k8s:pod-label:app.kubernetes.io/name:checkout-api \
  -x509SVIDTTL 3600 -jwtSVIDTTL 300

# 2. 业务容器内仅凭只读 CSI UDS 套接字领取短期证书至内存文件系统 /dev/shm
spire-agent api fetch x509 -socketPath /run/spire/sockets/agent.sock -write /dev/shm/certs/
```

叠加 `k8s:sa` 与 `unix:uid:10001`（联动 [SEC-10](./10-linux-dac-capabilities.md) 与 [SEC-16](./16-supply-chain-slsa-sigstore.md)）可确保同命名空间内的旁路监控容器或异常 UID 进程无法冒领核心支付身份。

---

## 第 3 章 · 短周期 SVID 规模化续期算术、控制面容灾窗口与 Envoy SDS 热推送

将全集群证书从 `365 d` 压至 `3600 s`（`1 h`），架构评审必须定量回答两个问题：数万 Pod 持续续签是否会打爆 `SPIRE Server` 与 KMS 配额？`SPIRE Server` 故障半小时是否会导致全网断流？

### 3.1 五万实例 SVID 续期负载与冷启动洪峰算术

设活跃工作负载数为 $`W`$，单枚 `X.509-SVID` 生命周期为 $`T_{\text{ttl}}`$（`s`），`SPIRE Agent` 在消耗比例达 $`f \in (0, 1)`$ 时触发异步预刷（默认 $`f = 0.5`$ 即 `1/2 TTL`）。续期间隔 $`T_{\text{renew}} = f \cdot T_{\text{ttl}}`$、稳态平均签发率 $`Q_{\text{steady}}`$、控制面故障容灾窗口 $`T_{\text{grace}}`$ 及整集群在 $`T_{\text{boot}}`$ 内无抖动同步冷启动峰值 $`Q_{\text{burst}}`$ 为：

$$
Q_{\text{steady}} = \frac{W}{f \cdot T_{\text{ttl}}}, \qquad T_{\text{grace}} = (1 - f) \cdot T_{\text{ttl}}, \qquad Q_{\text{burst}} = \frac{W}{T_{\text{boot}}}
$$

运行 `python3 tools/arith.py spiffe_renew 50000 <TTL> 0.5 30`（取 $`W = 50,000`$、$`f = 0.5`$、$`T_{\text{boot}} = 30\text{ s}`$）：

| X.509-SVID 生命周期 $`T_{\text{ttl}}`$ | 续期触发间隔 $`T_{\text{renew}}`$ | 稳态签发速率 $`Q_{\text{steady}}`$ | 控制面容灾窗口 $`T_{\text{grace}}`$ | `30 s` 冷启动峰值 $`Q_{\text{burst}}`$ | 工程适用评注 |
|---|---|---|---|---|---|
| `300 s` (`5 min`) | `150 s` | `333.33 sign/s` | `2.5 min` (`150 s`) | `1666.7 sign/s` | 容灾窗过窄，控制面抖动 `3 min` 即拒连 |
| `900 s` (`15 min`) | `450 s` | `111.11 sign/s` | `7.5 min` (`450 s`) | `1666.7 sign/s` | 仅限极高敏短任务，数据库维护窗偏紧 |
| `1800 s` (`30 min`) | `900 s` | `55.56 sign/s` | `15.0 min` (`900 s`) | `1666.7 sign/s` | 扛得住滚动升级，难容忍人工介入排障 |
| **`3600 s` (`1 h`)** | **`1800 s`** | **`27.78 sign/s`** | **`30.0 min` (`1800 s`)** | **`1666.7 sign/s`** | **工程甜点：开销极微且留足半小时抢修窗** |
| `7200 s` (`2 h`) | `3600 s` | `13.89 sign/s` | `60.0 min` (`3600 s`) | `1666.7 sign/s` | 跨地域弱网优选，失控暴露扩至 `2 h` |

![五万工作负载一小时 SVID 稳态仅需 27.78 次每秒签发](assets/07-spiffe-zero-trust/fig-05.svg)

复算结果给出三条容量铁律：

1. **叶子 SVID 签名必须由内存中间 CA 完成，严禁逐张打穿云 KMS**：`3600 s` 配置下稳态仅 `27.78 sign/s`，不足单核 ECDSA P-256 算力（`> 15,000 sign/s`，见 [SEC-02](./02-tls-mtls-handshake.md)）的 `0.2%`。但若每签一张叶子证书都直调云端 KMS API，`30 s` 整集群冷启动的 `1666.7 sign/s` 洪峰会直接撞穿 KMS 限流线（常见 `1,200–1,500 QPS`，见 [SEC-05](./05-kms-hsm-envelope.md)）引发冷启动自锁。标准分层是由 HSM/KMS 根 CA 每 `24–72 h` 签发 `SPIRE Server` 内存中间 CA，日常与突发叶子签名全部在进程内存内完成 [[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/)。
2. **`1/2 TTL` 续期水线切出 `30.0 min` 容灾缓冲**：Agent 在剩余 `1800 s` 时即异步续签；即便全部 `SPIRE Server` 因存储故障离线，存量 SVID 在未来 `30.0 min` 内依旧有效，东西向流量保持 `100%` 正常（对标 [SEC-04](./04-cert-rotation-outages.md)）。
3. **注入 `±10%`（`±180 s`）随机抖动与批处理削平同步锯齿**：将 `1800 s` 续期时刻打散至 `[1620 s, 1980 s]` 并启用 `BatchNewX509SVID` 合并同节点请求，消除整批扩容带来的周期性脉冲 [[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/)。

### 3.2 零中断热轮换闭环与上游 CA 双根平滑过渡

单张叶子 SVID 与整域根 CA 均遵循无重启过渡闭环 [[10]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md) [[17]](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret)：

![半数周期续期配随机抖动与本地热推实现零重启轮换](assets/07-spiffe-zero-trust/fig-06.svg)

针对最高危的**上游信任根（Root / Intermediate CA）轮换**，SPIRE 以三阶段状态机杜绝 `UNKNOWN_CA` 断流 [[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/)：**Prepare（预备）** 阶段提前生成 `CA_new` 并追加进 `Trust Bundle`（`[CA_old, CA_new]` 并存），等待全网与联邦域完成至少 `2` 轮同步；**Activate（激活）** 阶段切换 `CA_new` 为主签发密钥，存量旧叶子证书仍由 `CA_old` 正常验真；**Prune（修剪）** 阶段待最后一张 `CA_old` 叶子证书自然过期后再摘除 `CA_old`。

### 3.3 Envoy SDS 本地套接字流式热推（告别 `inotify` 半写竞态）

基于磁盘文件 + `inotify` 监听的传统轮换易在先写 `cert.pem`、后写 `key.pem` 的毫秒窗口读到失配密钥对。**Envoy SDS** 直接跨本地 UDS 订阅 `SPIRE Agent` [[9]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) [[17]](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret)：私钥 `0` 落盘，每轮预刷后通过 gRPC 流成对推送并由工作线程原子切换指针，连接 `0` 重置、进程 `0` 重启：

```yaml
static_resources:
  clusters:
    - name: spire_agent
      connect_timeout: 0.25s
      http2_protocol_options: {}
      load_assignment:
        cluster_name: spire_agent
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address: { pipe: { path: /run/spire/sockets/agent.sock } }
    - name: payment_ledger_upstream
      connect_timeout: 1s
      type: STRICT_DNS
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          common_tls_context:
            tls_params: { tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3 }
            tls_certificate_sds_secret_configs:
              - name: "spiffe://prod-aws.example.internal/ns/payments/sa/checkout-api"
                sds_config:
                  resource_api_version: V3
                  api_config_source:
                    api_type: GRPC
                    transport_api_version: V3
                    grpc_services: [{ envoy_grpc: { cluster_name: spire_agent } }]
            validation_context_sds_secret_config:
              name: "spiffe://prod-aws.example.internal"
              sds_config:
                resource_api_version: V3
                api_config_source:
                  api_type: GRPC
                  transport_api_version: V3
                  grpc_services: [{ envoy_grpc: { cluster_name: spire_agent } }]
```

通过管理端口核验 SDS 热更新次数与最近过期秒数：`curl -fsS http://127.0.0.1:15000/stats | grep -E 'sds\..*update_success|days_until_first_cert_expiring'`。

---

## 第 4 章 · 跨集群多云信任域联邦与 Istio Ambient 无代理零信任数据面

扩展至混合多云与数万节点时，必须解决两个架构问题：**多集群如何不共享根 CA 私钥实现互信？数据面如何摆脱每 Pod Sidecar 的内存税？**

### 4.1 跨集群多云信任域联邦（Trust Domain Federation）：零私钥共享互通

将同一把根 CA 签出的中间私钥铺到所有云与预发集群共享 `cluster.local`，会让边缘集群失守瞬间危及核心生产集群。**SPIFFE 信任域联邦**彻底隔离各域签发权 [[10]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md) [[18]](https://spiffe.io/docs/latest/architecture/federation/readme/)：

![跨信任域仅交换公开根证书包即可打通多云双向验真](assets/07-spiffe-zero-trust/fig-07.svg)

AWS（`prod-aws.example.internal`）与 GCP（`prod-gcp.example.internal`）各自持有独立根 CA，全程 `0` 私钥跨域共享：

1. **鉴权 `:8443` Bundle Endpoint**：各域 `SPIRE Server` 在 `:8443` 暴露公开 `Trust Bundle`，采用 `https_web`（公共 Web PKI）或 `https_spiffe`（钉扎对端 Server SPIFFE ID 双向鉴权）防篡改 [[10]](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md) [[18]](https://spiffe.io/docs/latest/architecture/federation/readme/)。
2. **每 `300 s` 自动轮询**：后台定时同步对端最新公钥集，自动跟随对端三阶段根轮换。
3. **`-federatesWith` 按需注入与秒级断交**：仅显式声明联邦关系的入口 Pod 才会收到外部域验签包，且授权策略严格核对完整跨域 URI；外部域一旦失陷，执行 `spire-server federation delete` 即可秒级阻断其全部入向握手 [[18]](https://spiffe.io/docs/latest/architecture/federation/readme/)。

```bash
# 在 GCP 域注册对 AWS :8443 端点的联邦轮询（每 300 s 同步），并按需授权给支付网关条目
spire-server federation create \
  -trustDomain prod-aws.example.internal \
  -bundleEndpointURL https://spire-bundle.prod-aws.example.com:8443 \
  -bundleEndpointProfile https_spiffe \
  -endpointSPIFFEID spiffe://prod-aws.example.internal/spire/server \
  -trustDomainBundlePath /tmp/prod-aws-bootstrap.bundle -trustDomainBundleFormat spiffe

spire-server entry update -entryID 7c8e91a0-33b1-4d92-9f1a-001122334455 \
  -spiffeID spiffe://prod-gcp.example.internal/ns/payments/sa/pay-gateway \
  -parentID spiffe://prod-gcp.example.internal/spire/agent/gcp_iit/proj-prod/instance-09 \
  -selector k8s:ns:payments -selector k8s:sa:pay-gateway \
  -federatesWith spiffe://prod-aws.example.internal
```

### 4.2 告别 Sidecar 资源税：Istio Ambient `ztunnel` 与 HBONE 四层隧道

五万 Pod 规模下，每 Pod 伴生 Envoy Sidecar 会额外消耗 `3–5 TiB` 内存，且伴随 Job 退出挂起与 CVE 重启风暴。Istio Ambient 将四层安全与七层路由解耦，下沉至每节点单实例 Rust 守护进程 **`ztunnel`** [[19]](https://istio.io/latest/docs/ambient/architecture/) [[20]](https://istio.io/latest/docs/ambient/architecture/hbone/)：

![Istio Ambient ztunnel 在节点四层透明建立 HBONE 双向隧道](assets/07-spiffe-zero-trust/fig-08.svg)

1. **命名空间透明劫持（`0 Sidecar`）**：`istio-cni` 在业务 Pod `netns` 内配置重定向套接字，业务容器零侵入、升级零重启。
2. **节点代领但按 Pod 隔离私钥（省内存 `> 70%`）**：`ztunnel` 依据源 Pod UID 仅申领并隔离驻留本机真实运行 Pod 的专属 `X.509-SVID`，绝不混用节点级粗粒度证书，代理层内存直降 `> 70%` [[19]](https://istio.io/latest/docs/ambient/architecture/)。
3. **`15008` 端口 HBONE 隧道**：跨节点流量统一经 **`15008` 端口**建立强制 TLS 1.3 双向 mTLS + HTTP/2 `CONNECT` 多路复用隧道 [[20]](https://istio.io/latest/docs/ambient/architecture/hbone/)。
4. **四层 SAN 默认拒绝 + 按需 `Waypoint`**：`ztunnel` 解包时核验 URI SAN 执行 L4 策略（失配返 `403` 拒止）；需七层 HTTP/gRPC 鉴权时再按需部署 `Waypoint` 代理 [[19]](https://istio.io/latest/docs/ambient/architecture/)。

生产命名空间强制双向 mTLS 与默认拒绝策略模板：

```yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default-strict-mtls, namespace: payments }
spec: { mtls: { mode: STRICT } }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: deny-all-by-default, namespace: payments }
spec: {}
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: allow-order-to-ledger, namespace: payments }
spec:
  selector: { matchLabels: { app.kubernetes.io/name: payment-ledger } }
  action: ALLOW
  rules:
    - from:
        - source:
            principals:
              - "prod-gcp.example.internal/ns/payments/sa/pay-gateway"
              - "prod-aws.example.internal/ns/orders/sa/order-svc"
      to: [{ operation: { ports: ["8443"] } }]
```

---

## 第 5 章 · 公开边界失守与网格证书中断案例复盘（2014–2026）

迷信网络边界会让单点漏洞演变为全局沦陷，而缺乏容灾缓冲与双根重叠的零信任控制面则会把生产网瞬间锁死。

![五起公开边界失守与网格中断事故确立零信任韧性铁律](assets/07-spiffe-zero-trust/fig-09.svg)

### 5.1 Google BeyondCorp 去边界演进（`2014–2019`）

极光行动表明员工终端一旦中招，传统企业 VPN 会沦为直通研发与生产网的跳板 [[2]](https://www.usenix.org/system/files/login/articles/login_dec14_02_ward.pdf)。Google 于 `2014–2019` 年公开 BeyondCorp 完整改造：取消办公网段特权，以访问代理（Access Proxy）配合 `TPM 2.0` 终端设备证书与实时清点库完成逐次准入，奠定 NIST SP 800-207 工业蓝本 [[1]](https://csrc.nist.gov/pubs/sp/800/207/final) [[3]](https://www.usenix.org/system/files/login/articles/login_spring16_06_osborn.pdf) [[4]](https://www.usenix.org/system/files/login/articles/login_summer17_09_cittadini.pdf)。

### 5.2 Capital One 云元数据 SSRF 跳板失陷（`2019.07`）与 `IMDSv2`

2019 年 7 月披露的 Capital One 事件中，攻击者借边缘 WAF 的 SSRF 漏洞请求 `http://169.254.169.254/latest/meta-data/iam/security-credentials/`，盗走整机 EC2 IAM 临时密钥横向读取 S3 数据 [[21]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)。AWS 随后推出 **`IMDSv2`**，要求先发 `PUT` 获取默认 `hop limit = 1` 且 TTL `≤ 21600 s` 的会话令牌防跨跳代理 [[21]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)；容器侧更需借 SPIRE 内核 `SO_PEERCRED` 证明将云权限从粗粒度「节点角色」收敛至单个业务 Pod。

### 5.3 SolarWinds 与「黄金 SAML」签名根失守（`2020.12`）

2020 年 12 月 CISA `AA20-352A` 通报指出，攻击者突破本地边界后盗出本地 AD FS 签名私钥，离线伪造「黄金 SAML」令牌接管云端资源并潜伏逾 `9` 个月 [[22]](https://www.cisa.gov/news-events/alerts/2020/12/13/active-exploitation-solarwinds-software)。这警示根签名私钥严禁以软件态裸露，必须锁入 HSM/KMS，且跨云与本地机房之间必须采用零私钥共享的 `Trust Bundle` 联邦 [[18]](https://spiffe.io/docs/latest/architecture/federation/readme/)。

### 5.4 微服务网格内部 PKI 非重叠过期断流（`2023.02` 前后系列故障）

全网开启 `STRICT` mTLS 后，内部 CA 成为单点命门。2023 年初（如 Spotify 2023 年 1 月末流量与证书基础设施中断复盘及同期多起默认 `365 d` 网格根证书到期事故），多个团队虽开启了 `1 h` 叶子证书自动续签，却因**中间或根 CA 到期时未执行双根重叠预热（Prepare-Activate-Prune）**，导致新旧链切换瞬间全网东西向握手齐报 `CERTIFICATE_VERIFY_FAILED` [[23]](https://engineering.atspotify.com/2023/03/incident-report-spotify-outage-on-january-24-2023/)。零信任运维必须为内部 `Trust Bundle` 根证书配置 `< 30 d` 强告警，并严守 `1/2 TTL` 本地缓存宽限窗 [[11]](https://spiffe.io/docs/latest/spire-about/spire-concepts/)。

---

## 第 6 章 · Runbook：零信任工作负载身份、SPIRE 控制面与联邦高可用加固清单

推进 `STRICT` 双向 mTLS 切换、扩容 `SPIRE` 控制面或处置东西向握手拒连时，逐项核对以下 12 条量化门禁：

- [ ] **清零网段隐式放行与长效静态 TLS Secret**：执行 `kubectl get secrets -A --field-selector type=kubernetes.io/tls` 与 `nft list ruleset`；判定阈值：核心命名空间仅凭 `10.0.0.0/8` 等源 IP 放行的接口数 `= 0`，手工挂载且 `TTL > 7 d` 的内部客户端证书数 `= 0`；超标项限期迁入 SPIFFE 动态签发。
- [ ] **X.509-SVID 唯一 URI SAN 与扩展强校验**：抽检证书 `openssl x509 -in svid.pem -noout -ext basicConstraints,keyUsage,subjectAltName`；判定阈值：`CA:FALSE`、含且仅含**唯一 `1` 条** `spiffe://` URI SAN、`TTL ≤ 14400 s`（标准 `3600 s`），代码 `0` 处匹配 `Subject CN`；违例立即修正签发模板。
- [ ] **JWT-SVID 受众 `aud` 必填与短周期门禁**：核查跨七层代理或消息队列的 `JWT-SVID`；判定阈值：`exp - iat ≤ 300 s`（`5 min`），`aud` 精确指定目标服务 URI，跳过 `aud` 校验的接口数 `= 0`；可建直连隧道处一律改用 `X.509-SVID`。
- [ ] **节点证明去静态 Token 与 `IMDSv2` / `PSAT` 加固**：核查 `SPIRE Agent` 配置与云主机元数据；判定阈值：生产禁用静态 `join_token`，K8s 启用 `TTL ≤ 600 s` 的 `k8s_psat`，AWS 强制 `IMDSv2`（`hop limit = 1`），裸金属启用 `TPM 2.0` 证明；不合规节点立即收紧配置。
- [ ] **工作负载复合选择器与 UDS 只读挂载审计**：导出 `spire-server entry show -output json`；判定阈值：核心条目至少绑定 `≥ 2` 项正交选择器（`k8s:ns` + `k8s:sa` + `unix:uid`），经 `spire-csi-driver` 只读挂载 UDS 套接字，开启 `SO_PEERPIDFD` 防 PID 回绕。
- [ ] **续期吞吐、冷启动峰值与内存中间 CA 复算**：扩容前运行 `python3 tools/arith.py spiffe_renew <实例数> <TTL> 0.5 30`；判定阈值：`SPIRE Server` 稳态 CPU `< 30%`，叶子签名 `100%` 由内存中间 CA 完成（禁逐张直调云 KMS），开启 `±10%` 抖动与 `BatchNewX509SVID`。
- [ ] **控制面断联 `30 min` 混沌容灾演练**：在预发阻断 Agent 至 Server `:8081` 端口 `20 min`（小于 `3600 s` 的 `1/2 TTL = 30.0 min` 窗口）；判定阈值：期间东西向 mTLS 成功率保持 `100%`，且 `5 min` 内准确触发 `spire_agent_svid_renew_failure_total` 告警。
- [ ] **Envoy SDS 本地热推零断流压测**：以 `5,000 QPS` 压测并将测试条目 TTL 压至 `120 s` 连续跑 `10` 轮续签；判定阈值：`sds.*.update_success` 正常递增，进程重启 `= 0`，握手失败与断连率 `= 0.00%`，磁盘私钥文件数 `= 0`。
- [ ] **Root / Intermediate CA 双根平滑轮换监控**：巡检 `spire-server bundle show` 中根与中间 CA 的 `notAfter`；判定阈值：`< 30 d` 触发 P1 告警，新根须提前 `≥ 24 h` 进入 Prepare 分发双根 Bundle，旧根停签满 `2 × 最大叶子 TTL` 后再 Prune 摘除。
- [ ] **跨云信任联邦零私钥共享与秒级断交演练**：审计多集群 CA 拓扑；判定阈值：跨环境共享 CA 私钥数 `= 0`，`:8443` 联邦端点启用鉴权且轮询 `≤ 300 s`；演练 `federation delete` 后外部域新握手在 `1` 个周期内 `100%` 拒止，本域流量 `0` 抖动。
- [ ] **`PeerAuthentication: STRICT` 灰度切换门禁**：切严格模式前在 `PERMISSIVE` 下观察 `connection_security_policy="none"` 满 `48 h`；判定阈值：正常业务明文入向流量降为 `0%`（Kubelet 探针已完成重写）后再切 `STRICT` 并启用默认拒绝 `AuthorizationPolicy`。
- [ ] **Istio Ambient `ztunnel` 与 `15008` 隧道巡检**：定期运行 `istioctl ztunnel-config certificates`；判定阈值：本机活跃 Pod 的 `X.509-SVID` 剩余有效期均 `> 25% TTL`，`ztunnel` 内存无泄漏且业务端口无绕过隧道的明文监听。

---

## 延伸阅读

- 关于双向 mTLS 握手中 ECDSA P-256 / Ed25519 签名的微秒级 CPU 预算、TLS 1.3 `CertificateVerify` 防重放细节与会话复用风险，回看 [SEC-02｜TLS 1.3 与双向 mTLS 工程](./02-tls-mtls-handshake.md)；关于为什么短周期 SVID 能彻底规避 CRL 膨胀与 OCSP 软硬失败风暴，对照 [SEC-03｜内部 PKI 与吊销雪崩](./03-pki-ca-revocation.md) 与 [SEC-04｜全自动证书生命周期](./04-cert-rotation-outages.md)。
- `SPIRE Server` 上游根密钥的硬件 HSM 保护边界与防冷启动 KMS 限流锁死详见 [SEC-05｜硬件安全模块与信封加密](./05-kms-hsm-envelope.md)；南北向人员登录的 OIDC / FIDO2 防钓鱼鉴权见上一篇 [SEC-06｜认证协议与令牌风控](./06-authn-oidc-token.md)。
- 拿到经密码学验真的 `spiffe://` 主体身份后，如何在七层网关或微服务内执行 RBAC / ABAC / Zanzibar 细粒度鉴权并把 OPA 评估延迟压在亚毫秒级，接着阅读下一篇 [SEC-08｜细粒度授权与策略引擎](./08-iam-rbac-policy.md)；如何进一步用 SPIFFE `JWT-SVID` 向 HashiCorp Vault 免静态密钥换取动态数据库凭据，见 [SEC-09｜动态凭据与机密管理高可用](./09-secrets-vault-ha.md)；Kubernetes API Server 控制面与 `169.254.169.254` 元数据封堵详见 [SEC-14｜Kubernetes 控制面安全加固](./14-k8s-controlplane-security.md)。
- 本篇 `spiffe_renew` 稳态签发与冷启动突发公式已收录于 [SEC-22｜安全工程算术速查](./22-security-arithmetic.md) 第 3 章；线上网格证书过期断流与信任域应急断交排障卡见 [SEC-21｜安全与韧性 Runbook 总表](./21-security-runbook-index.md)。

## 参考文献

[1] S. Rose, O. Borchert, S. Mitchell, S. Connelly. *NIST Special Publication 800-207: Zero Trust Architecture* (2020) [https://csrc.nist.gov/pubs/sp/800/207/final](https://csrc.nist.gov/pubs/sp/800/207/final)
[2] R. Ward, B. Beyer. *BeyondCorp: A New Approach to Enterprise Security*, USENIX `;login:` Vol. 39, No. 6 (2014) [https://www.usenix.org/system/files/login/articles/login_dec14_02_ward.pdf](https://www.usenix.org/system/files/login/articles/login_dec14_02_ward.pdf)
[3] B. Osborn, J. McWilliams, B. Beyer, M. Saltonstall. *BeyondCorp: Design to Deployment at Google*, USENIX `;login:` Vol. 41, No. 1 (2016) [https://www.usenix.org/system/files/login/articles/login_spring16_06_osborn.pdf](https://www.usenix.org/system/files/login/articles/login_spring16_06_osborn.pdf)
[4] L. Cittadini, B. Spear, B. Beyer, M. Saltonstall. *BeyondCorp: The Access Proxy*, USENIX `;login:` Vol. 42, No. 2 (2017) [https://www.usenix.org/system/files/login/articles/login_summer17_09_cittadini.pdf](https://www.usenix.org/system/files/login/articles/login_summer17_09_cittadini.pdf)
[5] CISA. *Zero Trust Maturity Model Version 2.0* (2023) [https://www.cisa.gov/zero-trust-maturity-model](https://www.cisa.gov/zero-trust-maturity-model)
[6] CNCF SPIFFE Project. *The SPIFFE Identity and Verifiable Identity Document Specification (SPIFFE-ID)* (2024) [https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md)
[7] CNCF SPIFFE Project. *SPIFFE X.509-SVID Specification* (2024) [https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)
[8] CNCF SPIFFE Project. *SPIFFE JWT-SVID Specification* (2024) [https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md)
[9] CNCF SPIFFE Project. *SPIFFE Workload API Specification* (2024) [https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md)
[10] CNCF SPIFFE Project. *SPIFFE Trust Domain and Bundle Specification* (2024) [https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md)
[11] CNCF SPIFFE/SPIRE Project. *SPIRE Concepts: Architecture, Node & Workload Attestation* (2025) [https://spiffe.io/docs/latest/spire-about/spire-concepts/](https://spiffe.io/docs/latest/spire-about/spire-concepts/)
[12] E. Gilman et al. *Solving the Bottom Turtle — A SPIFFE Way to Establish Trust in Your Infrastructure via Universal Identity* (2020) [https://spiffe.io/book/](https://spiffe.io/book/)
[13] Linux Programmer's Manual. *unix(7) — Sockets for Local Interprocess Communication (SO_PEERCRED, SO_PEERPIDFD)* (2024) [https://man7.org/linux/man-pages/man7/unix.7.html](https://man7.org/linux/man-pages/man7/unix.7.html)
[14] Kubernetes Documentation. *Projected Volumes & ServiceAccountTokenProjection* (2025) [https://kubernetes.io/docs/concepts/storage/projected-volumes/](https://kubernetes.io/docs/concepts/storage/projected-volumes/)
[15] Trusted Computing Group (TCG). *Trusted Platform Module Library Specification, Family "2.0"* (2024) [https://trustedcomputinggroup.org/resource/tpm-library-specification/](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
[16] D. Cooper et al. *RFC 5280: Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile* (2008) [https://datatracker.ietf.org/doc/html/rfc5280](https://datatracker.ietf.org/doc/html/rfc5280)
[17] Envoy Proxy Documentation. *Secret Discovery Service (SDS) & Dynamic TLS Certificate Rotation* (2025) [https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret)
[18] CNCF SPIFFE/SPIRE Documentation. *Federation of SPIFFE Trust Domains & Bundle Endpoints* (2025) [https://spiffe.io/docs/latest/architecture/federation/readme/](https://spiffe.io/docs/latest/architecture/federation/readme/)
[19] Istio Project. *Ambient Mode Architecture: ztunnel and Waypoint Proxies* (2025) [https://istio.io/latest/docs/ambient/architecture/](https://istio.io/latest/docs/ambient/architecture/)
[20] Istio Project. *HBONE (HTTP-Based Overlay Network Environment) Protocol Specification* (2025) [https://istio.io/latest/docs/ambient/architecture/hbone/](https://istio.io/latest/docs/ambient/architecture/hbone/)
[21] C. Schmidt (AWS Security Blog). *Defense in Depth — Open Firewalls, Reverse Proxies, SSRF Vulnerabilities, and Enhancements to the EC2 Instance Metadata Service (IMDSv2)* (2019) [https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)
[22] CISA. *Alert AA20-352A: Advanced Persistent Threat Compromise of Government Agencies, Critical Infrastructure, and Private Sector Organizations* (2020) [https://www.cisa.gov/news-events/alerts/2020/12/13/active-exploitation-solarwinds-software](https://www.cisa.gov/news-events/alerts/2020/12/13/active-exploitation-solarwinds-software)
[23] Spotify Engineering. *Incident Report: Certificate & Traffic Infrastructure Outage on January 24, 2023* (2023) [https://engineering.atspotify.com/2023/03/incident-report-spotify-outage-on-january-24-2023/](https://engineering.atspotify.com/2023/03/incident-report-spotify-outage-on-january-24-2023/)
[24] E. Rescorla. *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3* (2018) [https://datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446)

---

上一篇：[SEC-06｜身份与机密｜认证协议与令牌风控：OAuth 2.1/OIDC、JWT 无状态吊销悖论、JWKS 缓存击穿与 FIDO2 硬件鉴权](./06-authn-oidc-token.md) · [目录](./README.md) · 下一篇：[SEC-08｜身份与机密｜细粒度授权与策略引擎：RBAC/ABAC/Zanzibar 关系模型、云 IAM 提权路径收敛与 OPA 评估延迟治理](./08-iam-rbac-policy.md)
