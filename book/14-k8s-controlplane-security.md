# SEC-14｜云原生与供应链｜Kubernetes 控制面安全加固：API Server 认证鉴权链、etcd 静态加密、Pod 安全标准与元数据 SSRF 封堵

> 🎯 **这篇文档解决什么问题**：Kubernetes 默认安装配置优先保障开箱连通性：未收紧的匿名访问曾让公网控制台沦为免密跳板；日常分发的 `system:masters` 客户端证书在源码层硬编码绕过全部 RBAC，且外泄后除轮换集群根 CA 外无法吊销；`etcd` 默认仅对 `Secret` 做等价于明文的 Base64 编码落盘；而未开启 `Restricted` 基线与元数据（`169.254.169.254`）封堵的容器，只需一个普通 SSRF 就能盗走宿主机 IAM 临时密钥。本文沿着信任根与身份、最小权限与隔离、供应链与变更可信、检测响应与防自锁四道闸门，拆解 API Server 鉴权链、`etcd` KMS v2 信封加密、Pod 安全准入与 IMDSv2 纵深封堵的工程加固与量化算术。
>
> 使用方式：新建或审计生产集群的工程师按第 1→2→3 章核查启动参数并用 `python3 tools/arith.py spiffe_renew` 与 `kms_envelope` 复算签名与解密峰值；负责多租户隔离与云上安全的架构师重点读第 4→5 章；线上正处置凭据外泄或节点失陷的值班 SRE 直接跳至第 5.3 节止血树与第 6 章 Runbook。文中特性与安全规范核对于 2026 年 12 月。

## 导读 · 先给结论

`kube-apiserver` 与 `etcd` 将全集群编排权与机密资产集中到了单一控制平面，一旦认证短路、节点鉴权失守或云元数据未封堵，单点漏洞就会在数秒内放大为全局沦陷。守住生产控制面必须立下四条硬边界：

1. **废除 `system:masters` 日常证书，人类与工作负载身份全部收敛进短周期可撤销令牌**：X.509 证书中的 `O = system:masters` 在鉴权链前端硬编码直接放行，无视 RBAC 且不支持 CRL/OCSP 吊销，外泄只能轮换集群 Root CA [[4]](https://kubernetes.io/docs/setup/best-practices/certificates/)；人类运维必须切至 `900 s–3,600 s` 的 OIDC 短令牌，Pod 全面启用 `3,600 s`（`2,880 s` 自动续期）且强绑 Pod UID 的 `TokenRequest` 投射卷 [[6]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/1205-bound-service-account-tokens)。
2. **用 `Node` 鉴权图与 `NodeRestriction` 锁死失陷节点的横向爆炸半径**：单节点失陷后，`Node` 鉴权器实时校验 `Node → Pod → Secret` 内存引用图，仅允许读取本机已调度 Pod 关联的 `Secret`，跨节点机密一律返回 `403 Forbidden` [[9]](https://kubernetes.io/docs/reference/access-authn-authz/node/)；配合 `NodeRestriction` 禁改 `node-role.kubernetes.io/*` 标签，阻断诱骗高权 Pod 调度的提权路径 [[10]](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#noderestriction)。
3. **淘汰 `etcd` 明文落盘与 KMS v1 解密风暴，切换 KMS v2 单种子派生架构**：Base64 仅是可逆编码 [[13]](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)；KMS v1 逐对象解密在 `3` 台 API Server 冷加载 `12,000` 个 `Secret` 时会打出 `3,600 QPS`（是假设配额 `1,500 QPS` 的 `240.0%`），而 KMS v2 用进程内 `256-bit` Seed DEK 经 `HKDF-SHA-256` 本地派生 `32 B` 子密钥，将 `3 s` 冷启动压至 `1 QPS`（占配额约 `0.07%`），峰值压低 `3,600` 倍 [[14]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/3299-kms-v2-improvements)。
4. **强制命名空间 `Restricted` 基线，并用 `IMDSv2`（`Hop Limit = 1`）加网络策略双锁元数据 SSRF**：内置 Pod Security Admission 零外部延迟拦截 `privileged`、`hostNetwork`、`hostPID` 与 `hostPath` 逃逸通道 [[18]](https://kubernetes.io/docs/concepts/security/pod-security-standards/)；宿主机切 `IMDSv2` 并将 IP 跳数上限设为 `1`（经容器路由减为 `0` 自动丢包），叠加 `NetworkPolicy` 封禁 `169.254.169.254/32` 根绝云凭据盗取 [[22]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)。

---

## 第 1 章 · API Server 认证与超管陷阱：匿名降级、X.509 `system:masters` 不可吊销后门与 Bound SA 令牌算术

任何发往 Kubernetes 控制面的请求在 `kube-apiserver`（默认 `6443` 端口）完成 TLS 握手后，都必须串行穿过四道安全关卡 [[1]](https://kubernetes.io/docs/concepts/security/controlling-access/)。看清各关卡内部的“或（OR）”短路与“与（AND）”串联语义，是排查越权根因的起点。

### 1.1 `kube-apiserver` 四阶段访问控制流水线的“或/与”布尔语义

![API Server 四道关卡任一早退都会放大越权面](assets/14-k8s-controlplane-security/fig-01.svg)

设服务端启用了 $`m`$ 个认证器 $`\{A_1, \dots, A_m\}`$、$`k`$ 个鉴权器 $`\{Z_1, \dots, Z_k\}`$ 与 $`r`$ 个准入控制器 $`\{C_1, \dots, C_r\}`$，请求放行判据写作：

$$\text{Decision}(req) = \left(\bigvee_{i=1}^{m} A_i(req)\right) \;\wedge\; \left(\bigvee_{j=1}^{k} Z_j(req)\right) \;\wedge\; \left(\bigwedge_{l=1}^{r} C_l(req)\right)$$

1. **认证链（AuthN，`OR` 短路）**：逐个尝试已启用的认证器（X.509 客户端证书、ServiceAccount Bearer Token、OIDC 令牌等，API Server 不保证先后顺序）[[3]](https://kubernetes.io/docs/reference/access-authn-authz/authentication/)。任一插件通过即绑定 `User` 与 `Groups`；若全部未匹配且未关闭 `--anonymous-auth`（默认 `true`），请求不会直接返回 `401`，而会被赋予 `system:anonymous` 用户与 `system:unauthenticated` 组继续流向鉴权链。
2. **鉴权链（AuthZ，`OR` 短路）**：标准配置 `--authorization-mode=Node,RBAC`（及可选 `Webhook`）按序求值。前序模块返回 `NoOpinion` 则继续询问下一个；任一模块明确返回 `Allow` 或 `Deny` 即立刻采用该结论、不再询问后续模块，全部无意见也按拒绝处理，返回 `403 Forbidden`。
3. **准入控制链（Admission，`AND` 串联）**：先串行执行变更准入（如 `DefaultTolerationSeconds`、Mutating Webhook），Schema 校验后再执行验证准入（如 `NodeRestriction`、内置 PSS、原生 CEL 与 Webhook）。哪怕前两步拥有超管身份，任一准入插件否决即中止写操作，不会落盘 `etcd`（按第 3 章启用 KMS v2 后，放行的对象以 `AES-GCM` 加密写入）。

### 1.2 【公开事故·媒体报道】匿名访问陷阱与 2018 年 Tesla Kubernetes 控制台未授权入侵

当默认开启的匿名身份遇上错误放宽的 `ClusterRoleBinding`，或集群内反向代理以高权 ServiceAccount 替外部未认证流量代发请求时，控制面大门便直接洞开。2018 年公开披露的 Tesla 云上 Kubernetes 控制台入侵事件 [[2]](https://www.wired.com/story/cryptojacking-tesla-amazon-cloud/) 展示了典型失陷链：据研究方 RedLock 披露，Tesla 的 Kubernetes 管理控制台没有口令保护、任何人都能访问，其中一个 Pod 里暴露了通往 Tesla AWS 环境的登录凭据，该环境含一个似乎存放车辆、地图与遥测数据的 S3 桶；攻击者借此部署基于 Stratum 协议的挖矿脚本，自建矿池服务器、走非常用端口与 SSL 加密通信，并藏在 Cloudflare 免费代理之后以躲避检测。研究方没有调查数据是否被取走；Tesla 声明数小时内修复，影响限于内部工程测试车，初步调查未发现客户隐私或车辆安全受损。

现代集群虽仅通过 `system:public-info-viewer` 向匿名身份开放健康探针，但匿名请求默认开启，一旦误绑 `system:anonymous` 或 `system:unauthenticated` 就会直接放行，NSA/CISA 加固指南因此建议以 `--anonymous-auth=false` 关闭匿名请求 [[11]](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF) [[12]](https://www.cisecurity.org/benchmark/kubernetes)。除必须锁死 `kubelet` 的 `--anonymous-auth=false`（封堵 `10250` 端口未授权远程执行）外，必须将 API Server 匿名权限巡检纳入日常门禁：

```bash
# 1. 模拟匿名用户探测核心资源列表权限（预期全部输出 no）
for res in pods secrets nodes clusterroles namespaces; do
  printf "%-15s -> " "$res" && kubectl auth can-i list "$res" --as=system:anonymous -A
done

# 2. 揪出任何授予 system:anonymous 或 system:unauthenticated 的非公开 RBAC 绑定
kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '
  .items[]
  | select(.metadata.name != "system:public-info-viewer" and .metadata.name != "system:discovery")
  | select(.subjects[]? | .name == "system:anonymous" or .name == "system:unauthenticated")
  | "\(.kind)/\(.metadata.namespace // "<cluster>")/\(.metadata.name) -> roleRef=\(.roleRef.name)"'
```

### 1.3 X.509 `system:masters` 硬编码后门：为什么删光 RBAC 也拦不住一张泄露的 `admin.conf`？

不少团队将 `kubeadm init` 生成的管理员 kubeconfig 拷给多名工程师日常使用，误以为员工离职时删掉 `ClusterRoleBinding` 即可回收权限。对 v1.28 及以前 kubeadm 的 `/etc/kubernetes/admin.conf`、以及 v1.29 起单独生成的 `/etc/kubernetes/super-admin.conf`，这是致命误区；v1.29 起 `admin.conf` 改为 `O = kubeadm:cluster-admins`，经 `ClusterRoleBinding` 获得 `cluster-admin`，删绑定即可回收 [[4]](https://kubernetes.io/docs/setup/best-practices/certificates/)。解开该客户端证书可见其有效期与组织字段：

```bash
kubectl config view --raw -o jsonpath='{.users[0].user.client-certificate-data}' \
  | base64 -d | openssl x509 -noout -subject -dates
# subject=O = kubeadm:cluster-admins, CN = kubernetes-admin   <-- v1.29 起；v1.28 及以前为 O = system:masters，v1.29 起 super-admin.conf 为 O = system:masters, CN = kubernetes-super-admin
# notAfter=Dec  3 00:00:00 2027 GMT   <-- kubeadm 默认有效期长达 365 d
```

在 X.509 认证器中，`O` 字段直接映射为用户组 `system:masters`。而 `kube-apiserver` 组装鉴权链时（源码 `pkg/kubeapiserver/authorizer/reload.go`），会在 `Node`、`RBAC`、`Webhook` 等所有配置的鉴权器之前固定插入一个超级组鉴权器——只要 `Groups` 含 `"system:masters"`，立即返回 `DecisionAllow`，RBAC 与鉴权 Webhook 都不会被询问 [[4]](https://kubernetes.io/docs/setup/best-practices/certificates/)。

![X.509 硬编码超级组绕过 RBAC 且无法单吊销](assets/14-k8s-controlplane-security/fig-02.svg)

这使 `system:masters` 具备三重不可逆风险：① 完全绕过 RBAC，即便删掉 `cluster-admin` 绑定，持证者仍对全集群资源拥有 `100%` 读写权；② 无单张吊销机制，`kube-apiserver` 的 `--client-ca-file` 不支持 CRL 轮询与 OCSP 查询，在 `365 d` 有效期内无法单独废止；③ 唯一止血手段是轮换集群客户端 Root CA，重签全量组件与节点证书并滚动重启全部 `kube-apiserver` 与 `kubelet`。

工程准则是：将含 `system:masters` 的 `super-admin.conf` 锁入离线保险库作为破窗凭据，日常 `0` 分发；所有人类管理员统一接入企业 OIDC，签发有效期 `900 s–3,600 s` 的短令牌，并在 API Server 强制加上 `--oidc-username-prefix=oidc:` 与 `--oidc-groups-prefix=oidc:` 防止组名伪造 [[3]](https://kubernetes.io/docs/reference/access-authn-authz/authentication/)，使 `100%` 操作受 RBAC 约束，人员变动在 IdP 封禁后无需动集群 CA 即可止血。

### 1.4 从永不过期 Secret 到 `TokenRequest` 投射卷：Bound SA 令牌机制与签名负载算术

在 `v1.21` 前，每个 `ServiceAccount` 自动生成的静态 `Secret` 令牌永不过期、无受众（`aud`）限制且删 Pod 后依然有效 [[7]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/2799-reduction-of-secret-based-service-account-token)。自 `v1.22+` 启用 KEP-1205 Bound ServiceAccount Token [[6]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/1205-bound-service-account-tokens) 并在 `v1.24+` 停发静态令牌 `Secret` 后，Pod 凭据全面转向由 `TokenRequest` API 签发（`ES256/RS256` 签名）并挂载于内存 `tmpfs` 的投射卷（Projected Volume）：

![TokenRequest 将工作负载令牌锁死在 3,600 s 内](assets/14-k8s-controlplane-security/fig-03.svg)

容器内 `/var/run/secrets/kubernetes.io/serviceaccount/token` 载荷包含三重强绑定 [[8]](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)：

```json
{
  "aud": ["https://kubernetes.default.svc.cluster.local"],
  "exp": 1796303400,
  "iat": 1796299800,
  "kubernetes.io": {
    "namespace": "payments",
    "pod": { "name": "checkout-7d9c8b6f4-x9k2m", "uid": "e4a1f8c2-91b0-4d3e-8f7a-2c5b6d8e9012" },
    "serviceaccount": { "name": "checkout-sa", "uid": "3b9d20a4-7c12-4a88-b105-9f0e1d2c3b4a" }
  },
  "sub": "system:serviceaccount:payments:checkout-sa"
}
```

1. **时间绑定（`3,600 s` 寿命，`80%` 自动续期）**：投射卷 `expirationSeconds` 默认 `3600`（下限 `600 s`）；但 ServiceAccount 准入自动注入的 `kube-api-access` 卷写的是 `3607`，而 `kube-apiserver` 的 `--service-account-extend-token-expiration` 默认 `true`，会把这类令牌的实际有效期延长到最长 `1` 年，要让外泄令牌约 `1 h` 内过期需显式关闭该参数；节点 `kubelet` 在到达 `80%` 寿命（`2,880 s`）时调用 `TokenRequest` 后台刷新并原子替换 `tmpfs` 符号链接，磁盘 `0` 残留。
2. **Pod UID 存活绑定（删 Pod 即刻吊销）**：API Server 验证令牌时实时核对 `kubernetes.io/pod/uid` 在 `etcd` 中的存活状态；一旦删除失陷 Pod，外泄令牌无需苦等过期即刻作废。
3. **受众绑定（`aud` 防跨系统重放）**：面向 Vault 或云 STS 的投射卷显式指定专用 `audience`（如 `"sts.amazonaws.com"`），即使外泄也无法回打 `kube-apiserver`；无需调 API 的普通业务 Pod 统一设 `automountServiceAccountToken: false`。

以 `24,000` 个业务 Pod、令牌寿命 `3,600 s`、`80%`（`0.8`）水位续期、业务请求 `80,000 QPS`、`3` 台 API Server（`600 s` 公钥缓存）及 `60 s` 突发重连窗口代入 `tools/arith.py` 复算：

```bash
$ python3 tools/arith.py spiffe_renew 24000 3600 0.8 60
renew every 2880 s, steady 8.33 sign/s, boot burst 400.0 sign/s

$ python3 tools/arith.py jwt_window 24000 80000 3600 3 600
mean exposure 1800.0 s, IdP 6.67 QPS (11991.0x vs introspection)
```

即便运行 `24,000` 个并发实例，在关闭 `--service-account-extend-token-expiration` 后把永不过期令牌收敛到平均自然暴露窗口 `1,800 s`（`1,800.0 s`，删 Pod 秒级归零）的短令牌，控制面稳态签名仅 `8.33 sign/s`，`60 s` 冷重连突发 `400.0 sign/s` 亦不到单核 ECDSA 算力的 `5%`；但 kubeadm 默认生成 RSA-2048 的 `sa.key`（即 RS256），单核每秒只能签一千多次，同样的突发约占单核三成。

---

## 第 2 章 · 节点最小权限与 RBAC 隐式提权封堵：Node 鉴权图、`NodeRestriction` 与五类致命动词

假定单台工作节点 `worker-07` 因容器逃逸失陷，攻击者拿到了宿主机 `/etc/kubernetes/kubelet.conf`（身份 `system:node:worker-07`，属 `system:nodes` 组）。此时能否把爆炸半径封死在单机以内，取决于 `Node` 鉴权器与 `NodeRestriction` 准入插件的联防闭环。

### 2.1 `Node` 鉴权器的有向引用图与 `NodeRestriction` 标签防伪联防

启用 `--authorization-mode=Node,RBAC` 后，`Node` 鉴权器在 `kube-apiserver` 内存中实时维护有向对象可达图 [[9]](https://kubernetes.io/docs/reference/access-authn-authz/node/)：

$$G_{\text{node}} = (V, E), \qquad \text{Allow}(\text{node}_i, \text{Read}, s) \iff \exists\, p \in \text{Pods} : (\text{node}_i \to p) \in E \;\wedge\; (p \to s) \in E$$

仅当 `Pod` $`p`$ 的 `spec.nodeName` 已由调度器绑定至 `worker-07` 且显式挂载了 `Secret` $`s`$ 时，`worker-07` 才能按名 `get` 该机密；尝试 `list` 全量机密或读取跨节点核心 `Secret` 因图不可达一律返回 `403 Forbidden`。

但若缺少写准入约束，被控 `worker-07` 仍可自建指定 `nodeName: worker-07` 的恶意 Pod 强行挂接跨空间 `Secret`，或篡改自身 `Node` 对象打上 `node-role.kubernetes.io/control-plane=""` 诱使高权管控 DaemonSet 调度上机。因此必须同步开启 `--enable-admission-plugins=...,NodeRestriction,...` [[10]](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#noderestriction)：

![Node 鉴权与准入联防封死单节点逃逸横向提权](assets/14-k8s-controlplane-security/fig-04.svg)

- **节点自限与控制面标签锁死**：`system:node:worker-07` 仅允许更新自身 `Node` 状态，除 `kubernetes.io/hostname`、`topology.kubernetes.io/zone`、`node.kubernetes.io/` 前缀等少数白名单外，不得自改 `kubernetes.io/`、`k8s.io/` 前缀标签，`node-role.kubernetes.io/*` 与 `node-restriction.kubernetes.io/*` 明确禁止（越权篡改直接返回 `403` 准入拦截）。
- **Mirror Pod 禁挂外部机密**：`kubelet` 创建的 Static Pod 镜像对象严禁引用任何 `Secret`、`ConfigMap` 或 `PVC`，配合核心业务专属污点节点池（Dedicated Node Pools），彻底斩断横向偷读回路。

### 2.2 RBAC 五类“等价于 `cluster-admin`”的隐式提权动词清查

Kubernetes RBAC 是纯白名单叠加模型，审计时除排查 `*` 通配符与 `secrets` 读权限外，必须封堵五类隐式提权动作 [[5]](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)：
① `escalate` 与 `bind`：豁免 RBAC 内置的“不可授予超出自身现有权限”校验，可直接将自己绑定至 `cluster-admin`；
② `impersonate`：通过请求头伪装成 `system:masters` 组执行任意操作；
③ `pods/exec` 与 `pods/ephemeralcontainers`：进入同空间高权控制器容器直接拷走投射令牌；
④ `certificatesigningrequests/approval`（配合 `signers` 上的 `approve`）：为自己提交并批准 `kube-apiserver-client` 客户端证书 CSR，凭空签出默认 `365 d`（`--cluster-signing-duration` 默认 1 年）的管理员证书——默认启用的 `CertificateSubjectRestriction` 准入会拒绝 `O = system:masters`，但签成 `kubeadm:cluster-admins` 等其他已绑 `cluster-admin` 的组仍然可行；
⑤ `mutatingwebhookconfigurations` 写权限：劫持全集群新建 `Secret` 流嗅探明文或向 Pod 注入后门容器。

将以下静态扫描纳入每日巡检，并对必需的 `secrets` 授权强制使用 `resourceNames` 限定单对象名（从机制上禁止全局 `list/watch`）：

```bash
kubectl get clusterroles -o json | jq -r '
  .items[]
  | select(.metadata.name | startswith("system:") | not)
  | select(.metadata.name != "cluster-admin" and .metadata.name != "admin" and .metadata.name != "edit")
  | .metadata.name as $role | .rules[]?
  | select(
      (.verbs[]? | IN("*", "escalate", "bind", "impersonate", "approve")) or
      (.resources[]? | IN("*", "secrets", "pods/exec", "pods/ephemeralcontainers",
                          "mutatingwebhookconfigurations", "certificatesigningrequests/approval"))
    )
  | "\($role)\tverbs=\(.verbs | join(","))\tresources=\(.resources | join(","))"'
```

---

## 第 3 章 · `etcd` 静态加密与 KMS v2 信封架构：Base64 明文幻觉、逐对象解密风暴与热轮换防自锁

即便把 `kube-apiserver` 的鉴权链锁得滴水不漏，只要攻击者通过宿主机文件读取、未鉴权的 `2379` 端口或配置失误的对象存储备份拿到了 `/var/lib/etcd/member/snap/db` 快照，控制面的整套访问控制就会被从底层存储直接绕过 [[13]](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)。

### 3.1 破除“Secret 已做 Base64 保护”的幻觉与本地静态密钥缺陷

`kubectl get secret -o yaml` 中看到的字符串仅经过 RFC 4648 Base64 编码以便传输二进制字节；在未开启静态加密的默认集群里，`kube-apiserver` 会把解码后的原始明文字节封装进 Protobuf 写入 `etcd`。拿到离线快照者执行 `strings /var/lib/etcd/member/snap/db` 即可直读全集群私钥与数据库口令。而早期 `EncryptionConfiguration` 中的 `aescbc` / `secretbox` 将 `32 B` 静态密钥硬编码在 Master 磁盘 `/etc/kubernetes/enc/encryption-config.yaml` 上，整机备份泄露时密钥与密文同处一室，且轮换需手动同步全部 Master 节点并逐台重启进程。

### 3.2 KMS v2 单种子派生架构：为什么 KMS v1 会在 API Server 重启时打爆云配额？

将信任根移入外部 HSM / 云 KMS（见 `SEC-05`）才能彻底隔离密钥与快照 [[15]](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)。但早期 KMS v1 为每个 `Secret` 生成独立 DEK，一旦 `kube-apiserver` 重启加载全量 `Secret` 填充 Watch Cache，就会向云 KMS 发起海量并发 `Decrypt` 诱发限流挂死。Kubernetes `v1.29` GA 的 KEP-3299 KMS v2 [[14]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/3299-kms-v2-improvements) 用单种子本地派生彻底消除了该瓶颈：

![KMS v2 信封加密让被盗 etcd 快照沦为废密文](assets/14-k8s-controlplane-security/fig-05.svg)

1. **进程级 `256-bit` Seed DEK**：每台 `kube-apiserver` 启动时仅在内存生成 `1` 把 `256-bit` 随机种子密钥，经本机 Unix Socket 上的同机 KMS v2 插件调用 HSM 内置 KEK 主密钥包装为 `EncryptedDEK`。
2. **`HKDF-SHA-256` 逐写派生突破生日界**：若用单把 AES-256-GCM 密钥加 `96-bit` 随机 Nonce 直写，逼近 $`2^{32}`$ 次即触碰 NIST SP 800-38D 碰撞红线 [[16]](https://doi.org/10.6028/NIST.SP.800-38D)。KMS v2 每次写入结合随机盐经 RFC 5869 `HKDF-SHA-256` [[17]](https://datatracker.ietf.org/doc/html/rfc5869) 本地派生一次性 `32 B` 子密钥执行 `AES-256-GCM` 封装，以 `k8s:enc:kms:v2:<providerName>:` 前缀写入 `etcd` `db` 快照文件。
3. **约 `60 s` 健康探活与零重启轮换**：`kube-apiserver` 在插件健康时约每分钟、不健康时每 `10 s` 调用一次插件 gRPC `Status` 核验远端 `key_id`；云端 KEK 轮换后自动切换新 Seed DEK，无需改 YAML 或重启控制面。

设集群含 `3` 台 API Server、存量 `12,000` 个 `Secret`（无缓存直调峰值 `12,000 QPS`），假设 KMS 侧给这把密钥的限流是 `1,500 QPS`（示意值：AWS KMS 对称加密操作共享区域配额，现行最低一档为 `10,000` 次/秒；自建 KMS 插件的上限取决于部署）。对比 KMS v1（`3 × 12,000 = 36,000` 次 DEK 解封，`10 s` 同步冷加载；`TTL = 300 s` 只是为折算稳态而设的假设，KMS v1 本身没有 DEK 有效期，而是每次写入新建 DEK、靠 `cachesize` 缓存已解封的 DEK）与 KMS v2（`3` 实例各持 `1` 个 Seed DEK，`3 s` 冷启动）：

```bash
$ python3 tools/arith.py kms_envelope 12000 36000 300 10 1500
steady 120.00 QPS (100x lower), cold burst 3600 QPS (240.0% quota)

$ python3 tools/arith.py kms_envelope 12000 3 300 3 1500
steady 0.01 QPS (1,200,000x lower), cold burst 1 QPS (0.1% quota)
```

KMS v1 在 `10 s` 冷加载时打出 `3,600 QPS`（稳态 `120 QPS`），达到假设配额 `1,500 QPS` 的 `240.0%` 触发限流死锁；切换 KMS v2 后，`3 s` 冷启动峰值降至 `1 QPS`（仅占约 `0.07%`），峰值压低 `3,600` 倍。

![KMS v2 较 v1 将冷启动解密峰值压低 3,600 倍](assets/14-k8s-controlplane-security/fig-06.svg)

### 3.3 KMS v2 生产配置、存量无损迁移与防自锁部署铁律

落地 KMS v2 需守住两条防自锁准则：① 插件须以同机 Static Pod 或 `systemd` 运行（监听 `0600` 权限的 `/var/run/kmsplugin/socket.sock`），避免作为集群内普通 Deployment 部署引发“API Server 等 KMS 解封、KMS Pod 等 API Server 调度”的死锁；② `providers` 列表首位决定新写格式，过渡期在末尾保留 `identity: {}` 兼容存量明文读取，全量重刷后再移除：

```yaml
# /etc/kubernetes/enc/encryption-config.yaml（0600, root:root）
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets", "configmaps"]
    providers:
      - kms:
          apiVersion: v2
          name: cloud-hsm-kms-v2
          endpoint: unix:///var/run/kmsplugin/socket.sock
          timeout: 3s
      - identity: {}
```

```bash
# 启用 --encryption-provider-config-automatic-reload=true 后验证 etcd 密文前缀并节流重刷存量
kubectl -n default create secret generic kms-canary --from-literal=pin=948271
ETCDCTL_API=3 etcdctl --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key get /registry/secrets/default/kms-canary -w fields | grep '"Value"'
# 确认以 "k8s:enc:kms:v2:cloud-hsm-kms-v2:" 开头后，分命名空间重刷历史 Secret：
for ns in $(kubectl get ns -o jsonpath='{.items[*].metadata.name}'); do
  kubectl get secrets -n "$ns" -o json | kubectl replace -f - && sleep 1
done
```

---

## 第 4 章 · Pod 安全标准与内置准入防线：`Baseline` 与 `Restricted` 分级封堵容器逃逸宿主通道

一旦允许业务 YAML 出现 `privileged: true`、`hostPID: true` 或 `hostPath: /`，容器隔离便形同虚设，攻击者可直接偷读宿主机 `/etc/kubernetes` 私钥（见 `SEC-10`、`SEC-11`）。

### 4.1 内置 Pod Security Admission（PSA）与三级安全基线

旧版 `PodSecurityPolicy` 因 RBAC 绑定顺序引发隐式越权在 `v1.25` 移除。现行 Pod Security Admission（PSA） 直接内置于 `kube-apiserver` 进程（`0` 外部 Webhook 延迟与挂死风险）[[19]](https://kubernetes.io/docs/concepts/security/pod-security-admission/)，通过命名空间标签执行三级 Pod 安全标准（PSS） [[18]](https://kubernetes.io/docs/concepts/security/pod-security-standards/)：

![Pod 安全标准三级基线封堵容器逃逸宿主通道](assets/14-k8s-controlplane-security/fig-07.svg)

- **`Privileged` 级**：完全不设限，仅限 `kube-system` 或独立隔离的 CNI / eBPF 基础设施空间使用。
- **`Baseline` 级**：拦截直接逃逸字段——禁止 `privileged` 与 `ALL` 权能、禁止 `hostNetwork` / `hostPID` / `hostIPC`、禁止 `hostPath` 宿主机卷挂载，但仍未强制非 `root` 运行。
- **`Restricted` 级（生产业务强制标准）**：在 `Baseline` 之上强制 `runAsNonRoot: true`、强制 `allowPrivilegeEscalation: false`（内核 `no_new_privs` 提权锁）、强制 `capabilities.drop: ["ALL"]`、强制挂载 `RuntimeDefault`（或 `Localhost`）Seccomp 过滤，并仅允许 CSI 与投射卷等安全存储卷。

### 4.2 存量零误杀灰度推进与集群默认兜底配置

PSA 给命名空间打标时仅拦截后续新建 `Pod`，切换前先用服务端 Dry-Run 全量体检，再经 `warn`/`audit` 过渡至硬拦截，同时在 `--admission-control-config-file` 配置全局 `PodSecurityConfiguration` 使新建命名空间默认生效 `enforce: restricted`：

```bash
# 1. 无损体检全集群存量 Pod 违规项
kubectl label --dry-run=server --overwrite ns --all pod-security.kubernetes.io/enforce=restricted

# 2. 灰度期：Baseline 硬阻断 + Restricted 告警审计，达标后切 enforce=restricted
kubectl label --overwrite ns payments \
  pod-security.kubernetes.io/enforce=baseline pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted
```

合规业务容器只需固定声明最小 `securityContext` 模板：

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  seccompProfile: { type: RuntimeDefault }
containers:
  - name: checkout-api
    image: registry.example.com/payments/checkout@sha256:4f8a...
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: { drop: ["ALL"] }
```

---

## 第 5 章 · 云实例元数据（`169.254.169.254`）SSRF 凭据盗取与纵深封堵：从 Capital One 到 IMDSv2 双锁

在云上 Kubernetes 集群中，攻击者往往无需内核逃逸，只需利用 Web 容器一个普通 SSRF 漏洞请求链路本地地址 `169.254.169.254` 上的云实例元数据服务（IMDS），即可盗走工作节点绑定的云 IAM 角色临时密钥。

### 5.1 【公开事故·媒体报道】+【公开事件·审计报告】Capital One 与 Shopify 公开案例：一条 `GET` 如何穿透容器盗取云凭据？

默认桥接网络下，Pod 流量经 `veth` 进入宿主机路由表即可直达 `169.254.169.254:80`：
- **2019 年 Capital One 事件** [[20]](https://krebsonsecurity.com/2019/08/what-we-can-learn-from-the-capital-one-hack/)：据 KrebsOnSecurity 援引知情人士，问题出在一台配置错误的开源 WAF（ModSecurity）：入侵者借 SSRF 让它把请求转发到 `169.254.169.254` 元数据服务，取回该 WAF 所用 IAM 角色的临时凭据，而该角色可列出并读取存储桶里的全部文件，最终外泄逾 1 亿份信用卡申请资料。Capital One 官方只说外部人员利用了「特定配置漏洞」。
- **Shopify Exchange 容器集群 SSRF 漏洞** [[21]](https://hackerone.com/reports/341876)：研究员 0xacb 在店铺模板里写 JavaScript `window.location` 跳转，让 Exchange 截图服务把 GCP 元数据接口的响应渲染成图片：旧版 `/v1beta1` 端点不校验 `Metadata-Flavor: Google` 头，泄露了节点默认服务身份的访问令牌（无权改实例元数据）与含 kubelet 证书私钥的 `kube-env`；再用 kubelet 凭据读出 Pod 的 ServiceAccount 令牌，最终拿到该基础设施子集内任意容器的 root。Shopify 一小时内下线该服务，随后部署元数据隐藏代理并封禁各基础设施子集对内部 IP 的访问（2018-04 报告，2018-05 公开）。

### 5.2 四层纵深封堵：`IMDSv2` + `Hop Limit = 1` + Egress 封禁 + IRSA

仅靠应用层过滤 URL 极易被 DNS 重绑定或 IPv6 映射地址绕过，必须在底座叠加四层正交防线 [[22]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/) [[23]](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html)：

![IMDSv2 会话令牌与 TTL=1 斩断容器元数据 SSRF](assets/14-k8s-controlplane-security/fig-08.svg)

1. **协议层强制 `IMDSv2`（`HttpTokens=required`）**：调用方必须先发带寿命头的 HTTP `PUT` 获取会话令牌（含 `X-Forwarded-For` 直接拒签），再带专用令牌头执行 `GET`，缺令牌头一律返回 HTTP `401` 拒绝（GCP 同理强制校验 `Metadata-Flavor: Google` 头），直接废掉绝大多数仅支持简单 `GET` 的 SSRF。
2. **网络层锁死 `Hop Limit = 1`（拦截容器内 RCE 直调）**：若攻击者拿到容器 Shell 直接敲 `curl -X PUT` 怎么办？将节点 `HttpPutResponseHopLimit` 设为 `1` 后，Hypervisor 回传的 `PUT` 响应包携带 IP 头 `TTL=1`：宿主机原生进程可正常接收，而发往 `veth` 容器命名空间的包经宿主机 Linux 内核路由转发时，`TTL=1` 减 `1` 归 `0` 被内核当场丢包。切忌使用部分镜像放宽后的 `Hop Limit = 2`。
3. **CNI 双栈 `NetworkPolicy` 封禁出口**：在所有业务空间显式阻断 IPv4 `169.254.169.254/32` 与 IPv6 `fd00:ec2::254/128`：

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: deny-cloud-imds-egress, namespace: payments }
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: ["169.254.169.254/32"]
        - ipBlock:
            cidr: ::/0
            except: ["fd00:ec2::254/128"]
```

```bash
# 在线热更新未达标 EC2 工作节点（无需重启实例，秒级锁死 IMDSv2 与 Hop Limit = 1）
aws ec2 modify-instance-metadata-options --instance-id i-0a1b2c3d4e5f60718 \
  --http-tokens required --http-put-response-hop-limit 1 --http-endpoint enabled
```

4. **云身份解耦（IRSA / Pod Identity）** [[23]](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html)：清空节点 IAM 角色上的业务数据权限，业务 Pod 统一通过受众为 `sts.amazonaws.com` 的 `TokenRequest` 投射卷按需换取独立最小角色凭据。

### 5.3 控制面凭据或节点失陷十分钟分级止血决策树

收到容器内异常调用 API Server、节点 IAM 异地登录或快照泄露告警时，按爆炸半径在 `10 min` 内分级止血：

![控制面凭据或节点失陷十分钟分级止血决策树](assets/14-k8s-controlplane-security/fig-09.svg)

- **单 Pod SA 令牌或 SSRF 外泄**：立即删除失陷 Pod 使 `3,600 s` 绑定令牌随 UID 立即失效；节点热切 `IMDSv2`（`Hop Limit = 1`），为节点 IAM 角色挂载时间戳 `Deny` 策略作废已泄临时密钥，并封禁 `169.254.169.254/32`。
- **工作节点 Kubelet 被控**：`kubectl cordon` 后删除该 `Node` 对象切断 `Node` 鉴权可达图；仅精准轮换曾调度到该节点的 Pod 关联 `Secret`，随后销毁重装宿主机（清查 `/var/lib/kubelet` 取证镜像，绝不带病复用）。
- **`system:masters` 证书或 `etcd` 快照被盗**：`admin.conf` 外泄必须通过双根过渡轮换集群客户端 `Root CA` 重签组件；未加密快照被盗须全量轮换业务凭据与 `sa.key`；已开启 `KMS v2` 且 HSM 内 KEK 未被越权调用时，离线快照仅为废密文，轮换 KEK 版本并全量重刷 `Secret` 即可。

---

## 第 6 章 · Runbook：Kubernetes 控制面加固与凭据失陷应急清单

- [ ] **匿名访问清零核验**：确认 `kubelet` 配置 `authentication.anonymous.enabled: false` 与 `authorization.mode: Webhook`（封死 `10250` 端口）；执行 `kubectl auth can-i --list --as=system:anonymous` 确认业务与核心集群资源匿名权限为 `0`。
- [ ] **`system:masters` 证书封存与 OIDC 替代**：不在日常分发含 `O = system:masters` 的 `admin.conf`（`365 d` 无法单吊销且绕过 RBAC）；人类运维 `100%` 接入 `900 s–3,600 s` OIDC 短令牌并配置 `--oidc-groups-prefix=oidc:`。
- [ ] **Bound SA 令牌与默认禁挂检查**：确认存量 `kubernetes.io/service-account-token` 永不过期 Secret 数为 `0`；默认 `ServiceAccount` 设 `automountServiceAccountToken: false`，需调 API 的 Pod 使用 `<= 3,600 s` `TokenRequest` 投射卷。
- [ ] **`Node` 鉴权与 `NodeRestriction` 联防核验**：确认 `kube-apiserver` 同时开启 `--authorization-mode=Node,RBAC` 与 `NodeRestriction`；实测工作节点 `kubelet.conf` 读跨机 `Secret` 或改 `node-role` 标签 `100%` 返回 `403 Forbidden`。
- [ ] **RBAC 五类隐式提权日审**：每日通过 `jq` 与 `kubectl auth can-i --list` 巡检自定义角色，清零 `*`、`escalate`、`bind`、`impersonate`、`certificatesigningrequests/approval` 与 Webhook 配置写权限，`secrets` 读取一律用 `resourceNames` 限定单名。
- [ ] **`etcd` KMS v2 密文落盘抽检**：确认 `EncryptionConfiguration` 首位为 `kms` `v2`；用 `etcdctl` 抽检 `/registry/secrets/` 原始值确认 `100%` 带 `k8s:enc:kms:v2:` 前缀且 `0` 明文残留。
- [ ] **KMS v2 同机 Static Pod 防自锁与配额核算**：确认 KMS 插件以同机 Static Pod 或 `systemd` 运行（Socket `0600`），开启 `--encryption-provider-config-automatic-reload=true`，并用 `python3 tools/arith.py kms_envelope` 确认冷启动请求 `< 10%` 密钥配额。
- [ ] **`etcd` 专用 CA 双向 mTLS 与备份隔离**：确认 `/var/lib/etcd` 权限 `0700`，`2379/2380` 端口使用独立于集群客户端 CA 的专用 CA 强制双向 mTLS，快照加密存入独立安全云账户。
- [ ] **Pod Security Admission 全局 `Restricted` 覆盖**：确认 `PodSecurityConfiguration` 默认 `enforce: restricted`，所有业务命名空间 `enforce=restricted` 覆盖率 `100%`，`privileged`、`hostNetwork`、`hostPID`、`hostPath` 业务 Pod 为 `0`。
- [ ] **节点 `IMDSv2` 与 `Hop Limit = 1` 强制门禁**：扫描云上全部节点确认 `HttpTokens=required` 且 `HttpPutResponseHopLimit=1` 达标率 `100%`；容器内实测 `PUT 169.254.169.254` 因 TTL 归零超时。
- [ ] **元数据双栈 NetworkPolicy 出口封堵**：确认所有业务命名空间生效 `Egress` 策略，显式阻断 `169.254.169.254/32` 与 `fd00:ec2::254/128` 链路本地地址。
- [ ] **节点 IAM 剥离与控制面 WORM 审计**：确认节点 IAM 角色 `0` 业务存储权限，云访问 `100%` 走 IRSA / Pod Identity；`Audit Policy` 对 `secrets` 与 `tokenrequests` 强制设 `Metadata` 级防记明文，并实时投递外部 WORM 存储（见 `SEC-13`）。

---

## 延伸阅读

- 关于 X.509 根与中间 CA 离线分层、CRL/OCSP 吊销机制以及客户端证书为何难以无状态撤回，回看 [`SEC-03｜内部 PKI 与吊销雪崩`](./03-pki-ca-revocation.md)；HSM 物理防篡改边界、DEK/KEK 信封加密与冷启动防自锁完整推导见 [`SEC-05｜硬件安全模块与信封加密`](./05-kms-hsm-envelope.md)。
- 人类管理员 OIDC 授权码流、JWT 无状态吊销窗口与跨集群 SPIFFE/SPIRE 工作负载身份联邦，详见 [`SEC-06｜认证协议与令牌风控`](./06-authn-oidc-token.md) 与 [`SEC-07｜零信任网络与工作负载身份`](./07-spiffe-zero-trust.md)；云 IAM 权限边界与 OPA 策略评估引擎见 [`SEC-08｜细粒度授权与策略引擎`](./08-iam-rbac-policy.md)。
- Pod `Restricted` 基线在宿主机内核层的底层执行机制——Linux Capabilities、`no_new_privs`、SELinux/Seccomp-BPF 以及 LSM-BPF 容器逃逸实时拦截，参阅 [`SEC-10｜Linux 权限模型与最小特权`](./10-linux-dac-capabilities.md)、[`SEC-11｜强制访问控制与系统调用过滤`](./11-lsm-selinux-seccomp.md) 与 [`SEC-12｜eBPF 运行时入侵检测与阻断`](./12-ebpf-runtime-detection.md)。
- 内置 Pod Security Admission 之外的自定义策略护栏（原生 CEL `ValidatingAdmissionPolicy` 对比 Kyverno / Gatekeeper Webhook）及其 `failurePolicy` 集群自锁故障复盘，紧接下一篇 [`SEC-15｜准入控制护栏与防死锁设计`](./15-admission-webhook-resilience.md)；镜像签名验签见 [`SEC-16｜软件供应链安全`](./16-supply-chain-slsa-sigstore.md)。

## 参考文献

[1] Kubernetes SIG-Auth. *Controlling Access to the Kubernetes API* (2024) [https://kubernetes.io/docs/concepts/security/controlling-access/](https://kubernetes.io/docs/concepts/security/controlling-access/)
[2] Newman, L. H. *Hackers Hijacked Tesla's Cloud to Mine Cryptocurrency* (Wired, reporting RedLock disclosure, 2018-02-20) [https://www.wired.com/story/cryptojacking-tesla-amazon-cloud/](https://www.wired.com/story/cryptojacking-tesla-amazon-cloud/)
[3] Kubernetes Documentation. *Authenticating* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/authentication/](https://kubernetes.io/docs/reference/access-authn-authz/authentication/)
[4] Kubernetes Documentation. *PKI certificates and requirements* (2024) [https://kubernetes.io/docs/setup/best-practices/certificates/](https://kubernetes.io/docs/setup/best-practices/certificates/)
[5] Kubernetes Documentation. *Using RBAC Authorization* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/rbac/](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
[6] Kubernetes Enhancement Proposals. *KEP-1205: Bound Service Account Tokens* (2021) [https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/1205-bound-service-account-tokens](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/1205-bound-service-account-tokens)
[7] Kubernetes Enhancement Proposals. *KEP-2799: Reduction of Secret-based Service Account Tokens* (2022) [https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/2799-reduction-of-secret-based-service-account-token](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/2799-reduction-of-secret-based-service-account-token)
[8] Kubernetes Documentation. *Managing Service Accounts* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
[9] Kubernetes Documentation. *Using Node Authorization* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/node/](https://kubernetes.io/docs/reference/access-authn-authz/node/)
[10] Kubernetes Documentation. *Admission Control in Kubernetes* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#noderestriction](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#noderestriction)
[11] NSA & CISA. *Kubernetes Hardening Guidance v1.2* (2022) [https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)
[12] Center for Internet Security (CIS). *CIS Kubernetes Benchmark v1.9.0* (2024) [https://www.cisecurity.org/benchmark/kubernetes](https://www.cisecurity.org/benchmark/kubernetes)
[13] Kubernetes Documentation. *Encrypting Confidential Data at Rest* (2024) [https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
[14] Kubernetes Enhancement Proposals. *KEP-3299: KMS v2 Improvements* (2023) [https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/3299-kms-v2-improvements](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/3299-kms-v2-improvements)
[15] Kubernetes Documentation. *Using a KMS Provider for Data Encryption (KMS v2)* (2024) [https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)
[16] NIST. *SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC* (2007) [https://doi.org/10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D)
[17] IETF. *RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)* (2010) [https://datatracker.ietf.org/doc/html/rfc5869](https://datatracker.ietf.org/doc/html/rfc5869)
[18] Kubernetes Documentation. *Pod Security Standards (Privileged, Baseline, Restricted)* (2024) [https://kubernetes.io/docs/concepts/security/pod-security-standards/](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
[19] Kubernetes Documentation. *Pod Security Admission* (2024) [https://kubernetes.io/docs/concepts/security/pod-security-admission/](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
[20] KrebsOnSecurity. *What We Can Learn from the Capital One Hack* (2019-08-02) [https://krebsonsecurity.com/2019/08/what-we-can-learn-from-the-capital-one-hack/](https://krebsonsecurity.com/2019/08/what-we-can-learn-from-the-capital-one-hack/)
[21] HackerOne Public Disclosure (#341876, 0xacb → Shopify). *SSRF in Exchange leads to ROOT access in all instances* (2018) [https://hackerone.com/reports/341876](https://hackerone.com/reports/341876)
[22] AWS Security Blog. *Add Defense in Depth Against Open Firewalls, Reverse Proxies, and SSRF Vulnerabilities: Enhancements to the EC2 Instance Metadata Service (IMDSv2)* (2019) [https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)
[23] AWS EKS Documentation. *IAM Roles for Service Accounts (IRSA) & EKS Pod Identity* (2024) [https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html)

---

上一篇：[SEC-13｜主机与内核｜生产运维访问与不可篡改审计：SSH CA 短期证书、JIT 临时提权、会话录屏与 WORM 审计防擦除](./13-bastion-ssh-audit.md) · [目录](./README.md) · 下一篇：[SEC-15｜云原生与供应链｜准入控制护栏与防死锁设计：CEL 原生准入、Kyverno/Gatekeeper failurePolicy 抉择与集群自锁复盘](./15-admission-webhook-resilience.md)
