# SEC-15｜云原生与供应链｜准入控制护栏与防死锁设计：CEL 原生准入、Kyverno/Gatekeeper failurePolicy 抉择与集群自锁复盘

> 🎯 **这篇文档解决什么问题**：动态准入 Webhook 是 Kubernetes 拦截高危配置与未验签镜像的最后一道控制面闸门，却也是生产集群最常触发全局瘫痪的“自毁开关”：串行叠加 `4` 个可用性 `99.9%` 的强阻断钩子会把写路径可用性拉低至 `99.6006%`，单个下游钩子黑洞挂死在默认 `10 s` 超时与 `50 QPS` 写流量下，稳态会积压 `500` 个挂起请求，按未启用 APF 时的旧式 `200` 写并发上限估算约 `4 s` 即被占满；而 `failurePolicy: Fail` 配上空 `namespaceSelector: {}` 命中 `kube-system` 与钩子自身空间后，节点重启或副本崩溃时，集群将因“必须先调通 Webhook 才能审批创建新 Webhook Pod”陷入永久死锁。本文围绕供应链与变更可信、检测响应与防自锁、最小权限与隔离与信任根与身份四道维度，拆解动态准入损耗算术、集群自锁闭环、进程内原生 CEL（`ValidatingAdmissionPolicy` / `MutatingAdmissionPolicy`）架构、Kyverno / Gatekeeper 灰度门禁及典型自锁故障复盘。
>
> 使用方式：治理控制面长尾延迟的工程师按第 1→2 章核查超时并用 `python3 tools/arith.py webhook_avail` 复算并发水位；推进原生 CEL 迁移或选型策略引擎的架构师重点读第 3→4 章；线上正处置 API `429`/`500` 激增或冷启动死锁的值班 SRE 直接跳至第 2.4 节破窗命令、第 5.3 节排障树与第 6 章 Runbook。文中特性核对于 2026 年 12 月。

## 导读 · 先给结论

把安全规则挂入 `kube-apiserver` 同步写路径，是在用控制面编排可用性置换安全阻断确定性。防止准入防线反噬生产可用性，必须守住四条硬边界：

1. **收敛外置 Webhook 数量并将 `timeoutSeconds` 从默认 `10 s` 压至 `2 s–3 s`**：`--max-mutating-requests-inflight` 默认 `200`，但 APF（v1.29 GA、默认开启）下它与 `--max-requests-inflight`（默认 `400`）相加成总并发 `600` 再分给各优先级，不再单设写请求池 [[4]](https://kubernetes.io/docs/concepts/cluster-administration/flow-control/)；下面按 `200` 估算的是未启用 APF 时的旧口径：`50 QPS` 准入写流量撞上 `10 s` 黑洞超时会积压 `500` 个挂起请求（占上限 `250.0%`），约 `4 s` 占满写并发上限、新写请求收到 HTTP `429`。压至 `3 s`（挂起 `150`，占 `75.0%`）或 `2 s`（挂起 `100`，占 `50.0%`）才能保住控制面余量。
2. **`80%` 字段级校验与默认上下文注入迁入进程内原生 CEL**：`v1.30` GA 的 `ValidatingAdmissionPolicy` [[11]](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) 与 `v1.32` 引入（alpha）、`v1.36` GA 的 `MutatingAdmissionPolicy` [[15]](https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy/) 在 API Server 内存求值，`0` 外部 Pod、`0` 网络跳数，省掉一次 HTTPS 往返（`5 ms–35 ms` 降至 `15 μs–80 μs` 为量级估计），并以单个表达式 `1,000,000`、每个策略绑定 `10,000,000` 成本单位的运行时预算封死慢表达式 [[13]](https://kubernetes.io/docs/reference/using-api/cel/) [[27]](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/apis/cel/config.go)，消除跨网自锁隐患。
3. **保留在外置 Webhook 的强阻断策略（如 Cosign 验签）需硬编码豁免系统生命线**：不应对 `failurePolicy: Fail` 使用空 `namespaceSelector: {}` [[6]](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/#avoid-self-mutation)；须用不可变标签 `kubernetes.io/metadata.name` 排除 `kube-system`、`kube-node-lease` 与钩子自身空间，禁拦 `leases`、`endpoints` 与 `endpointslices`，且服务端配齐 `3` 副本反亲和与 `system-cluster-critical` 优先级 [[16]](https://kyverno.io/docs/installation/customization/) [[18]](https://open-policy-agent.github.io/gatekeeper/website/docs/exempt-namespaces/)。
4. **准入新规不宜直接以 `Enforce` / `Fail` 上线**：需依次穿过 CI 离线回放、`7 d` `Audit` 静默盘点、`7 d` `Warn`（HTTP `299`）告警清零与 `24 h` 金丝雀烘烤，确认系统组件 `0` 误报、p99 `< 50 ms` 且误杀率 `0%` 后再转强拦。

---

## 第 1 章 · 动态准入控制链的延迟与可用性算术：Mutating 重入循环、Validating 木桶效应与并发池耗尽

在 [`SEC-14`](./14-k8s-controlplane-security.md) 拆解的 `kube-apiserver` 访问控制链中，认证与鉴权均在本地内存或微秒级缓存中完成；唯独动态准入控制（Dynamic Admission Control）会将未落盘对象序列化为 `AdmissionReview` JSON，同步发起 HTTPS `POST` 调外部服务端 [[1]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)。一旦跨网调用链失控，安全护栏会直接演变为控制面拒绝服务源。

### 1.1 两阶段准入流水线：`Mutating` 串行打补丁重入与 `Validating` 并行木桶效应

写请求通过 RBAC 后，写入 `etcd`（经 `KMS v2` 落盘）前须依次穿过变更准入与验证准入两阶段 [[2]](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/)：

![动态准入两阶段串联让最慢钩子卡死整条写路径](assets/15-admission-webhook-resilience/fig-01.svg)

两个阶段在执行拓扑与故障传播上存在本质差异：

1. **变更准入链（`MutatingAdmissionWebhook`，串行改写 + 二次重入）**：前序钩子输出的 `JSONPatch`（RFC 6902）会直接改写对象（如先注入边车容器再补齐 `securityContext`），因此 `kube-apiserver` 串行调用匹配的变更钩子，官方提醒调用顺序不固定、不要依赖 [[1]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)。为防后注入的边车漏掉前置安全加固，KEP-492（Admission Webhooks）引入 `reinvocationPolicy: IfNeeded` [[3]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#reinvocation-policy)：后续插件改写对象时触发重入，按 KEP 设计最多再跑一轮变更准入（即通常最多 `2` 轮调用），官方文档同时提醒额外调用次数不保证恰为 `1`。$`m`$ 个串行钩子在最坏重入下产生 $`2m`$ 次网络往返；非法补丁则在随后的内存 OpenAPI Schema 校验阶段当场返回 HTTP `400`。
2. **验证准入链（`ValidatingAdmissionWebhook`，并发扇出 + `AND` 木桶阻塞）**：Schema 校验后禁止再改字段，`kube-apiserver` 向匹配的 $`v`$ 个验证钩子并发扇出 HTTPS 请求 [[1]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)，但必须等全部钩子放行才能经 `KMS v2` 落盘 `etcd` 并异步投递 WORM 审计。设第 $`i`$ 个变更钩子耗时 $`T_{\text{mut},i}`$（轮次 $`r_i \in \{1, 2\}`$）、第 $`j`$ 个验证钩子耗时 $`T_{\text{val},j}`$，总准入附加延迟为：

$$T_{\text{admission}} = \sum_{i=1}^{m} r_i \cdot T_{\text{mut},i} \;+\; T_{\text{schema}} \;+\; \max_{1 \le j \le v} T_{\text{val},j}$$

只要任意 `1` 个 `failurePolicy: Fail` 钩子发生连接黑洞，写请求就会被钉死在其 `timeoutSeconds`（默认高达 `10 s` [[1]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)）上限上。

### 1.2 串行可用性乘积与 `kube-apiserver` 并发队列打满算术

当多个团队各自挂载 CNI 校验、边车注入、策略引擎与镜像验签钩子时，$`n`$ 个单体可用性为 $`a`$ 的独立 `Fail` 钩子串联后的联合可用性 $`A_{\text{chain}}`$ 呈指数衰减：

$$A_{\text{chain}} = \prod_{k=1}^{n} A_k = a^n, \qquad U_{\text{chain}} = 1 - a^n \approx n(1 - a)$$

更棘手的是阻塞并发放大效应。`kube-apiserver` 的 `--max-requests-inflight` 默认 `400`、`--max-mutating-requests-inflight` 默认 `200`：未启用 APF 时后者单独限制写请求；APF（v1.29 GA、默认开启）下两者相加成总并发 `600` 再按优先级切分，不再区分读写 [[4]](https://kubernetes.io/docs/concepts/cluster-administration/flow-control/)。下面按旧式 `200` 写上限做量级估算，开启 APF 时被挤占的是请求所属优先级的席位。当某钩子黑洞挂起 $`\tau`$ 秒、匹配写流量为 $`\lambda`$（`admission_qps`）时，由利特尔法则得挂起请求数 $`L_{\text{hung}}`$ 与并发池饱和度 $`S_{\text{inflight}}`$：

$$L_{\text{hung}} = \lambda \cdot \tau, \qquad S_{\text{inflight}} = \frac{\lambda \cdot \tau}{C_{\text{mutating}}} \times 100\%$$

取 `4` 个串联 `Fail` 钩子（单体可用性 `99.9%` 即 `0.999`）、写流量 `50 QPS`、默认上限 `200`，对比 `timeoutSeconds` 取 `10 s`、`5 s`、`3 s`、`2 s` 时的水位，运行 `tools/arith.py webhook_avail` 复算：

```bash
# 参数依次为: num_webhooks single_avail timeout_s admission_qps max_inflight
$ python3 tools/arith.py webhook_avail 4 0.999 10 50 200
chain avail 99.6006%, hung inflight 500 (250.0% of API server cap)

$ python3 tools/arith.py webhook_avail 4 0.999 5 50 200
chain avail 99.6006%, hung inflight 250 (125.0% of API server cap)

$ python3 tools/arith.py webhook_avail 4 0.999 3 50 200
chain avail 99.6006%, hung inflight 150 (75.0% of API server cap)

$ python3 tools/arith.py webhook_avail 4 0.999 2 50 200
chain avail 99.6006%, hung inflight 100 (50.0% of API server cap)
```

![默认 10 s 超时在 50 QPS 下打穿 200 并发池上限](assets/15-admission-webhook-resilience/fig-02.svg)

复算结果揭示了两条反直觉的生产悬崖：

1. **三个九叠成两个九**：`4` 个 `99.9%` 钩子串联后写路径可用性跌至 `99.6006%`，年均不可用时长从 `8.77 h` 放大 `4` 倍至 `35.01 h`；将 `2` 个字段校验迁入 CEL，仅留 `2` 个 `99.95%`（`0.9995`）外置钩子配 `3 s` 超时，可用性即回升至 `99.9000%`。
2. **`10 s` 默认超时在 `4 s` 内阻塞全局控制面**：`50 QPS` 下 `10 s` 超时会积压 `500` 个挂起请求（上限的 `250.0%`）；按旧式 `200` 写上限估算，故障满 `4 s`（$`200 / 50 = 4\text{ s}`$）即占满全部写席位，此后连无关命名空间的 `ConfigMap` 更新也会收到 HTTP `429`；开启 APF 时被占满的是同一优先级的席位，其他优先级仍有各自份额。`5 s` 半程超时（积压 `250`，占 `125.0%`）仍越过 `200` 红线；唯有压至 `3 s`（积压 `150`，占 `75.0%`，留出 `25.0%` 余量）或 `2 s`（积压 `100`，占 `50.0%`），并配合 APF [[4]](https://kubernetes.io/docs/concepts/cluster-administration/flow-control/) 隔离控制器与租户队列，才能阻断级联拥塞。

### 1.3 控制面准入指标巡检：定位慢钩子、拒绝率与重入次数

当网络丢包或 TLS 握手失败时，请求未达 Webhook Pod，业务日志一片空白，必须直接查 `kube-apiserver` 原生指标 [[1]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)：

```bash
# 1. 抓取 API Server /metrics 核查各钩子调用异常与拒绝计数
kubectl get --raw /metrics | grep -E '^apiserver_admission_webhook_(rejection_count|fail_open_count)'

# 2. PromQL：计算各 Webhook 过去 5 min 的 p99 延迟（红线 < 0.05 s 即 50 ms）与重入速率
# histogram_quantile(0.99, sum by (name, type, le) (rate(apiserver_admission_webhook_admission_duration_seconds_bucket[5m])))
# 重入次数没有专门指标：在 RequestResponse 级审计日志中统计 mutation.webhook.admission.k8s.io/round_1_index_* 注解

# 3. 扫描全集群外置 Webhook 的 failurePolicy、timeoutSeconds 与空选择器隐患
kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations -o json | jq -r '
  .items[] as $cfg | $cfg.webhooks[] |
  "\($cfg.kind)/\($cfg.metadata.name) -> \(.name) | policy=\(.failurePolicy) | timeout=\(.timeoutSeconds)s | nsSelector=\(.namespaceSelector // {} | tostring)"'
```

健康集群准入 p50 应 `< 5 ms`、p99 `< 50 ms`；`rejection_count{error_type="calling_webhook_error"}` 一旦跳变即代表网络、Endpoints 或 TLS 信任链中断。

---

## 第 2 章 · 经典 Kubernetes 集群自锁机理：`failurePolicy: Fail` 叠加空命名空间选择器如何锁死自身重建

若说 `timeoutSeconds: 10` 只是暂时拖慢控制面，不当的准入范围则会制造持续故障——集群控制面冷启动自锁（Cluster Self-Deadlock） [[6]](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/#avoid-self-mutation)。隐蔽之处在于：自锁配置在 `kubectl apply` 当下及数周稳态期内 `100%` 正常，直到凌晨节点重启或升级才突然触发。

### 2.1 【示意】鸡生蛋死锁闭环：为什么稳态完全正常的钩子会在节点重启后永久瘫痪？

构造一段最小死锁配置（示意）：安全团队在 `sec-webhook` 空间部署 `ValidatingAdmissionWebhook` 禁 `:latest` 标签，设 `failurePolicy: Fail` 并保留默认空 `namespaceSelector: {}`（匹配含 `kube-system` 与 `sec-webhook` 在内的全部命名空间）：

```yaml
# ⚠️ 致命反模式配置（节点重启即引发集群永久自锁）
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: { name: deny-latest-tag-global }
webhooks:
  - name: image-policy.sec.example.internal
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: Fail          # 下游不可达时直接拒绝 API 写请求
    timeoutSeconds: 10           # 默认 10 s 超时加剧并发池饥饿
    namespaceSelector: {}        # 空选择器 = 拦截 kube-system 与自身 sec-webhook 空间！
    rules:
      - { apiGroups: [""], apiVersions: ["v1"], operations: ["CREATE", "UPDATE"], resources: ["pods"] }
    clientConfig:
      service: { namespace: sec-webhook, name: image-policy-svc, path: /validate-pods }
```

初次部署时 `image-policy` Pod 已处于 `Running` 态，业务发布 `100%` 正常。然而一旦遭遇全节点池滚动重启、断电恢复或 Webhook 发版崩溃，四步死锁闭环瞬间咬合 [[6]](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/#avoid-self-mutation)：

![全命名空间 Fail 钩子在 Pod 重建时触发死锁闭环](assets/15-admission-webhook-resilience/fig-03.svg)

1. **Webhook 副本归零**：节点排空或崩溃使 `image-policy-svc` 存活 `Endpoints` 归 `0`。
2. **`ReplicaSet` 补建 Pod**：控制器向 `kube-apiserver` 提交 `POST /api/v1/namespaces/sec-webhook/pods` 重建副本。
3. **API Server 拦截外呼**：空 `namespaceSelector: {}` 命中 `sec-webhook` 自身空间，同步回调 `image-policy-svc:443`——要求用 Webhook 审批创建它自己。
4. **超时触发 `Fail` 拒单**：因 `0` 存活端点连接失败，`failurePolicy: Fail` 当场拒单，新 Pod 永远无法落盘 `etcd` 进入调度，集群彻底锁死：

```text
Warning  FailedCreate  replicaset/image-policy-6f8b9c7d4  Error creating: Internal error occurred:
failed calling webhook "image-policy.sec.example.internal": Post "https://image-policy-svc.sec-webhook.svc:443/validate-pods?timeout=10s": no endpoints available for service "image-policy-svc"
```

### 2.2 四种隐蔽的跨组件间接自锁变种：Lease 心跳、CNI 鸡生蛋、证书注入与边车循环

就算在 `namespaceSelector` 中排除了钩子自身的 `sec-webhook` 空间，若忽视底层启动依赖图，仍会触发四类间接传递死锁：

1. **拦截 `coordination.k8s.io/leases` 导致节点失联与选主停摆** [[8]](https://kubernetes.io/docs/concepts/architecture/leases/)：宽泛规则（如 `apiGroups: ["*"]`、`resources: ["*"]`）会把 `kube-node-lease` 与 `kube-system` 的 `Lease` 卷入外置 Webhook。节点 `kubelet` 默认每 `10 s` 续期心跳租约，核心控制器每 `2 s` 续期选主租约（`renewDeadline: 10 s`，`leaseDuration: 15 s`）。一旦续租被拦超过 `renewDeadline`（`10 s`），控制器放弃领导权并重启；节点心跳中断超过 `node-monitor-grace-period`（v1.32 起默认 `50 s`，此前 `40 s`）后批量变 `NotReady` 驱逐 Webhook Pod，彻底焊死恢复通道。
2. **托管集群 CNI 与 Konnectivity 反向隧道互锁** [[6]](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/#avoid-self-mutation) [[21]](https://learn.microsoft.com/en-us/troubleshoot/azure/azure-kubernetes/create-upgrade-delete/troubleshoot-apiserver-etcd)：AKS 的 API Server 经 Konnectivity 隧道访问 Webhook，引导期 Webhook 拦住 API Server 与 Konnectivity 相关 Pod 的创建即会互锁；各家集群的 Pod 网络又都依赖 CNI DaemonSet 分配可达 Pod IP。冷启动时若未豁免 `kube-system`，CNI 与隧道代理创建被 Webhook 拒单；而没有 CNI 与隧道，Webhook Pod 自身也无法联网应答。
3. **`cert-manager` `cainjector` 证书失步双锁** [[7]](https://cert-manager.io/docs/concepts/webhook/)：`kube-apiserver` 靠 `caBundle` 验证 Webhook HTTPS 证书，`cainjector` 则需先在 `kube-system` 拿到 `Lease` 选主锁才能刷新 `caBundle`。一旦旧证书过期报 `x509: certificate signed by unknown authority`，且钩子又拦住了 `cert-manager` 的 `Pod`/`Secret` 或 `kube-system` `Lease`，修复证书的写操作本身会被旧证书失败强拦。
4. **`Mutating` 边车自我注入与状态对象绕过**：`istio-sidecar-injector` 或 `vault-agent-injector` 未排除自身空间时会给自身注入未就绪边车形成死锁；另需注意 CVE-2021-25735 [[9]](https://github.com/kubernetes/kubernetes/issues/100096)：kube-apiserver 向 Validating Webhook 传递 `Node` 更新时缺失部分旧字段，依赖 Node 旧状态做拒绝判断的钩子可被绕过（v1.21.0、v1.20.6、v1.19.10、v1.18.18 修复）。

### 2.3 拒绝“全 Fail”与“全 Ignore”非黑即白：四象限 `failurePolicy` 决策矩阵

遭遇自锁后把全部钩子一刀切改为 `failurePolicy: Ignore`（Fail-Open）同样危险——`Ignore` 意味着调用 Webhook 出错时请求直接放行 [[1]](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)：攻击者只需发包打挂 Webhook Pod，就能在降级窗口内拉起挂载 `hostPath: /` 与未验签镜像的特权容器。必须按安全后果（纵轴）与故障爆炸半径（横轴）四象限分层（对应本文第 2.3 节矩阵）：

![按安全后果与爆炸半径四象限决策 failurePolicy](assets/15-admission-webhook-resilience/fig-04.svg)

- **右上（高安全后果 × 高爆炸半径）→ 迁入 API Server 原生 CEL**：禁特权、禁危险 `hostPath`、强制非 root 等全局红线迁入内置 PSS（见 [`SEC-14`](./14-k8s-controlplane-security.md)）与原生 CEL：`0` 外部网络跳数根除自锁，保持 `Fail` 零绕过暴露窗口。
- **左上（高安全后果 × 低爆炸半径）→ 外置 `Fail` + 严格豁免系统空间**：需外呼透明日志与 KMS 的 Cosign 镜像签名验签钩子（见 [`SEC-16`](./16-supply-chain-slsa-sigstore.md)）保留外置 `Fail`，但 `timeoutSeconds` 压至 `3 s`，强制排除 `kube-system`、`kube-node-lease` 与自身空间。
- **左下（低安全后果 × 低爆炸半径）→ `failurePolicy: Ignore` + 异步巡检**：部门标签与默认注解补齐设 `Ignore`、`2 s` 超时放行不阻塞发布，靠后台 `Audit` 报表异步追平。
- **右下（低安全后果 × 高爆炸半径）→ 严禁上线**：`namespaceSelector` 空匹配全局或拦截 `Lease`/`Endpoints`，必须在 CI 阶段直接封禁。

### 2.4 集群已陷入死锁时的现场破窗（Break-Glass）救援命令

`kube-apiserver` 对 `ValidatingWebhookConfiguration` / `MutatingWebhookConfiguration` 等准入配置对象的写请求一律不调用经 API 注册的 Webhook（防循环依赖，与 `rules` 怎么写无关），修改故障 Webhook 配置的 `PATCH` 请求不会被它自己拦住 [[26]](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/admission/plugin/webhook/predicates/rules/rules.go)，可在 `5 min` 内三步破锁：

```bash
# 1. 备份现场配置后，原子 Patch 将 failurePolicy 临时切为 Ignore 破开死锁
kubectl get validatingwebhookconfiguration deny-latest-tag-global -o yaml > /tmp/bak-webhook.yaml
kubectl patch validatingwebhookconfiguration deny-latest-tag-global --type='json' \
  -p='[{"op": "replace", "path": "/webhooks/0/failurePolicy", "value": "Ignore"}]'

# 2. 确认 Webhook Pod 与系统组件在 30 s 内恢复存活端点，补齐系统空间豁免后再切回 Fail
kubectl get pods,endpoints -n sec-webhook
```

> ⚠️ 绝境逃生：若 API Server 已被挂起请求占满、连 `patch` Webhook 配置也报 `429`：① 自建集群经应急 SSH CA（见 [`SEC-13`](./13-bastion-ssh-audit.md)）改 `1` 台控制面 `/etc/kubernetes/manifests/kube-apiserver.yaml` 的 `--disable-admission-plugins` 短暂摘除钩子后还原；② 托管集群使用离线封存的 `system:masters` 破窗凭据（在 APF 中归入最高优 `exempt` 免排队通道 [[4]](https://kubernetes.io/docs/concepts/cluster-administration/flow-control/)）穿透 `429` 删掉畸形配置。

---

## 第 3 章 · 根除跨网自锁：将进程外 Webhook 迁入原生 CEL（`ValidatingAdmissionPolicy` 与 `MutatingAdmissionPolicy`）

消灭“调集群内 Pod 才能创建 Pod”死锁的最彻底手段是消除跨网调用。Kubernetes `v1.30` GA 的 KEP-3488 `ValidatingAdmissionPolicy` [[10]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/3488-cel-admission-control) [[11]](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) 与 `v1.32` 引入（alpha）、`v1.36` GA 的 KEP-3962 `MutatingAdmissionPolicy` [[14]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/3962-mutating-admission-policies) [[15]](https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy/) 将 Google CEL [[12]](https://github.com/cel-expr/cel-spec) 求值器嵌入 `kube-apiserver` 进程内。

### 3.1 进程内 CEL 三层求值架构与确定性 CPU 成本预算（Cost Budget）

为防慢表达式打满控制面 CPU，Kubernetes 为原生 CEL 构建了三层隔离沙箱 [[13]](https://kubernetes.io/docs/reference/using-api/cel/)：

![进程内 CEL 将准入求值从跨网毫秒级压至微秒级](assets/15-admission-webhook-resilience/fig-05.svg)

1. **编译缓存层（AST 静态类型推导与字节码驻留）**：策略写入时即对照 OpenAPI Schema 做静态类型推导拦下字段拼写错，AST 编译后驻留内存复用，省去 JSON 序列化与 TLS 握手。
2. **成本预算层（非图灵完备与两级步数熔断）**：CEL 保持非图灵完备 [[12]](https://github.com/cel-expr/cel-spec)，禁无界循环与递归，正则 `matches()` 绑定线性时间 RE2 引擎（$`O(n)`$）；`kube-apiserver` 把单个表达式的成本上限设为 `1,000,000` 个成本单位（源码注释约合 `0.1 s`），每个 `ValidatingAdmissionPolicyBinding` 的运行时总预算 `10,000,000`（约 `1 s`）[[13]](https://kubernetes.io/docs/reference/using-api/cel/) [[27]](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/apis/cel/config.go)；常规规则耗 `50–2,000` 单位、单次求值 `15 μs–80 μs` 是量级估计，没有官方实测。
3. **绑定执行层（`0` 网络跳数与 `paramKind` 本地缓存）**：同一策略可按空间绑定 `Deny` / `Warn` / `Audit`，通过 `paramKind` 读取本地 Informer 缓存 CRD，全程 `0` 网络跳数、`0` 外部 Pod 依赖，工作节点全挂亦零死锁。

### 3.2 生产级原生 CEL 校验与变更策略实战清单

以下生产清单用 `ValidatingAdmissionPolicy` 强制锁定 `@sha256:` 镜像摘要（衔接 [`SEC-16`](./16-supply-chain-slsa-sigstore.md)）并禁 `hostPath`，同时用 `MutatingAdmissionPolicy` 自动补齐 `RuntimeDefault` Seccomp：

```yaml
# 1. 原生 CEL 验证策略：强制锁定 @sha256: 摘要并拦截 hostPath（0 外部 Webhook 依赖）
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: require-immutable-digest-and-no-hostpath
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  variables:
    - name: allContainers
      expression: "object.spec.containers + object.spec.?initContainers.orValue([]) + object.spec.?ephemeralContainers.orValue([])"
  validations:
    - expression: "!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.hostPath))"
      message: "SEC-15 护栏拦截：严禁业务 Pod 挂载宿主机 hostPath 卷"
      reason: Forbidden
    - expression: "variables.allContainers.all(c, c.image.contains('@sha256:'))"
      messageExpression: "'SEC-15 护栏拦截：容器镜像必须锁定 @sha256: 摘要，违规 Pod: ' + object.metadata.name"
      reason: Invalid
---
# 2. 策略绑定：排除系统空间，对生产空间强阻断（Deny），同时写审计事件
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: bind-immutable-digest-prod
spec:
  policyName: require-immutable-digest-and-no-hostpath
  validationActions: ["Deny"]
  matchResources:
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: ["kube-system", "kube-public", "kube-node-lease"]
        - key: env
          operator: In
          values: ["prod"]
---
# 3. 原生 CEL 变更策略（KEP-3962）：进程内自动补齐 RuntimeDefault Seccomp
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicy
metadata:
  name: default-seccomp-runtime-default
spec:
  failurePolicy: Fail
  reinvocationPolicy: IfNeeded
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
  mutations:
    - patchType: ApplyConfiguration
      applyConfiguration:
        expression: >
          Object{
            spec: Object.spec{
              securityContext: Object.spec.securityContext{
                seccompProfile: Object.spec.securityContext.seccompProfile{
                  type: has(object.spec.securityContext) && has(object.spec.securityContext.seccompProfile)
                        ? object.spec.securityContext.seccompProfile.type : "RuntimeDefault"
                }
              }
            }
          }
```

### 3.3 原生 CEL、Kyverno 与 OPA Gatekeeper 的能力边界与协同演进

引入原生 CEL 后，准入护栏收敛为“进程内快路径 + 进程外重 I/O 路径”双层架构 [[17]](https://kyverno.io/docs/policy-types/cluster-policy/validating-admission-policy/) [[19]](https://open-policy-agent.github.io/gatekeeper/website/docs/validating-admission-policy/)：

![字段级准入迁入原生 CEL 仅外调验签保留外置钩子](assets/15-admission-webhook-resilience/fig-06.svg)

- **原生 CEL 准入策略（覆盖 `80%` 字段级护栏）**：仅依赖请求对象（`object`/`oldObject`）、`namespaceObject`、`request.userInfo` 及静态参数 CRD 的规则（禁特权、禁 `NodePort`、锁镜像摘要、补默认上下文）一律下沉原生 CEL，延迟锁在 `15 μs–80 μs`，`0` 外部 Pod 免疫死锁。
- **Kyverno（HTTPS p99 `8 ms–35 ms`）** [[16]](https://kyverno.io/docs/installation/customization/) [[17]](https://kyverno.io/docs/policy-types/cluster-policy/validating-admission-policy/)：强于 Cosign 镜像签名验签（`verifyImages`）与新空间资源自动克隆（`generate`）；用 CEL 编写的校验规则可由 Kyverno 自动生成原生 VAP，仅外网验签走 HTTPS Webhook（配 `3` 副本 + 系统豁免）。
- **OPA Gatekeeper（HTTPS p99 `5 ms–25 ms`）** [[18]](https://open-policy-agent.github.io/gatekeeper/website/docs/exempt-namespaces/) [[19]](https://open-policy-agent.github.io/gatekeeper/website/docs/validating-admission-policy/)：基于 Rego（见 [`SEC-08`](./08-iam-rbac-policy.md)），擅长跨平台策略复用、跨资源缓存校验与 `External Data Provider` 扩展；开启 `K8sNativeValidation` 双引擎后可优先下推 CEL 求值。

---

## 第 4 章 · 外置引擎高可用与渐进式上线护栏：不可变豁免边界、三副本反亲和与四阶段灰度门禁

对保留在进程外的 `20%` Kyverno / Gatekeeper 钩子，必须以不可变豁免、三副本反亲和与四阶段灰度门禁压平自锁与误杀风险。

### 4.1 四道控制面生命线强制豁免规则（用不可变标签取代手工标签）

自定义标签（如 `webhook-ignore: "true"`）易被 GitOps 误冲掉引爆死锁；`v1.21+` 由 API Server 强制维护不可篡改的内置标签 `kubernetes.io/metadata.name` [[25]](https://kubernetes.io/docs/reference/labels-annotations-taints/#kubernetes-io-metadata-name)。外置 `Fail` 钩子必须落实四条硬豁免 [[23]](https://www.cisecurity.org/benchmark/kubernetes)：

1. **命名空间硬豁免**：用 `kubernetes.io/metadata.name` `NotIn` 排除 `kube-system`、`kube-public`、`kube-node-lease`、`kyverno`、`gatekeeper-system` 与 `cert-manager`，并在引擎 `Config` / `resourceFilters` 双重声明。
2. **心跳与发现资源硬豁免**：严禁 `apiGroups: ["*"]` 或 `resources: ["*"]`；显式禁拦 `coordination.k8s.io/leases`、`endpoints`、`endpointslices`、`events`、`tokenreviews` 与 `subjectaccessreviews`。
3. **自管理接口硬豁免**：禁拦 `admissionregistration.k8s.io` 与 `apiregistration.k8s.io`，并以 RBAC 锁死写权限（见 [`SEC-14`](./14-k8s-controlplane-security.md)）。
4. **受审计 JIT 紧急破窗豁免**：通过 `matchConditions` 仅对 JIT 审批签发（见 [`SEC-13`](./13-bastion-ssh-audit.md)）的 `system:EmergencyBreakGlass` 组放行非逃逸规则，实时写 WORM 审计触发复核。

### 4.2 外置 Webhook 服务端自身的高可用防驱逐底座

要让外置 Webhook 单体可用性突破 `99.95%`，其 Deployment 必须配置高优防驱逐与硬反亲和 [[16]](https://kyverno.io/docs/installation/customization/) [[20]](https://aws.github.io/aws-eks-best-practices/reliability/docs/controlplane/)：

```yaml
spec:
  replicas: 3                                     # 至少 3 副本，禁止单点或缩容低于 3
  template:
    spec:
      priorityClassName: system-cluster-critical  # 内置 PriorityClass，值 2000000000（低于 system-node-critical 的 2000001000）
      topologySpreadConstraints:
        - { maxSkew: 1, topologyKey: topology.kubernetes.io/zone, whenUnsatisfiable: DoNotSchedule, labelSelector: { matchLabels: { app: admission-webhook } } }
      affinity:
        podAntiAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
            - { labelSelector: { matchLabels: { app: admission-webhook } }, topologyKey: kubernetes.io/hostname }
```

同时绑定 `PodDisruptionBudget`（`minAvailable: 2`），确保节点排水至少保留 `2` 个就绪端点；并将后台审计扫描 Pod 与实时准入 Pod 拆分为独立 Deployment，防止周期全量扫描触发内存毛刺连累准入接口。

### 4.3 准入策略变更的四阶段渐进灰度门禁

新策略直接以 `Enforce` 上线极易熔断全集群交付流水线，必须严格执行本文第 4.3 节四阶段门禁：

![准入新规四阶段灰度门禁将线上变更误杀率压至零](assets/15-admission-webhook-resilience/fig-07.svg)

1. **① CI 离线左移（每次 PR 必跑）**：用 `kyverno test` 或 `gator verify` 回放线上历史清单与系统样例，单测通过率 `100%` 且耗步远低于 `1,000,000` 步。
2. **② 静默盘点期（`Audit / Ignore`，`7 d`）**：线上 `0` 阻断，违例写入 `PolicyReport`，观察满 `7 d` 确认系统组件 `0` 误报并识别存量债务。
3. **③ 终端告警期（`Warn`，HTTP `299`，`7 d`）**：返回 HTTP `299 Warning` 在 `kubectl` 与流水线打印黄字告警，要求增量发布连续 `7 d` 违例告警归 `0`。
4. **④ 金丝雀转强拦（`Enforce / Deny`，`24 h` 金丝雀后全量）**：单业务空间烘烤 `24 h`，确认 p99 `< 50 ms` 且误杀率 `0%` 后推向全量生产空间：

```bash
kyverno apply ./policies/require-digest.yaml --resource ./snapshots/prod-deployments.yaml --policy-report
gator test --filename=./gatekeeper/templates/ --filename=./gatekeeper/constraints/ --filename=./snapshots/
```

---

## 第 5 章 · 典型 Kubernetes 准入自锁故障复盘与五分钟应急排障树

故障档案库 `k8s.af` [[22]](https://k8s.af/) 与公有云控制面排障手册 [[5]](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/optimize-webhooks) [[20]](https://aws.github.io/aws-eks-best-practices/reliability/docs/controlplane/) [[21]](https://learn.microsoft.com/en-us/troubleshoot/azure/azure-kubernetes/create-upgrade-delete/troubleshoot-apiserver-etcd) 都记录过准入 Webhook 失当引发的集群故障（`k8s.af` 收录了 Jetstack 2019 年 GKE 节点自动修复撞上 ValidatingWebhookConfiguration 致集群中断的复盘）。

### 5.1 【示意】复盘一：滚动升级撞上未豁免 `Fail` 钩子——`180 s` 内从单点离线到全集群 `429` 瘫痪

结合节点池升级自锁的典型故障模式 [[16]](https://kyverno.io/docs/installation/customization/) [[18]](https://open-policy-agent.github.io/gatekeeper/website/docs/exempt-namespaces/) [[22]](https://k8s.af/)：某生产集群外置钩子仅跑 `2` 副本且缺反亲和，配 `failurePolicy: Fail`、`timeoutSeconds: 10`、空 `namespaceSelector: {}` 并拦截 `pods` 与 `leases`。内核滚动升级（`0–12 min`）按四条轨道连环锁死：

![未豁免系统空间的 Fail 钩子在 180 s 内锁死集群](assets/15-admission-webhook-resilience/fig-08.svg)

- **`0–2 min`（副本双双离线）**：升级并发排空两台宿主机，`2` 个副本同时终止致 Service 剩 `0` 端点；`ReplicaSet` 新建 Pod 被自身 `Fail` 规则拒单，死锁咬合。
- **`1–3 min`（`180 s` 队列打爆）**：`50 QPS` 变更与心跳撞上 `10 s` 超时，按第 1.2 节旧式 `200` 写上限估算，钩子开始挂死后约 `4 s` 即占满席位（稳态需 `500` 席），第 `3 min`（`180 s`）前全局已返回 HTTP `429`。
- **`2–8 min`（`Lease` 断流雪崩）**：节点 `Lease` 续期与 `kube-system` CNI 创建受阻，节点批量变 `NotReady` 触发重调度洪流，反过来死顶 `200` 队列上限。
- **`6–12 min`（破窗与加固）**：第 `6 min` SRE 穿透拥塞 `patch` 切 `Ignore` 破锁；第 `8 min` 队列排空、恢复 `3` 副本反亲和就绪；第 `9 min` 至 `12 min` 补齐 `kubernetes.io/metadata.name` 豁免、剔除 `leases` 并压超时至 `3 s` 后切回 `Fail`。

### 5.2 【示意】复盘二：托管私有集群防火墙黑洞与 `cert-manager` 选主租约双锁

1. **GKE 私有集群防火墙黑洞**：GKE 私有集群自动创建的防火墙规则默认只允许控制面向节点与 Pod 发起 `443` 与 `10250` 端口的 TCP 连接 [[24]](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/latest/network-isolation)；当第三方 Webhook 容器监听 `8443`/`9443` 时，DNAT 后流量被安全组静默 `DROP`，每次请求挂满 `10 s` 报 `context deadline exceeded`。上线前必须实测控制面 CIDR 到 `targetPort` 的双向连通性。
2. **`cert-manager` `cainjector` 租约与 `caBundle` 死锁** [[7]](https://cert-manager.io/docs/concepts/webhook/)：冷启动重签 Webhook `Secret` 后，`cainjector` 需在 `kube-system` 获取 `Lease` 才能将新根证书刷入 `caBundle`；若宽泛钩子拦住 `kube-system`，`cainjector` 失锁而 `kube-apiserver` 持旧根证书报 `x509: certificate signed by unknown authority` 拒单。必须监控证书剩余寿命 `> 720 h`（`30 d`）（见 [`SEC-04`](./04-cert-rotation-outages.md)）并永久豁免选主租约。

### 5.3 五分钟准入阻塞与集群自锁应急排障决策树

收到准入超时或全局 HTTP `429` 告警时，按三分支决策树在 `5 min` 内定界破窗：

![准入控制阻塞或集群死锁五分钟应急排障决策树](assets/15-admission-webhook-resilience/fig-09.svg)

- **Webhook 存活 Pod 数为 `0`** → 临时 `patch` 切为 `Ignore` 破锁拉起 `3` 副本与 CNI，补齐 `kubernetes.io/metadata.name` 系统空间不可变标签豁免并剔除 `leases` 后切回 `Fail`。
- **报 `unknown authority` 错** → 核查 `kube-system` `Lease` 是否被拦以恢复 `cainjector` 选主，必要时从 `Secret` 手工回填根证书至 `caBundle` 并确认剩余寿命 `> 720 h`。
- **端点存活但耗时逼近 `10 s`** → 收紧 `timeoutSeconds` 至 `3 s` 将挂起数由 `500` 压至 `150` 保住 `200` 并发池，并将字段规则热迁原生 CEL（`15 μs–80 μs` 内存求值）。

---

## 第 6 章 · Runbook：Kubernetes 准入控制护栏与防死锁检查清单

- [ ] **空命名空间选择器清零**：扫描全集群 Webhook 配置，确认 `failurePolicy: Fail` 钩子使用空 `namespaceSelector: {}` 数量为 `0`。
- [ ] **系统空间不可变标签硬豁免**：确认外置钩子均通过 `kubernetes.io/metadata.name` `NotIn` 排除 `kube-system`、`kube-public`、`kube-node-lease`、`kyverno`、`gatekeeper-system` 与 `cert-manager`。
- [ ] **心跳与自管理资源禁拦**：确认 `coordination.k8s.io/leases`、`endpoints`、`endpointslices`、`events` 与 `admissionregistration.k8s.io/*` 拦截数为 `0`，无 `*` 通配规则。
- [ ] **超时压降与并发水位核算**：确认外置钩子 `timeoutSeconds <= 3`（非关键 `Ignore` 钩子 `<= 2`）；用 `python3 tools/arith.py webhook_avail` 校验挂起数 `< 80%` `max-mutating-requests-inflight`（默认 `200`）。
- [ ] **原生 CEL 进程内迁移率**：盘点存量策略，将无需外部 I/O 的字段校验与默认注入迁入 `v1.30` `ValidatingAdmissionPolicy` 与 `v1.36` GA 的 `MutatingAdmissionPolicy`，迁移率 `>= 80%`。
- [ ] **CEL 步数预算监控**：校验单表达式远低于 `1,000,000` 步、单请求低于 `10,000,000` 总预算，进程内求值 p99 稳定在 `15 μs–80 μs`。
- [ ] **Mutating 重入收敛**：仅对确需二次补齐安全字段的变更钩子设 `reinvocationPolicy: IfNeeded`，监控重入计数无异常放大。
- [ ] **三副本反亲和与防驱逐**：确认外置准入 Deployment 副本 `>= 3`、跨节点硬反亲和、挂载 `system-cluster-critical`（`2000000000`）、`PDB` `minAvailable >= 2`，且与后台审计 Pod 拆分。
- [ ] **私有集群防火墙双向预检**：在 GKE / EKS / AKS 确认控制面子网到 Webhook `targetPort`（`8443`/`9443`）安全组与 `NetworkPolicy` 放通，`calling_webhook_error` 为 `0`。
- [ ] **TLS 证书寿命与 `caBundle` 对齐**：监控 Webhook 证书剩余寿命 `> 720 h`（`30 d`），校验 `caBundle` 与对应 `Secret` `ca.crt` 摘要 `100%` 一致。
- [ ] **四阶段灰度晋级门禁**：新规强制走完 CI 离线回放（`100%`）、`7 d` `Audit`（系统 `0` 误报）、`7 d` `Warn`（HTTP `299` 违例归 `0`）与 `24 h` 金丝雀（p99 `< 50 ms`、误杀率 `0%`）后方切 `Enforce / Deny`。
- [ ] **破窗演练与 WORM 审计**：每季度演练副本归零与超时故障，验证 `5 min` 内 `patch` 破锁恢复，`system:EmergencyBreakGlass` 豁免操作 `100%` 实时写入外部 WORM 审计。

---

## 延伸阅读

- Webhook TLS 证书自动续期与过期事故复盘回看 [`SEC-04｜全自动证书生命周期`](./04-cert-rotation-outages.md)；OPA Rego 求值模型详见 [`SEC-08｜细粒度授权与策略引擎`](./08-iam-rbac-policy.md)。
- 离线破窗凭据封存、JIT 临时提权与 WORM 审计链见 [`SEC-13｜生产运维访问与不可篡改审计`](./13-bastion-ssh-audit.md)；API Server 鉴权链与内置 PSS 基线见上一篇 [`SEC-14｜Kubernetes 控制面安全加固`](./14-k8s-controlplane-security.md)。
- 外置 `Fail` 钩子承载的 SLSA 构建证明与 Sigstore Cosign 镜像部署验签紧接下一篇 [`SEC-16｜软件供应链安全`](./16-supply-chain-slsa-sigstore.md)；CEL 采用 RE2 线性正则引擎防范指数回溯打满 CPU 的推导详见 [`SEC-17｜应用边界防护与规则安全变更`](./17-waf-bot-edge-guardrails.md)。
- 📎 [CTL-12｜协调循环与自动化爆炸半径](https://zyaochen.github.io/sre-control/12-reconcile-automation-blast-radius/)（SRE-Control）：协调循环与自动化的速率护栏

## 参考文献

[1] Kubernetes SIG-API-Machinery. *Dynamic Admission Control* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)
[2] Kubernetes Documentation. *Admission Controllers Reference* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/)
[3] Kubernetes Documentation. *Dynamic Admission Control — Reinvocation Policy* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#reinvocation-policy](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#reinvocation-policy)
[4] Kubernetes Documentation. *API Priority and Fairness (APF)* (2024) [https://kubernetes.io/docs/concepts/cluster-administration/flow-control/](https://kubernetes.io/docs/concepts/cluster-administration/flow-control/)
[5] Google Cloud GKE Documentation. *Ensure control plane stability when using webhooks* (2026) [https://docs.cloud.google.com/kubernetes-engine/docs/how-to/optimize-webhooks](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/optimize-webhooks)
[6] Kubernetes Documentation. *Admission Webhook Good Practices* (2024) [https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/#avoid-self-mutation](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/#avoid-self-mutation)
[7] cert-manager Project. *All About the cert-manager Webhook* (2024) [https://cert-manager.io/docs/concepts/webhook/](https://cert-manager.io/docs/concepts/webhook/)
[8] Kubernetes SIG-Node & SIG-API-Machinery. *Leases & Node Heartbeats (coordination.k8s.io/v1)* (2024) [https://kubernetes.io/docs/concepts/architecture/leases/](https://kubernetes.io/docs/concepts/architecture/leases/)
[9] Kubernetes Security Response Committee. *CVE-2021-25735: Validating Admission Webhook does not observe some previous fields* (2021) [https://github.com/kubernetes/kubernetes/issues/100096](https://github.com/kubernetes/kubernetes/issues/100096)
[10] Kubernetes Enhancement Proposals. *KEP-3488: CEL for Admission Control (ValidatingAdmissionPolicy)* (2024) [https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/3488-cel-admission-control](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/3488-cel-admission-control)
[11] Kubernetes Documentation. *Validating Admission Policy (GA in v1.30)* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
[12] Google Open Source. *Common Expression Language (CEL) Specification & Cost Semantics* (2024) [https://github.com/cel-expr/cel-spec](https://github.com/cel-expr/cel-spec)
[13] Kubernetes Documentation. *Common Expression Language in Kubernetes: Resource Constraints & Runtime Cost Budget* (2024) [https://kubernetes.io/docs/reference/using-api/cel/](https://kubernetes.io/docs/reference/using-api/cel/)
[14] Kubernetes Enhancement Proposals. *KEP-3962: Mutating Admission Policies (MutatingAdmissionPolicy)* (2025) [https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/3962-mutating-admission-policies](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/3962-mutating-admission-policies)
[15] Kubernetes Documentation. *Mutating Admission Policy* (2025) [https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy/](https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy/)
[16] CNCF Kyverno Project. *Configuring Kyverno Webhooks, Resource Filters, and High Availability* (2024) [https://kyverno.io/docs/installation/customization/](https://kyverno.io/docs/installation/customization/)
[17] CNCF Kyverno Project. *Generating Kubernetes ValidatingAdmissionPolicies from Kyverno Policies* (2024) [https://kyverno.io/docs/policy-types/cluster-policy/validating-admission-policy/](https://kyverno.io/docs/policy-types/cluster-policy/validating-admission-policy/)
[18] CNCF OPA Gatekeeper Project. *Exempting Namespaces from Gatekeeper & Webhook Operations* (2024) [https://open-policy-agent.github.io/gatekeeper/website/docs/exempt-namespaces/](https://open-policy-agent.github.io/gatekeeper/website/docs/exempt-namespaces/)
[19] CNCF OPA Gatekeeper Project. *ValidatingAdmissionPolicy (CEL) Integration & Gator CLI Testing* (2024) [https://open-policy-agent.github.io/gatekeeper/website/docs/validating-admission-policy/](https://open-policy-agent.github.io/gatekeeper/website/docs/validating-admission-policy/)
[20] AWS EKS Best Practices Guides. *Control Plane & Admission Webhook Reliability Best Practices* (2024) [https://aws.github.io/aws-eks-best-practices/reliability/docs/controlplane/](https://aws.github.io/aws-eks-best-practices/reliability/docs/controlplane/)
[21] Microsoft Learn. *Troubleshoot API Server and etcd Problems in AKS (Custom Webhook Deadlocks & Konnectivity)* (2025) [https://learn.microsoft.com/en-us/troubleshoot/azure/azure-kubernetes/create-upgrade-delete/troubleshoot-apiserver-etcd](https://learn.microsoft.com/en-us/troubleshoot/azure/azure-kubernetes/create-upgrade-delete/troubleshoot-apiserver-etcd)
[22] Cloud Native Failure Stories. *Kubernetes Failure Stories (k8s.af): Admission Webhook Outages & Cluster Self-Lockouts* (2024) [https://k8s.af/](https://k8s.af/)
[23] Center for Internet Security (CIS). *CIS Kubernetes Benchmark v1.9.0* (2024) [https://www.cisecurity.org/benchmark/kubernetes](https://www.cisecurity.org/benchmark/kubernetes)
[24] Google Cloud GKE Documentation. *Customize your network isolation in GKE* (2026) [https://docs.cloud.google.com/kubernetes-engine/docs/how-to/latest/network-isolation](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/latest/network-isolation)
[25] Kubernetes Documentation. *Well-Known Labels, Annotations and Taints: kubernetes.io/metadata.name* (2026) [https://kubernetes.io/docs/reference/labels-annotations-taints/#kubernetes-io-metadata-name](https://kubernetes.io/docs/reference/labels-annotations-taints/#kubernetes-io-metadata-name)
[26] Kubernetes Source. *apiserver admission webhook rules: IsExemptAdmissionConfigurationResource* (2026) [https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/admission/plugin/webhook/predicates/rules/rules.go](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/admission/plugin/webhook/predicates/rules/rules.go)
[27] Kubernetes Source. *apiserver CEL cost limits: PerCallLimit / RuntimeCELCostBudget* (2026) [https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/apis/cel/config.go](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/apis/cel/config.go)

---

上一篇：[SEC-14｜云原生与供应链｜Kubernetes 控制面安全加固：API Server 认证鉴权链、etcd 静态加密、Pod 安全标准与元数据 SSRF 封堵](./14-k8s-controlplane-security.md) · [目录](./README.md) · 下一篇：[SEC-16｜云原生与供应链｜软件供应链安全：依赖投毒路径、SLSA 构建等级、SBOM 漏洞定界、Sigstore 无密钥签名与部署验签](./16-supply-chain-slsa-sigstore.md)
