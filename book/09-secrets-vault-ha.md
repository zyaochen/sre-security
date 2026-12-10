# SEC-09｜身份与机密｜动态凭据与机密管理高可用：静态密钥清零、Vault Raft 封存解封、租约续期风暴与泄露秒级轮换

> 🎯 **这篇文档解决什么问题**：硬编码在 `.env`、Git 历史、CI 变量或 Kubernetes `Secret` 中的长效静态凭据（云 `AK/SK`、数据库超级密码），一旦随构建日志或终端木马外泄，常在数月乃至 `5 年` 潜伏期内赋予攻击者无限制搬运权限；而盲目切向 HashiCorp Vault 或 OpenBao 动态短凭据却缺乏韧性核算时，又会诱发三类反向生产事故——宿主机重启陷入 Shamir 手工解封停摆、`10,000` 个无连接池 Pod 每 `60 s` 拉取动态库账号使 Vault Raft WAL 与 PostgreSQL `pg_authid` 同步过载，或上游 Vault 封存（HTTP `503`）期间因缺少本地缓存导致弹性扩容 `100%` 卡死。本文从推送阻断与云 OIDC 工作负载身份联邦清零静态密钥出发，拆解 Vault 密码学屏障、KMS 自动解封与集成 Raft 存储，用算术复盘动态租约风暴与 `Batch Token` 削峰，对比 `External Secrets Operator` 与 `CSI Driver` 的断联容灾边界，最后给出双槽位（`Active + Next`）`15 min` 零断流轮换 SOP 与四起泄密故障复盘。
>
> 使用方式：推进去静态 `AK/SK` 与 CI/CD OIDC 改造重点读第 1 章；规划运维 Vault / OpenBao 集群按第 2→3→4 章阅读并用 `python3 tools/arith.py vault_lease` 核算续期 QPS 与数据库 `ROLE` DDL 速率；线上遭遇凭据外泄、Vault 封存 `503` 或系统表膨胀的值班工程师，直接翻至第 5 章应急时间轴与第 6 章 Runbook 止血。公开标准与事故数据核对于 2026 年 12 月。

## 导读 · 先给结论

机密管理的核心张力在于安全侧要求极短凭据寿命压缩暴露面，可用性侧要求控制面抖动或封存时不反噬在线业务。全篇收敛为四条核心结论：

1. **用 `< 100 ms` 推送阻断与 `300 s` OIDC 联邦把静态 `AK/SK` 归 `0`**：`git rm` 抹不掉历史 Blob，需在入库前同步拦截高熵凭据，并在 CI/CD 与 Kubernetes 中以平台签发的短期 JWT（GitHub Actions 约 `5 min`）换取默认 `3,600 s` 的云 STS 临时票据。
2. **靠密码学屏障保证磁盘 `100%` 密文，靠云 KMS Auto-Unseal 实现 `< 5 s` 自愈**：Vault 与 OpenBao 在 Raft/BoltDB 之上以 `AES-256-GCM` 屏障隔离明文；生产集群告别耗时 `15–60 min` 凑齐 `3` 份分片的 Shamir 手工解封，改用启动仅调 `1` 次 `Decrypt` 的云 KMS 自动解封并离线封存 `3-of-5` 恢复密钥。
3. **动态数据库凭据需配连接池与 `Batch Token` 防写放大**：按 `tools/arith.py vault_lease` 复算，`10,000` 个无池化 Pod 各持 `10` 条 `60 s` 租约（`max_ttl = 300 s`）会产生 `100,000` 活跃租约，把 Vault 续期推高至 `2,500 QPS`（超本文假设的 `300 QPS` 安全水位逾 `8` 倍）并制造 `666.67/s` 的 PostgreSQL `ROLE` DDL；收敛至 `6,000` Pod 连接池（`2` 条/Pod、`TTL = 900 s`）可降至 `20 QPS` 与 `6.67/s`，叠加上游 `60` 节点 PgBouncer 代理池（`TTL = 3,600 s`）更压至 `0.05 QPS`（降幅 `50,000` 倍）；万级 Pod 登录宜启用 `0` 字节落盘的 `Batch Token`（`hvb.*`）。
4. **断联靠 ESO 本地加密缓存兜底，泄密靠双槽位 `15 min` 零断流轮换**：Vault 返回 HTTP `503` 期间，Agent Sidecar 与 CSI Driver 直挂会导致新扩容 Pod `100%` 阻塞，而 `External Secrets Operator` 配合 `etcd` KMS v2 缓存可保住 `100%` 弹性扩容；确认泄密后按“槽位 B 预置 → 热重载切流 → `2 min` 零调用确认 → 槽位 A 吊销”在 `15 min` 内无损切除旧钥。

---

## 第 1 章 · 静态密钥为何必然泄漏：Git 历史残留、推送阻断与云工作负载身份联邦

根据 NIST SP 800-57 Part 1 Rev. 5 [[1]](https://doi.org/10.6028/NIST.SP.800-57pt1r5) 对密码学凭据生命周期的定义，任何无硬件绑定、无自动过期上界的静态对等密钥（如云账号 `AccessKeyId / SecretAccessKey`、数据库长效口令、第三方 SaaS Webhook Token），其累计暴露风险随存活时长与分发副本数呈单调递增。GitGuardian《2024 机密蔓延报告》扫描公开 GitHub 提交记录发现，2023 年一年在公开 GitHub 提交中新检出机密 `12,778,599` 条；在首次出现即有效的机密中，超 `90%` 在泄露 `5 d` 后仍然有效 [[2]](https://www.gitguardian.com/state-of-secrets-sprawl-report-2024)。要改变“查漏补缺慢于搬运利用”的被动局面，工程防线需从“泄露后追查”前移到“推送前阻断 + 架构级消除静态凭据”：

![推送阻断与 OIDC 联邦从源头清零静态密钥](assets/09-secrets-vault-ha/fig-01.svg)

### 1.1 `.env`、Git 历史对象与 CI 构建日志的四条高频失守路径

生产事故复盘表明，静态机密极少在加密数据库内被直接暴力破解，绝大多数失守发生在开发构建与分发旁路：

1. **Git 对象库永久留痕**：误提交 `.env` 后再执行 `git rm .env && git commit`，原明文仍完整保存在 `.git/objects/` 的 Blob 或 Packfile 中。任何具备仓库 `clone` 权限者或仓库误设为 `Public` 的瞬间，一行 `git log -S "AKIA" -p --all` 即可还原数年前的生产密钥。
2. **容器镜像 OverlayFS 覆盖假象**：Dockerfile 第 `3` 层 `COPY .npmrc`、第 `5` 层 `RUN rm -f /root/.npmrc`，合并视图虽不可见，但 Registry 下发的第 `3` 层 `.tar.gz` 仍保留完整明文，执行 `docker save` 解包即露底。
3. **CI 环境变量全局注入**：流水线配置长效 `PROD_AWS_SECRET_KEY` 后，一旦排障脚本混入 `printenv` / `set -x` 或测试阶段执行了被投毒的依赖包（见 `SEC-16`），子进程读取 `/proc/self/environ` 即可外传全部构建机密。
4. **研发终端与脚本副本失控**：本地 `~/.aws/credentials`、Postman 导出文件、共享盘运维脚本与进程 Core Dump 复制出数十份静态副本，任一终端感染窃密木马即全线失守。

### 1.2 双层机密扫描防线：`< 100 ms` 推送阻断与全历史 API 存活性深扫

代码防泄漏须在“入库前同步拦截”与“入库后异步验活”双切面同时设防 [[3]](https://docs.github.com/en/code-security/concepts/secret-security/secret-scanning)。

第一道关卡是客户端 `pre-commit` 与服务端 `pre-receive` 推送保护（Push Protection）。推送保护在 Packfile 落盘前按服务商固定前缀正则（如 `AKIA[0-9A-Z]{16}`、`ghp_[A-Za-z0-9]{36}`）扫描增量 Diff，本地钩子可再叠加香农熵判断；本文以 `< 100 ms` 作为同步阻断的设计目标（非平台公布值）：

$$H(s) = -\sum_{i=1}^{k} p_i \log_2 p_i \quad (\text{bit/char})$$

常规变量名熵值约 `2.5–3.6 bit/char`，而 Base64 编码的 `32 B` 随机密钥（`44` 字符）约 `4.6–5.1 bit/char`（字符串内经验熵上限为 $`\log_2 44 \approx 5.46`$）。Gitleaks [[4]](https://github.com/gitleaks/gitleaks) 用前缀锚点叠加局部熵阈值压低误报，适合本地钩子与网关同步阻断。

第二道关卡是全历史与镜像层的存活性核验（Credential Verification）。TruffleHog [[5]](https://github.com/trufflesecurity/trufflehog) 检出疑似云凭据后，立即在沙箱调用无副作用的 `sts:GetCallerIdentity` 探活；确认返回 HTTP `200` 即在 `< 60 s` 内触发 P0 告警驱动自动轮换：

```bash
# 1. 提交前/CI 增量门禁：使用 gitleaks 扫描待合入提交区间，命中高危规则立即以非 0 退出码阻断流水线
gitleaks git --log-opts="origin/main..HEAD" --redact --no-banner --exit-code 1

# 2. 存量仓库全历史深扫：使用 trufflehog 遍历全部分支历史，仅输出经远端 API 实测存活（--only-verified）的有效凭据
trufflehog git file:///srv/repos/payment-service.git \
  --only-verified --json --no-update | \
  jq -r '[.DetectorName, .SourceMetadata.Data.Git.commit, .Raw[:8] + "***"] | @tsv'

# 3. 容器镜像全层扫描：逐层解压 OCI 镜像 tar 包，揪出被上层 rm 掩盖的底层残留密钥
trufflehog docker --image registry.example.com/prod/order-api:v2.4.1 --only-verified
```

注意：一旦凭据曾被推送到远端仓库（哪怕 `10 s` 后即执行 `git push --force` 覆写历史），都应按“已永久泄露”立即轮换吊销，因为公开与商业爬虫监听 GitHub Events 流抓取新提交的平均延迟已缩短至数秒级。

### 1.3 工作负载身份联邦（OIDC WIF）：把云平台静态 `AK/SK` 归零

扫描只能堵住代码泄密，治本的架构演进是利用 OpenID Connect Core 1.0 [[6]](https://openid.net/specs/openid-connect-core-1_0.html) 构建工作负载身份联邦（Workload Identity Federation, WIF），让 CI 构建容器与 Kubernetes Pod 无需持有任何静态云密钥即可按需换取受限临时票据 [[7]](https://docs.github.com/en/actions/concepts/security/openid-connect) [[8]](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html) [[9]](https://docs.cloud.google.com/iam/docs/workload-identity-federation)：

![OIDC 工作负载联邦用 5 min 令牌替代长效密钥](assets/09-secrets-vault-ha/fig-02.svg)

如上图所示，整条链路基于非对称公钥验签（`RS256` 或 `ES256`，见 `SEC-06`），全周期 `0` 共享私钥落盘：

1. **按任务签发短期断言**：GitHub Actions 开启 `id-token: write` 后向平台请求专用于目标 STS 的签名 JWT（有效期 `5 min` 即 `TTL = 300 s`）；Kubernetes 则由 kubelet 经 `TokenRequest` API 投射绑定 Pod UID、Namespace 与 `aud` 的轮换令牌 [[10]](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)。
2. **JWKS 验签与声明约束**：工作负载调用 `sts:AssumeRoleWithWebIdentity`（或 GCP STS Token Exchange），云 IAM 拉取 `/.well-known/openid-configuration` 验签后严格核对 `iss`、`aud` 与 `sub`。
3. **签发临时 STS 凭据**：云 STS 现场生成存活 `900 s` 至角色最长会话时长（默认 `3,600 s`，最多可设 `12 h`）的 `(AccessKeyId, SecretAccessKey, SessionToken)`，任务销毁即失效，静态 `AK/SK` 存量归 `0`。

OIDC 联邦最致命的漏洞是云 IAM Role 信任策略只验 `iss` 却漏锁 `sub` 与 `aud`——若写成宽泛的 `"repo:my-org/*"` 甚至漏写条件，同组织边缘仓库甚至外部仓库提 PR 即可冒用生产角色。信任策略必须用 `StringEquals` 同时焊死 `aud` 与分支/环境级 `sub`：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:acme-corp/checkout-svc:environment:prod-us-east"
        }
      }
    }
  ]
}
```

对于自建中间件（PostgreSQL、MySQL、Redis、内部微服务 API 密钥）等无法原生接入公有云 STS 的海量后端，我们就需要一套具备同等密码学隔离强度、高可用共识存储与动态租约编排能力的集中机密管理底座——这正是 HashiCorp Vault 与 Linux 基金会开源分支 OpenBao 的核心职责。

---

## 第 2 章 · Vault / OpenBao 核心架构：密码学屏障、Shamir 门限解封与 Raft 共识高可用

集中式机密管理系统一旦成为全网数千个微服务的凭据总枢纽，它自身就成了头号高价值攻击目标与单点可用性瓶颈。HashiCorp Vault [[11]](https://developer.hashicorp.com/vault/docs/internals/security) 及其在 2023 年许可证变更后由 Linux 基金会孵化的开源演进分支 OpenBao [[12]](https://openbao.org/docs/internals/architecture/) 采用完全一致的底层安全架构：假设底层存储磁盘、备份快照乃至存储网络流量随时可能被攻击者窃取，依靠一道严密的内存密码学屏障（Cryptographic Barrier）隔绝明文与持久化介质。

![Vault 密码学屏障确保底层 Raft 磁盘零明文](assets/09-secrets-vault-ha/fig-03.svg)

### 2.1 密码学屏障（Cryptographic Barrier）与三级密钥环

任何数据落入 BoltDB B+Tree 或 Raft WAL 前，均须穿过密码学屏障完成 `AES-256-GCM` 认证加密。屏障内实行三级密钥分离：

1. **数据加密密钥环（Keyring）**：加密 `KV v2`、租约元数据与令牌索引的 `256-bit` 对称密钥集合，仅驻留受保护进程内存（用集成 Raft 存储时官方强烈建议关闭 `mlock`，因为它与 BoltDB 的内存映射文件冲突，改为宿主机禁用 Swap 或只用加密 Swap，并剥离 `CAP_SYS_PTRACE`）。轮换时追加 `Term N+1` 加密新写，旧密钥留环供历史密文惰性解密。
2. **根密钥（Root Key）**：不直接加密业务数据，专以 `AES-256-GCM` 包装序列化后的 `Keyring`（密文落盘于 `core/keyring`）。
3. **解封密钥（Unseal / KMS Wrapper Key）**：专用于保护 `Root Key`。进程冷启动时内存尚无解封密钥，处于封存态（Sealed），除健康检查与解封外一切读写请求均返回 HTTP `503 Service Unavailable` [[14]](https://developer.hashicorp.com/vault/docs/concepts/seal)。

穿过屏障外发的审计日志（Audit Device）默认以受 Keyring 保护的盐值对全部敏感字段做 `HMAC-SHA256` 单向散列脱敏，既支持拿疑似泄露串做确定性哈希溯源，又防止日志平台沦为明文密码库。

### 2.2 Shamir `3-of-5` 门限分片 vs. 云 KMS 自动解封（Auto-Unseal）

传统默认模式采用 Shamir 秘密共享（SSS） [[13]](https://dl.acm.org/doi/10.1145/359168.359176)，在有限域 $`\text{GF}(2^8)`$ 上对 `32 B` 根密钥逐字节构造 $`k - 1`$ 阶随机多项式（常取 $`n = 5, k = 3`$ 即 `3-of-5` 门限）：

$$f(x) = a_0 + a_1 x + a_2 x^2 + \dots + a_{k-1} x^{k-1} \quad (\text{在 } \text{GF}(2^8) \text{ 中运算})$$

常数项 $`a_0`$ 为秘密字节，`5` 名保管人各持非零点 $`(x_i, f(x_i))`$。少于 `3` 份分片泄露 `0 bit` 信息；集齐任意 `3` 份即可由拉格朗日插值还原 $`a_0 = f(0)`$：

$$f(0) = \sum_{j=1}^{k} y_j \prod_{\substack{1 \le m \le k \\ m \ne j}} \frac{x_m}{x_m - x_j}$$

然而在云原生运维中，每次 Pod 驱逐、内核补丁重启或 OOM 重拉都会使节点重回 Sealed 封存态；靠人工凑齐 `3` 份分片敲 `vault operator unseal` 动辄断服 `15–60 min`。在线生产集群必须切至 云 KMS / HSM 自动解封（Auto-Unseal）：

![KMS 自动解封兼顾 5 s 自愈与离线门限恢复](assets/09-secrets-vault-ha/fig-04.svg)

- **KMS 自动解封（生产主力）**：`Root Key` 由云 KMS 或 Level 3 HSM 包装落盘（见 `SEC-05`）。Pod 启动瞬间仅向 KMS 发起 `1` 次 `Decrypt` 调用，`< 5 s` 内自动解开 `Root Key` 与 `Keyring` 归队，滚动升级零人工值守；原先的 `3-of-5` 分片转为离线分权保管的恢复密钥（Recovery Keys），专用于签发紧急 Root Token 或跨云迁移授权。
- **Transit 互解封的同底座死锁红线**：私有环境用上游 Vault `transit` 引擎替下游集群自动解封时，上下游严禁混部在同一批宿主机、存储或断电域，否则全站黑启动时极易因互等对方就绪而闭环死锁。

### 2.3 集成 Raft 存储（Integrated Storage）高可用仲裁与快照治理

现代 Vault 与 OpenBao 统一采用内置 Integrated Storage（Raft） [[15]](https://raft.github.io/raft.pdf) [[16]](https://developer.hashicorp.com/vault/docs/internals/integrated-storage)，将本地 BoltDB 与 Raft 日志合进单进程：

1. **跨 `3` 可用区的 `5` 节点黄金配比**：按多数派公式 $`Q = \lfloor N/2 \rfloor + 1`$，`3` 节点集群在滚动维护 `1` 台时若再遇 `1` 台故障即失仲裁；跨 `3` 个 AZ 部署 `5` 节点集群（多数派为 `3`，可容忍 `1` 维护 + `1` 故障）是生产标准解，切忌盲目扩至 `7` 节点徒增跨区复制延迟。
2. **Leader 磁盘 `fsync` 汇聚瓶颈**：仅 `1` 个 Active Leader 可写，其余 `4` 个 Follower 经内部 gRPC 透明转发写请求并同步密文 WAL，所有动态租约续期与有状态令牌创建的 I/O 压力 `100%` 汇聚在多数派节点的 NVMe SSD（要求 `fsync` p99 `< 10 ms`）上。

```hcl
# /etc/vault.d/vault.hcl — 5 节点跨可用区 Raft + 云 KMS Auto-Unseal 生产基准配置
ui            = false
disable_mlock = true   # 容器内禁用宿主机 Swap 后配合只读 tmpfs/无 ptrace 运行，避免容器授予 CAP_IPC_LOCK

storage "raft" {
  path    = "/var/lib/vault/raft"
  node_id = "vault-prod-az1-01"
  performance_multiplier = 1   # 保持最快心跳故障检出（Leader 失联约 1–2.5 s 内触发重选）

  retry_join {
    leader_api_addr         = "https://vault-0.vault-internal:8200"
    leader_ca_cert_file     = "/etc/vault/tls/ca.crt"
    leader_client_cert_file = "/etc/vault/tls/tls.crt"
    leader_client_key_file  = "/etc/vault/tls/tls.key"
  }
}

seal "awskms" {
  region     = "us-east-1"
  kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/mrk-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"
}

listener "tcp" {
  address       = "[::]:8200"
  cluster_address = "[::]:8201"
  tls_cert_file = "/etc/vault/tls/tls.crt"
  tls_key_file  = "/etc/vault/tls/tls.key"
  tls_min_version = "tls13"
}
```

日常巡检或变更前，通过以下四条只读命令确认屏障封存态、Raft 选主任期（Term）、节点日志追赶进度（Applied Index）并抓取原子加密快照：

```bash
# 1. 检查封存态、KMS Seal 类型、活跃 Leader 地址与当前 Raft Term
vault status -format=json | jq '{sealed, seal_type: .type, ha_enabled, is_self, active_time, raft_committed_index: .raft_committed_index}'

# 2. 核验 5 节点 Raft 投票成员健康度与日志索引差（正常情况下所有 Voter 差距应 < 100）
vault operator raft list-peers -format=json | jq '.data.config.servers[] | {node_id, address, leader, voter}'

# 3. 检查密码学屏障 Keyring 当前轮换代数与加密计数，确认远离 AES-GCM 2^32 随机 Nonce 红线
vault operator key-status

# 4. 在线导出原子一致性 Raft 密文快照（内含全部 KV 与租约密文，无 KMS 根密钥无法离线解开）
vault operator raft snapshot save /var/backups/vault/prod-$(date -u +%Y%m%dT%H%M%SZ).snap
```

即便搭建起跨 `3` 可用区、`5` 节点 NVMe SSD 加持的 Raft + Auto-Unseal 集群，许多团队在把业务大规模切上动态数据库凭据的第一周，还是导致整套 Vault 控制面和下游 PostgreSQL 主库双双过载不可用——根因正是被低估的动态租约膨胀与续期风暴。

## 第 3 章 · 动态凭据与租约续期风暴：数据库角色膨胀算术、Raft 写放大与 Batch Token 削峰

为消除中间件静态密码，Vault 的 Database Secrets Engine [[17]](https://developer.hashicorp.com/vault/docs/secrets/databases) 引入了按需即时建号（Just-in-Time Credential Issuance）机制：业务 Pod 启动时请求 `GET /v1/database/creds/order-rw`，Vault 立即使用自身持有的根管理连接在目标 PostgreSQL 或 MySQL 内执行一条带过期时间戳的 `CREATE ROLE` 语句，同步在内部 `Expiration Manager` 注册一条带 `lease_id` 的租约记录并返回随机账号密码；当租约到期或 Pod 主动销毁时，Vault 自动回调数据库执行 `DROP ROLE` 抹除该账号 [[17]](https://developer.hashicorp.com/vault/docs/secrets/databases)。

这套机制在几十个实例的演示环境里简洁可控，一旦不加连接池与周期核算直接推向万级容器集群，就会触发横跨机密控制面与数据库存储引擎的租约膨胀风暴（Lease Explosion Storm）。

### 3.1 动态租约续期 QPS 与数据库 `ROLE` DDL 速率算术

设集群运行着 $`P`$ 个业务 Pod，每个 Pod 同时维护 $`k`$ 类数据库动态凭据租约（例如主库读写 `1` 条 + 只读副本 `1` 条，则 $`k = 2`$；若代码错误地未复用连接池、每条并发工作线程各自拉取独立凭据，则 $`k`$ 会膨胀至 `10` 甚至更高）。单条凭据初始租约有效期为 $`T_{\text{lease}}`$（秒），允许续期的最长总寿命为 $`T_{\text{max}}`$（秒），以 Vault 官方 Go 客户端的 `LifetimeWatcher`（Vault Agent 同样基于它）为准，默认在剩余租期约 $`r_{\text{renew}} = 2/3`$ 处（另加少量抖动）发起续期请求；Spring Vault 则默认在到期前 `60 s` 续期，口径不同。

由此可精确推导出集群稳态并发活跃租约数 $`L_{\text{active}}`$、Vault 控制面承受的持续租约续期写吞吐 $`Q_{\text{renew}}`$，以及下游数据库主库每秒被迫执行的系统目录 DDL 事务速率 $`Q_{\text{DDL}}`$（每个租约达到 $`T_{\text{max}}`$ 强制轮换时，都会触发 `1` 次新账号 `CREATE ROLE` + `1` 次旧账号 `DROP ROLE`，合计 `2` 次目录变更）：

$$L_{\text{active}} = P \times k, \qquad Q_{\text{renew}} = \frac{L_{\text{active}}}{T_{\text{lease}} \times r_{\text{renew}}}, \qquad Q_{\text{DDL}} = \frac{2 \cdot L_{\text{active}}}{T_{\text{max}}}$$

直接调用仓库复算工具 `python3 tools/arith.py vault_lease` 对四组典型生产参数对表复算：

```bash
# 场景 1（反模式灾难）：10,000 Pod 无连接池复用（每 Pod 10 条连接各自申请凭据），TTL=60s，max_ttl=300s
$ python3 tools/arith.py vault_lease 10000 10 60 300
active leases 100,000, renew 2500.00 QPS, DB role DDL 666.67/s

# 场景 2（盲目超短周期）：10,000 Pod 开启进程连接池（每 Pod 2 条租约），但盲目把 TTL 压到 60s、max_ttl=300s
$ python3 tools/arith.py vault_lease 10000 2 60 300
active leases 20,000, renew 500.00 QPS, DB role DDL 133.33/s

# 场景 3（实例级连接池稳态基准）：6,000 Pod × 2 租约，TTL=900s (15 min)，max_ttl=3,600s (1 h)
$ python3 tools/arith.py vault_lease 6000 2 900 3600
active leases 12,000, renew 20.00 QPS, DB role DDL 6.67/s

# 场景 4（代理池终极收敛）：60 个 PgBouncer 代理节点统一持有后端动态凭据（每节点 2 租约），TTL=3,600s，max_ttl=86,400s
$ python3 tools/arith.py vault_lease 60 2 3600 86400
active leases 120, renew 0.05 QPS, DB role DDL 0.00/s
```

![无池化短租约把 Vault 续期推高至 2,500 QPS](assets/09-secrets-vault-ha/fig-05.svg)

对照上图对数坐标柱状图可见四组参数的量级落差：

- **场景 1 与场景 2（越线过载）**：`10,000` 个无池化 Pod 产生 `100,000` 条活跃租约，每秒向 Vault 发出 `2,500 QPS` 续期写请求（每次续期均需改写过期时间戳并经 Raft WAL 同步刷盘 `3` 节点），远超本文假设的 `300 QPS` 租约写安全水位（示意值，实际上限取决于 Raft 多数派磁盘的 `fsync` 延迟，须压测确定）；即便加上进程连接池（`20,000` 租约），`60 s` 超短 TTL 仍会打出 `500 QPS` 续期与 `133.33/s` 建删号 DDL。
- **场景 3 与场景 4（收敛达标）**：`6,000` Pod 连接池配 `TTL = 900 s`、`max_ttl = 3,600 s` 时，活跃租约稳在 `12,000` 条，续期降至 `20 QPS`、DDL 降至 `6.67/s`；若前端 Pod 以 OIDC/mTLS 连入 `60` 个 PgBouncer 代理实例，仅由代理池持有后端库动态租约（`120` 条、`TTL = 3,600 s`、`max_ttl = 86,400 s`），则续期降至 `0.05 QPS`、DDL 降至 `0.0028/s`（`< 0.01/s`），较场景 1 下降 `50,000` 倍。

### 3.2 为什么高频 `CREATE/DROP ROLE` 会锁死 PostgreSQL `pg_authid` 系统表？

关系型数据库每秒能承受数万条业务 `INSERT`，却扛不住每秒 `133.33/s`～`666.67/s` 的角色 DDL，根因在共享系统目录表（System Catalogs）的全局锁与 MVCC 机制 [[18]](https://www.postgresql.org/docs/16/catalog-pg-authid.html)：

1. **`pg_shdepend` 级联锁竞争**：`pg_authid`、`pg_auth_members` 与 `pg_shdepend` 是全实例共享目录表。若建号模板直接写 `GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO "{{name}}"`，面对 `150` 张业务表，单次发号会写入 `150` 条 `pg_shdepend` 记录并逐表申请元数据锁改写 `relacl` 数组；`300 s` 后 `DROP OWNED BY` 吊销时又须扫描剥离这 `150` 处引用，易与在线查询形成锁等待链。
2. **目录表死元组膨胀（Catalog Bloat）**：`DROP ROLE` 仅标记死元组而不立即释放空间。高频建删号期间一旦被慢报表长事务卡住 `OldestXmin` 阻塞 `autovacuum`，几十 KiB 的 `pg_authid` 数小时内便膨胀至数百 MiB，使每个新建 TCP 连接的身份查表从 `< 0.2 ms` 退化到数十毫秒，并触发全量 Backend 进程 `sinval` 缓存失效波动。
3. **Vault 僵尸租约堆积**：数据库目录锁超时导致 `DROP ROLE` 失败后，Vault `Expiration Manager` 会反复退避重试，未清租约常驻内存与 Raft 磁盘导致持续堆积上涨。

改进方案是预先在 PostgreSQL 内建 `1` 个 `NOLOGIN` 静态权限组角色（如 `app_order_rw_group`），动态账号仅用 `IN ROLE` 轻量继承而零触碰业务表 `relacl`：

```sql
-- 在 PostgreSQL 主库一次性初始化静态权限组角色（NOLOGIN 不可直接登录，仅承载表与序列权限）
CREATE ROLE app_order_rw_group NOLOGIN;
GRANT CONNECT ON DATABASE orders_prod TO app_order_rw_group;
GRANT USAGE ON SCHEMA public TO app_order_rw_group;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_order_rw_group;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_order_rw_group;
```

随后在 Vault 中注册仅操作角色成员关系、不动业务表 `relacl` 的发号与吊销模板：

```bash
vault write database/roles/order-rw \
  db_name="orders-pg-prod" \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE app_order_rw_group;" \
  revocation_statements="DROP ROLE IF EXISTS \"{{name}}\";" \
  default_ttl="15m" \
  max_ttl="1h"
```

注意区别：由于动态子角色自身不拥有任何数据库对象，亦未直接写入 `150` 张业务表的 `relacl`，创建与销毁均变为纯粹的单行 `pg_authid` / `pg_auth_members` 操作，耗时压至 `< 1 ms` 且消除了与业务表查询的元数据锁冲突。

### 3.3 `Service Token`（`hvs.*`）与 `Batch Token`（`hvb.*`）：化解万级实例冷启动风暴

除数据库租约外，机密控制面的另一高频压力源是工作负载认证本身签发的 Vault Token [[19]](https://developer.hashicorp.com/vault/docs/concepts/tokens)。当机房网络闪断恢复或 `10,000` 个批处理/微服务 Pod 同时拉起向 `/v1/auth/kubernetes/login` 认证时，两类令牌的内部架构差异决定了集群水位：

![Batch Token 零落盘化解万级 Pod 登录风暴](assets/09-secrets-vault-ha/fig-06.svg)

- **`Service Token`（前缀 `hvs.*`，传统默认类型）**：重量级有状态令牌 [[19]](https://developer.hashicorp.com/vault/docs/concepts/tokens)。每次签发时，Leader 节点需生成随机 Token ID、写入 `sys/token/id/` 与 `sys/token/accessor/` 两处持久化索引、在 `Expiration Manager` 挂载独立租约，并将整笔事务写穿 Raft WAL 等待多数派节点 `fsync` 落盘。它支持随时续期、派生子令牌（Child Tokens）以及按单条 Accessor 即时吊销；但在 `10,000` Pod 并发冷启动冲击下，Raft Leader 磁盘队列会迅速饱和，登录接口 p99 延迟可能升至秒级（示意，未见公开基准），引发客户端超时重试风暴。
- **`Batch Token`（前缀 `hvb.*`，大规模机器身份首选）**：轻量级无状态加密令牌 [[19]](https://developer.hashicorp.com/vault/docs/concepts/tokens)。签发时，Vault 直接把策略列表（Policies）、签发时间、固定到期时间戳与父认证挂载路径序列化为紧凑二进制结构，用密码学屏障内的活跃 `AES-256-GCM` 密钥加密封装后直接返回给客户端——Raft 存储层写入量为 `0` 字节，不建租约树，亦不支持单点续期。后续客户端携带 `hvb.*` 读取机密时，任何节点只需在内存完成一次微秒级 AEAD 解密与时间戳比对即可放行，官方文档只说它极轻量、易扩展（本书未找到公开吞吐基准，量级须自行压测），到点自动作废且零垃圾回收开销。

因此，通过 Kubernetes Auth、AWS IAM Auth 或 AppRole 登录的无状态微服务、Serverless 函数与 CI 任务，认证角色宜显式配置 `token_type="batch"`；同时在线上配置租约基数巡检与异常堆积止血命令：

```bash
# 1. 为 Kubernetes Auth 角色开启零落盘 Batch Token（TTL 15 min，免除登录写穿 Raft）
vault write auth/kubernetes/role/order-api \
  bound_service_account_names="order-api-sa" \
  bound_service_account_namespaces="prod-checkout" \
  token_policies="order-kv-read,order-db-creds" \
  token_type="batch" \
  token_ttl="15m"

# 2. 巡检当前集群各挂载路径下的活跃租约计数，定位哪套角色正在发生租约泄漏
curl -sk -H "X-Vault-Token: $VAULT_TOKEN" https://vault.internal:8200/v1/sys/metrics?format=prometheus | \
  rg '^vault_expire_num_leases|^vault_raft_wal_flush_ms'

# 3. 检查 PostgreSQL 侧 pg_authid 与 pg_shdepend 死元组膨胀率（n_dead_tup 超过 10,000 立即告警）
psql -h pg-prod.internal -U monitor -d postgres -c \
  "SELECT relname, n_live_tup, n_dead_tup, pg_size_pretty(pg_total_relation_size(relid)) AS total_size, last_autovacuum
   FROM pg_stat_sys_tables WHERE relname IN ('pg_authid', 'pg_auth_members', 'pg_shdepend');"

# 4. 应急处置：当某测试角色制造数万僵尸租约拖垮集群时，按前缀批量异步吊销（切勿对受损死锁库用 revoke-force 除非确认库已重建）
vault lease revoke -prefix database/creds/runaway-canary-role
```

---

## 第 4 章 · 控制面防自锁设计：Vault 封存不可达时的 Kubernetes 凭据缓存与解耦

安全基础设施设计有一条关键准则：如果机密管理控制面的短暂抖动（例如跨区光纤中断 `10 min`、KMS 区域限流导致重选节点处于 HTTP `503` 封存态、或升级配置失误）会导致在线业务 Pod 无法启动甚至存量崩溃，那么安全控制面实际上拉低了全站可用性 SLO。

在 Kubernetes 生态中，将外部 Vault / 云 Secret Manager 机密投射进业务容器共有三种主流架构：Vault Agent Sidecar 注入、Secrets Store CSI Driver 直挂 [[21]](https://secrets-store-csi-driver.sigs.k8s.io/) 与 External Secrets Operator（ESO）异步同步 [[20]](https://external-secrets.io/latest/)。当上游 Vault 突遭故障全员返回 `HTTP 503` 持续 `30 min`，且恰逢业务早高峰触发 HPA（Horizontal Pod Autoscaler）紧急扩容 `200` 个新副本时，三套架构会交出不同的可用性结果：

![ESO 缓存副本在 Vault 封存期保住扩容自愈](assets/09-secrets-vault-ha/fig-07.svg)

### 4.1 三种 Kubernetes 机密投射模式的断联故障边界拆解

1. **模式 ①：Vault Agent Injector（Init + Sidecar 内存卷）**：准入 Webhook（风险见 `SEC-15`）向每 Pod 注入 Init 与常驻边车容器，直连 Vault 渲染凭据至 `tmpfs` 内存卷，全程不进 `etcd`。代价是每 Pod 额外消耗 `64–128 MiB` 内存（Injector 默认 requests / limits；`10,000` Pod 耗费约 `625–1,250 GiB`），且 Vault 报 `503` 封存期间，存量 Pod 仅能活至当前 TTL 耗尽，HPA 扩容新 Pod 卡在 `Init:0/1`，启动失败率 `100%`。
2. **模式 ②：Secrets Store CSI Driver（节点级 `tmpfs` 直挂）**：每节点仅跑 `1` 个 DaemonSet，消除边车内存税，且 Vault `503` 期间存量已挂载句柄仍可读；但新调度 Pod 执行 `NodePublishVolume` 挂载时仍须同步调上游 Vault，遇 `503` 即卡在 `MountVolume.SetUp failed` 阻塞扩容。
3. **模式 ③：External Secrets Operator（ESO 异步对账 + 加密 `Secret` 缓存）**：全集群仅跑 `2–3` 个控制器副本，后台定期将上游 `KV v2` 同步至本命名空间原生 `Secret`。当 Vault 陷入 `503` 封存或跨区断网时，ESO 自动退避并原样保留集群内最后一次有效 `Secret` 缓存；存量重启与 HPA 弹出的数百新 Pod 均直接从本地高可用 `etcd` 读取凭据，扩容成功率保持 `100%`。

### 4.2 安全与韧性兼得的混合分级准则（ESO + `etcd` KMS v2 + 文件热重载）

落地 ESO 缓存须配套三条工程护栏：

- **开启 `etcd` KMS Provider v2 与 RBAC 收敛**（见 `SEC-05`、`SEC-14`）：所有缓存 `Secret` 在 `etcd` 磁盘上以独立 DEK `AES-256-GCM` 密文落盘，限制普通角色集群级 `list/watch secrets`。
- **二八分级投射**：占总量 `80%–90%` 的 API 密钥、HMAC 签名密钥与双槽位中间件凭据统一走 ESO 缓存模式 保弹性扩容；仅核心金融交易库等确需 `15–60 min` 实例级审计隔离的 `10%` 场景走代理池或 Vault Agent 并预留充足副本余量。
- **禁用 `envFrom` 与 `subPath`，统一目录卷挂载 + `inotify` 零重启热载**：容器环境变量启动后不可变，而 `subPath` 会锁死旧 inode（见 `SEC-04`）；采用标准目录卷挂载配合监听 `IN_MOVED_TO` 事件，kubelet 在同步周期加缓存传播延迟内（默认同步周期 `1 min`）刷新符号链接即可毫秒级热换内存密钥，全程 `0` 重启。

给出生产级防误删、抗上游封存的 `ExternalSecret` 标准配置清单：

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: payment-gateway-hmac
  namespace: prod-checkout
spec:
  refreshInterval: 15m               # 后台稳态异步对账周期；紧急轮换时可通过注解秒级强制触发
  secretStoreRef:
    name: vault-prod-kv2
    kind: ClusterSecretStore
  target:
    name: payment-gateway-hmac-sec
    creationPolicy: Orphan           # 不设 ownerReference：误删 ExternalSecret 时底层 Secret 不被垃圾回收
    deletionPolicy: Retain           # 默认值：上游删除全部字段时仍保留 Secret（只管上游删除，不管 ExternalSecret 被删）
  data:
    - secretKey: active_key
      remoteRef:
        key: checkout/gateway-hmac
        property: slot_active
    - secretKey: verify_keys_json
      remoteRef:
        key: checkout/gateway-hmac
        property: slots_verify_all   # 同时拉取 Active + Previous 双槽位密钥数组供验签兼容
```

---

## 第 5 章 · 泄露秒级应急轮换与机密失守故障复盘：双槽位状态机与四起事故拆解

当 `trufflehog` 告警或入侵取证确认一把生产核心密钥（如网关签名密钥、对象存储 `AK/SK` 或数据库连接口令）在 `5 min` 前已随日志或被入侵工程师终端外泄时，值班 SRE 面临两难抉择：若立刻在控制台点下“删除/禁用该密钥”，线上数千个仍握着该密钥的容器将报 `401/403` 造成业务中断；若因担心中断而等各研发团队花两天改配置发版后再删密钥，攻击者可能在头 `30 min` 内把敏感数据导出。

能够把泄露暴露窗口压缩到分钟级且保持生产流量零报错的工程形态，是在所有密钥消费端与验证端预先建好双槽位（Dual-Slot：`Active + Next/Previous`）零停机轮换机制。

### 5.1 双槽位（`Active + Next`）`15 min` 零断流应急轮换 SOP

无论是云 IAM 用户（AWS IAM 原生支持每个 IAM User 同时拥有 `2` 把 Access Key）、数据库账号（维护 `user_slot_a` 与 `user_slot_b` 两个同权限登录角色），还是内部网关 Webhook HMAC 签名密钥（签发端只用主槽位密钥签名，验签端同时信任 `[slot_a, slot_b]` 列表中的任一有效密钥），其零停机紧急轮换均遵循下图所示的 `15 min` 四步时间轴：

![双槽位轮换在 15 min 内零断流吊销泄露密钥](assets/09-secrets-vault-ha/fig-08.svg)

对照时间轴逐阶段执行闭环（全程业务错误率为 `0`）：

1. **`T + 0 ~ 2 min`（预置槽位 B，保留槽位 A 兼容）**：在后端写入高熵新钥至槽位 B 并切为签发主用，同时保留已泄露的槽位 A 验签/登录权限供存量实例过渡，于 `T = 2 min` 达成双槽并存。
2. **`T + 2 ~ 10 min`（强刷热重载与连接池排空）**：给 `ExternalSecret` 打时间戳注解绕过 `15 min` 周期秒级强刷，由 kubelet 卷同步与进程 `inotify` 切向槽位 B；长连接池分批优雅重建存活超 `5 min` 的旧连接。
3. **`T + 10 ~ 12 min`（`2 min` 零调用确认窗）**：查询过去 `2 min` 云 API 审计、网关 `kid` 计数或 `pg_stat_activity`，确认生产合法实例对槽位 A 的调用数已归 `0`（若有异常节点残留旧钥则先行驱逐）。
4. **`T + 12 ~ 15 min`（硬吊销槽位 A 并取证）**：`T = 12 min` 确认归 `0` 后立即硬吊销旧钥并 `pg_terminate_backend` 断开残留会话，导出 `T - 60 min` 至 `T + 15 min` 命中槽位 A 的源 IP 日志移交溯源。

将上述 SOP 落地为可直接编排进应急脚本的终端操作序列：

```bash
# 步骤 1 (T+0~2m)：在 Vault KV v2 写入新生成的 256-bit 密钥至 slot_b，并将主用指针切向 slot_b（保留 slot_a 供过渡验签）
new_secret=$(openssl rand -base64 32)
old_secret=$(vault kv get -field=slot_active secret/checkout/gateway-hmac)
vault kv put secret/checkout/gateway-hmac \
  slot_active="$new_secret" \
  slots_verify_all="$(jq -nc --arg a "$new_secret" --arg b "$old_secret" '[$a, $b]')"
unset new_secret old_secret

# 步骤 2 (T+2m)：给 ExternalSecret 注入 force-sync 注解，绕过 15m 周期在 3 s 内强刷 Kubernetes Secret
kubectl annotate externalsecret payment-gateway-hmac -n prod-checkout \
  force-sync="$(date +%s)" --overwrite

# 步骤 3 (T+10~12m)：核查过去 2 min 内旧密钥槽位命中计数（或对 PostgreSQL 核查旧角色活跃连接是否归 0）
psql -h pg-prod.internal -U admin -d orders_prod -tAc \
  "SELECT count(*) FROM pg_stat_activity WHERE usename = 'app_order_slot_a';"

# 步骤 4 (T+12~15m)：确认合法调用归 0 后，从 Vault 抹除旧槽位并强杀数据库残留会话、锁定泄露账号
vault kv patch secret/checkout/gateway-hmac \
  slots_verify_all="$(vault kv get -field=slot_active secret/checkout/gateway-hmac | jq -Rsc '[.]')"
psql -h pg-prod.internal -U admin -d orders_prod -c \
  "ALTER ROLE app_order_slot_a NOLOGIN;
   SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'app_order_slot_a';"
```

### 5.2 四起机密泄露事故复盘（2016–2023）

审视 `2016–2023` 年间四起有代表性的公开机密失守案例，攻击者的初始突破口各不相同；其中 Uber 2016、Toyota、CircleCI 三起把单点失误放大为大规模数据外泄或跨组织应急换钥的，是缺乏范围约束与秒级轮换能力的长效静态凭据，Uber 2022 则是单个账户在 MFA 误批后横向拿到多套工具权限：

![四起公开机密泄露事故中三起放大在长效静态凭据](assets/09-secrets-vault-ha/fig-09.svg)

1. **【公开事故】Uber 私有仓硬编码 AWS 密钥案（2016）** [[22]](https://web.archive.org/web/20221031153527/https://www.ftc.gov/system/files/documents/cases/152_3054_c-4662_uber_technologies_revised_complaint.pdf)：据美国 FTC 修订后的起诉书，工程师把 AWS 访问密钥明文写在 GitHub 私有库的代码里；攻击者自称用其他大型数据泄露中暴露过的口令登录 Uber 的 GitHub 后发现该密钥，于 2016-10-13 至 11-15 从 S3 下载 16 个文件，其中未加密的数据库备份含美国乘客与司机约 `2,560 万` 个姓名与邮箱、`2,210 万` 个姓名与手机号、`60.7 万` 个姓名与驾照号。
2. **【公开事故】Toyota T-Connect 源码误公开潜伏 `5 年` 案（2017–2022）** [[24]](https://global.toyota/jp/newsroom/corporate/38095972.html)：网站开发外包商于 2017 年 12 月把含数据服务器访问密钥的部分源码误以公开设置上传到 GitHub，直到 2022-09-15 才被发现，9-17 才更换该密钥——同一把静态密钥近 `5 年` 未轮换，`296,019` 名车主的邮箱与客户管理编号可能外泄（访问记录中未确认第三方访问）。
3. **【公开事故】Uber 承包商账户 MFA 推送误批失陷案（2022-09）** [[23]](https://web.archive.org/web/20220920003333/https://www.uber.com/newsroom/security-update)：据 Uber 通报，攻击者很可能在暗网买到一名外部承包商的公司口令（该承包商个人设备此前中了恶意软件），反复登录触发双因素批准请求，承包商最终接受了其中一次；攻击者随后经其他员工账户拿到 G-Suite、Slack 等多个工具的提升权限。通报没有披露脚本里的硬编码金库密码，坊间流传的 PAM 细节只见于攻击者自述与媒体转述。访问金库的引导凭据（Secret Zero）同样不应明文落脚本，宜绑定 K8s Bound Token、IMDSv2 或 `SEC-07` SPIFFE SVID 签发 `Batch Token`。
4. **【公开事故】CircleCI 生产加密密钥失守事件（2023-01）** [[25]](https://circleci.com/blog/jan-4-2023-incident-report/)：2023 年 1 月 4 日 CircleCI 通知客户轮换全部机密，1 月 12 日的事故报告披露：2022-12-16 一名工程师笔记本中了恶意软件，已过 2FA 的 SSO 会话被盗，攻击者 12-22 导出客户环境变量、令牌与密钥，并从运行进程中提取了加密密钥，托管长效静态 `AK/SK` 与库密码的团队只能逐一手工换钥。报告建议尽量改用 OIDC 令牌（CircleCI 签发的 OIDC 令牌 `1 h` 后过期），避免在 CI 里存长效凭据。

---

## 第 6 章 · Runbook：动态凭据治理、Vault 高可用与泄露秒级轮换清单

将全篇静态清零、控制面抗毁、租约防爆与秒级应急轮换收敛为 12 条量化核查清单，可直接嵌入上线安全门禁与值班应急手册：

- [ ] **Git 推送阻断与存量验活门禁**：全仓开启 Push Protection 与 CI `gitleaks git --exit-code 1`（耗时 `< 100 ms`）；每周运行 `trufflehog --only-verified` 扫分支与镜像层，存活凭据 `< 60 s` 触发 P0 轮换。
- [ ] **云工作负载静态 `AK/SK` 清零**：核查 `GetCredentialReport` 确认非人工任务 `100%` 改走 OIDC 联邦（断言 `TTL = 300 s`、STS `TTL ≤ 3,600 s`），信任策略用 `StringEquals` 锁死 `aud` 与分支级 `sub`。
- [ ] **Vault 跨区 Raft 与 KMS 自动解封**：确认跨 `3` 可用区部署 `5` 节点 Raft 集群，启用云 KMS / HSM `Auto-Unseal`（重启解封 `< 5 s`），离线分存 `3-of-5` Recovery Keys，禁止同底座 Transit 互锁。
- [ ] **Raft 刷盘延迟与加密快照**：监控 `vault_raft_wal_flush_ms` p99 `< 10 ms`、Voter 日志差 `< 100`；每 `1 h` 执行 `vault operator raft snapshot save` 异地备份并每季演练恢复。
- [ ] **双路审计与 `HMAC-SHA256` 脱敏**：`vault audit list` 确认启用至少两路独立审计设备，敏感字段开启 `HMAC-SHA256` 散列脱敏防日志泄密。
- [ ] **动态租约续期 QPS 与连接池门禁**：上线前跑 `python3 tools/arith.py vault_lease` 核算；客户端 `100%` 复用进程池或 PgBouncer 代理池，全集群续期写负载压在 `< 100 QPS`（远低于 `300 QPS` 水位线）。
- [ ] **PostgreSQL 组角色继承与目录防膨胀**：`database/roles/*` 禁用表级 `GRANT`，统一用 `IN ROLE <static_group>` 继承；对 `pg_authid`、`pg_shdepend` 设 `n_dead_tup > 10,000` 告警。
- [ ] **万级 Pod 登录切换 `Batch Token`**：无子令牌需求的服务角色一律设 `token_type="batch"`（`hvb.*`，`0` 字节落盘），压测确认冷启动登录 p99 `< 5 ms`。
- [ ] **ESO 抗封存本地加密缓存**：开启 `etcd` KMS v2 后，配置型机密统一经 ESO（`2–3` 副本，`creationPolicy: Orphan`；`deletionPolicy` 保持默认 `Retain`）同步至本地 `Secret`；注入 Vault `HTTP 503` 故障时新扩容 Pod 启动成功率须达 `100%`。
- [ ] **目录卷挂载与 `inotify` 零重启热载**：禁止对轮换凭据使用 `envFrom` 或 `subPath`；统一目录卷挂载配 `IN_MOVED_TO` 监听毫秒级热载，全程 `0` 重启。
- [ ] **核心凭据双槽位（`Active + Next`）改造**：外部 API 密钥、HMAC 密钥与静态过渡库账号常驻支持 A/B 双钥验签与秒级主槽切换。
- [ ] **`15 min` 零断流轮换半年演练**：每 `180 d` 抽测核心服务红蓝演练，验证“预置（`2 min`）→ 强刷切流（`10 min`）→ `2 min` 零调用确认 → 硬吊销（`15 min`）”总耗时 `≤ 15 min` 且错误率为 `0`。

---

## 延伸阅读

- Kubernetes 卷挂载中 `..data` 原子符号链接切换机制、`subPath` 锁死旧 inode 的底层原因及双证书平滑轮换窗口，回看 [`SEC-04｜全自动证书生命周期`](./04-cert-rotation-outages.md)。
- 承载 Vault `Auto-Unseal` 与 `etcd` KMS v2 的硬件安全模块物理防篡改边界、信封加密限流算术及机房黑启动防循环死锁设计，详见 [`SEC-05｜硬件安全模块与信封加密`](./05-kms-hsm-envelope.md)。
- OIDC 身份令牌签名校验、JWKS 公钥缓存防击穿与抗钓鱼硬件多因素鉴权（FIDO2），回看 [`SEC-06｜认证协议与令牌风控`](./06-authn-oidc-token.md)；不依赖云厂商 IAM、跨异构集群统一签发短周期 X.509/JWT SVID 解决“最初那把引导凭据（Secret Zero）”的通用底座，参见 [`SEC-07｜零信任网络与工作负载身份`](./07-spiffe-zero-trust.md)。
- Kubernetes 原生 `Secret` 落入 `etcd` 后的静态加密配置、RBAC `list/watch` 权限收敛，以及 Vault Agent 准入注入 Webhook 的防集群自锁护栏，接续阅读 [`SEC-14｜Kubernetes 控制面安全加固`](./14-k8s-controlplane-security.md) 与 [`SEC-15｜准入控制护栏与防死锁设计`](./15-admission-webhook-resilience.md)。
- Raft 共识协议状态机日志复制、BoltDB B+Tree 页分裂及 PostgreSQL MVCC `VACUUM` 回收的存储底座原理，参阅兄弟系列 [`SRE-Data`](https://zyaochen.github.io/sre-data/)；本文 `vault_lease` 公式参数速查汇总于 [`SEC-22｜安全工程算术速查`](./22-security-arithmetic.md)。

## 参考文献

[1] NIST. *SP 800-57 Part 1 Rev. 5: Recommendation for Key Management: Part 1 – General* (2020) [https://doi.org/10.6028/NIST.SP.800-57pt1r5](https://doi.org/10.6028/NIST.SP.800-57pt1r5)
[2] GitGuardian. *The State of Secrets Sprawl Report 2024* (2024) [https://www.gitguardian.com/state-of-secrets-sprawl-report-2024](https://www.gitguardian.com/state-of-secrets-sprawl-report-2024)
[3] GitHub Docs. *Secret scanning* (2024) [https://docs.github.com/en/code-security/concepts/secret-security/secret-scanning](https://docs.github.com/en/code-security/concepts/secret-security/secret-scanning)
[4] Gitleaks Organization. *Gitleaks: Detect and prevent hardcoded secrets like passwords, API keys, and tokens in git repos* (2024) [https://github.com/gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)
[5] Truffle Security. *TruffleHog: Find, verify, and analyze leaked credentials* (2024) [https://github.com/trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog)
[6] OpenID Foundation. *OpenID Connect Core 1.0 Incorporating Errata Set 2* (2023) [https://openid.net/specs/openid-connect-core-1_0.html](https://openid.net/specs/openid-connect-core-1_0.html)
[7] GitHub Docs. *OpenID Connect in GitHub Actions* (2024) [https://docs.github.com/en/actions/concepts/security/openid-connect](https://docs.github.com/en/actions/concepts/security/openid-connect)
[8] AWS Identity and Access Management. *Create an OpenID Connect (OIDC) identity provider in IAM* (2024) [https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html)
[9] Google Cloud. *Workload Identity Federation Documentation* (2024) [https://docs.cloud.google.com/iam/docs/workload-identity-federation](https://docs.cloud.google.com/iam/docs/workload-identity-federation)
[10] Kubernetes Documentation. *Managing Service Accounts* (2024) [https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
[11] HashiCorp Developer. *Security model* (2024) [https://developer.hashicorp.com/vault/docs/internals/security](https://developer.hashicorp.com/vault/docs/internals/security)
[12] OpenBao Community (Linux Foundation). *Architecture* (2024) [https://openbao.org/docs/internals/architecture/](https://openbao.org/docs/internals/architecture/)
[13] Shamir, A. *How to share a secret* (Communications of the ACM, 1979) [https://dl.acm.org/doi/10.1145/359168.359176](https://dl.acm.org/doi/10.1145/359168.359176)
[14] HashiCorp Developer. *Seal/Unseal* (2024) [https://developer.hashicorp.com/vault/docs/concepts/seal](https://developer.hashicorp.com/vault/docs/concepts/seal)
[15] Ongaro, D., & Ousterhout, J. *In Search of an Understandable Consensus Algorithm (Extended Version)* (2014，USENIX ATC 2014 论文的扩展版) [https://raft.github.io/raft.pdf](https://raft.github.io/raft.pdf)
[16] HashiCorp Developer. *Integrated Raft storage* (2024) [https://developer.hashicorp.com/vault/docs/internals/integrated-storage](https://developer.hashicorp.com/vault/docs/internals/integrated-storage)
[17] HashiCorp Developer. *Database Secrets Engine Documentation* (2024) [https://developer.hashicorp.com/vault/docs/secrets/databases](https://developer.hashicorp.com/vault/docs/secrets/databases)
[18] PostgreSQL Global Development Group. *PostgreSQL 16 Documentation: 53.8. pg_authid System Catalog* (2024) [https://www.postgresql.org/docs/16/catalog-pg-authid.html](https://www.postgresql.org/docs/16/catalog-pg-authid.html)
[19] HashiCorp Developer. *Tokens* (2024) [https://developer.hashicorp.com/vault/docs/concepts/tokens](https://developer.hashicorp.com/vault/docs/concepts/tokens)
[20] CNCF External Secrets Operator. *External Secrets Operator Documentation* (2024) [https://external-secrets.io/latest/](https://external-secrets.io/latest/)
[21] Kubernetes SIG-Auth. *Secrets Store CSI Driver Documentation* (2024) [https://secrets-store-csi-driver.sigs.k8s.io/](https://secrets-store-csi-driver.sigs.k8s.io/)
[22] U.S. Federal Trade Commission (FTC). *In the Matter of Uber Technologies, Inc. (Docket No. C-4662 Revised Complaint)* (2018) [https://web.archive.org/web/20221031153527/https://www.ftc.gov/system/files/documents/cases/152_3054_c-4662_uber_technologies_revised_complaint.pdf](https://web.archive.org/web/20221031153527/https://www.ftc.gov/system/files/documents/cases/152_3054_c-4662_uber_technologies_revised_complaint.pdf)
[23] Uber Team. *Security update* (2022-09-16，09-19 更新) [https://web.archive.org/web/20220920003333/https://www.uber.com/newsroom/security-update](https://web.archive.org/web/20220920003333/https://www.uber.com/newsroom/security-update)
[24] トヨタ自動車. *お客様のメールアドレス等の漏洩可能性に関するお詫びとお知らせについて* (2022-10-07) [https://global.toyota/jp/newsroom/corporate/38095972.html](https://global.toyota/jp/newsroom/corporate/38095972.html)
[25] Rob Zuber (CircleCI). *CircleCI Jan 4, 2023 security incident report* (2023-01-12) [https://circleci.com/blog/jan-4-2023-incident-report/](https://circleci.com/blog/jan-4-2023-incident-report/)

---

上一篇：[SEC-08｜身份与机密｜细粒度授权与策略引擎：RBAC/ABAC/Zanzibar 关系模型、云 IAM 提权路径收敛与 OPA 评估延迟治理](./08-iam-rbac-policy.md) · [目录](./README.md) · 下一篇：[SEC-10｜主机与内核｜Linux 权限模型与最小特权：User Namespace 映射、SUID 提权面、Capabilities 拆解与 no_new_privs](./10-linux-dac-capabilities.md)

