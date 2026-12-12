# SEC-08｜身份与机密｜细粒度授权与策略引擎：RBAC/ABAC/Zanzibar 关系模型、云 IAM 提权路径收敛与 OPA 评估延迟治理

> 🎯 **这篇文档解决什么问题**：即使前端通过了 FIDO2 源绑定登录（[SEC-06](./06-authn-oidc-token.md)）、微服务拿到了短周期 SPIFFE SVID 身份（[SEC-07](./07-spiffe-zero-trust.md)），一旦授权层把「认证通过」当作粗粒度全放行，失陷代理仍可凭过宽云 IAM Role 拖走上亿条用户记录；反之若盲目追求细粒度，多维业务会让 RBAC 膨胀出上万角色，权限缓存与内容更新竞态会触发「新敌人」越权，而未跑影子比对的 Rego 策略一键下发又会在 `10 s` 内让全网 `100%` 流量返回 HTTP `403`。本文拆解 RBAC/ABAC/Zanzibar 模型与一致性协议、云 IAM 与 K8s RBAC 提权收敛，以及 OPA / Cedar 本地亚毫秒求值与防自锁发布。
>
> 使用方式：选型多租户鉴权或排查缓存越权读「导读」与第 1–2 章；收敛云 IAM / K8s RBAC 提权面看第 3 章；治理 OPA / Cedar 尾延迟与灰度防自锁看第 4–5 章；上线验收直接核对第 6 章的 12 条量化 Runbook。

## 导读 · 先给结论

生产授权体系的工程演进围绕模型可维护性、缓存因果一致性、隐式提权裁剪与数据面亚毫秒防自锁四条边界展开：

1. **固定运维后台用 RBAC，环境标签护栏用 ABAC，多租户嵌套共享宜用 ReBAC（Zanzibar）**：权限跨越岗位、环境、地域与项目时，静态 RBAC 按笛卡尔积膨胀至 `24,000` 个角色（示意参数） [[1]](https://csrc.nist.gov/projects/role-based-access-control) [[2]](https://doi.org/10.1145/501978.501980)；纯 ABAC 虽压至 `15` 条规则，却难反向审计「谁能读某机密文档」且怕篡改标签自提权 [[3]](https://csrc.nist.gov/pubs/sp/800/162/final)。Google Zanzibar 用 `object#relation@user` 图与 Leopard 跳表索引，在 `2 万亿`条元组、`10,000,000 QPS` 下实现 `p95 < 10 ms` 与 `99.999%` 可用性 [[5]](https://www.usenix.org/conference/atc19/presentation/pang)。
2. **给鉴权盲套 TTL 缓存会触发「新敌人越权」，需用 Zookie 传递按需新鲜度下界**：`t=100 ms` 删成员权限、`t=120 ms` 写新机密后，命中滞后副本 `t=90` 或 `5,000 ms` 盲缓存会把新机密误判 `200` 放行。写入绑定单调令牌 `Zookie` 并在读取时校验快照 `>= Zookie`，既消除漏放，又避免每次走跨洲强一致事务（示意 `135.0 ms`），论文实测 Check Safe `p95` 为 `9.46 ms` [[5]](https://www.usenix.org/conference/atc19/presentation/pang) [[6]](https://www.usenix.org/conference/osdi12/technical-sessions/presentation/corbett)。
3. **云 IAM 与 K8s RBAC 四类隐式提权边与冗余动作需按 `90 d` 遥测收敛**：无约束 `iam:PassRole` + 计算创建、漏验 `sts:ExternalId` / `aws:SourceArn` 的跨账号 `AssumeRole` [[10]](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html) [[11]](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)，以及 K8s `escalate`/`bind`/`impersonate`、`pods/exec` 与集群级 `secrets` `list`/`watch`，均等价移交最高管理员特权 [[14]](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)。组合 SCP、权限边界、`90 d` 遥测裁剪（示意算例：平均动作从 `320` 项压至 `14` 项，削减 `95.6%`）与 `TTL ≤ 1 h` 的 JIT 提权，才能锁死爆炸半径 [[12]](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) [[13]](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html)。
4. **东西向鉴权避免逐跳远程调集中式 PDP，策略强控前跑满 `24 h` 影子双跑**：`6` 跳调用逐跳走远程 PDP（单跳 `p99 = 4.5 ms`、可用性 `99.95%`）按示意参数会累加 `27.0 ms` 延迟且串联可用性跌至 `99.7004%` [[20]](https://csrc.nist.gov/pubs/sp/800/207/final)。本地 OPA Sidecar/Wasm 或 Cedar 进程内库加载签名 Bundle，可将 `6` 跳延迟压至 `2.1 ms` 乃至 `0.48 ms`（控制面断连 `30 min` 数据面 `100%` 续跑）[[16]](https://www.openpolicyagent.org/docs) [[18]](https://arxiv.org/abs/2403.04651)；配合 `24 h` 影子比对（误拒率 `< 0.01%`）、四档金丝雀与 `< 15 s` 自动回滚，防止错规则中断全站。

---

## 第 1 章 · 访问控制模型演进：RBAC 角色爆炸、ABAC 审计盲区与 ReBAC 图谱收敛

把早期面向数百名内部员工设计的静态角色表原封不动搬进数千微服务与百万级共享资源的云平台，是企业权限系统走向失控的起点：要么角色数量呈多维笛卡尔积失控膨胀，要么管理员为了省事退回发放 `PowerUser` 与 `ClusterEditor` 大宽表，让最小权限防线名存实亡。

### 1.1 RBAC 的组合爆炸算术与静态边界

1992 年 Ferraiolo 与 Kuhn 提出形式化模型、1996 年 Sandhu 等人给出模型框架、2004 年经 ANSI INCITS 359-2004 标准化（2012 年修订为 INCITS 359-2012）的基于角色的访问控制（RBAC），在主体集 $`U`$ 与权限集 $`P`$ 间引入角色集 $`R`$ [[1]](https://csrc.nist.gov/projects/role-based-access-control) [[2]](https://doi.org/10.1145/501978.501980)。通过指派关系 $`UA \subseteq U \times R`$、$`PA \subseteq P \times R`$ 与偏序继承 $`RH \subseteq R \times R`$，RBAC 在职能固定的后台具备清晰的职责分离（SoD），且反向查询角色成员仅需 `O(1)` 索引扫描。

一旦授权还要同时绑定业务项目、环境与合规地域，纯 RBAC 就会撞上组合爆炸（Role Explosion）。设岗位职能集 $`J`$、环境集 $`E`$、合规地域集 $`G`$ 与微服务项目集 $`P_{\text{proj}}`$ 两两正交隔离，角色数上界为四维笛卡尔积：

$$
N_{\text{role}} = |J| \times |E| \times |G| \times |P_{\text{proj}}|
$$

代入中型云原生组织参数（示意）：$`|J| = 8`$ 类职能、$`|E| = 3`$ 套环境（`dev`/`staging`/`prod`）、$`|G| = 5`$ 个合规地域、$`|P_{\text{proj}}| = 200`$ 个项目，需维护：

$$
N_{\text{role}} = 8 \times 3 \times 5 \times 200 = 24,000 \text{ 个角色}
$$

若再细化到单篇复盘文档共享给 `6` 名跨部门工程师，静态角色表即刻坍塌；现实中团队往往在角色破千后妥协发放跨 `200` 个项目的宽泛角色，埋下横向漫游隐患。

### 1.2 ABAC 参数化压缩与两大工程盲区

NIST SP 800-162 定义的基于属性的访问控制（ABAC）将判定重写为主体属性 $`A(s)`$、资源标签 $`A(r)`$、动作 $`a`$ 与环境上下文 $`A(e)`$ 的布尔谓词 [[3]](https://csrc.nist.gov/pubs/sp/800/162/final)：

$$
\text{Decision}(s, a, r, e) = \bigvee_{i=1}^{m} f_i\bigl(A(s),\, a,\, A(r),\, A(e)\bigr)
$$

仅靠 `s.project == r.project && s.region == r.region` 等参数化谓词，即可把 `24,000` 个静态角色压缩为约 `15` 条规则。但纯 ABAC 存在两处硬伤：

1. **反向权限审计退化为全量遍历**：给定 `(s, a, r, e)` 代入 `15` 条公式只需微秒；但追问「全组织 `50,000` 名主体谁能读 `s3://core-ledger/q4.parquet`」时，因权限未物化在关联边上，审计器不得不拉取全量主体逐一求值或调 SMT 求解器。
2. **可变标签自提权与深层图谱失灵**：若低权限研发拥有未受限的 `ec2:CreateTags`，把测试资源或会话标签改为 `project=payment-core, env=prod` 即可越界读取核心资产；且 ABAC 难以高效表达嵌套 `8 层` 的群组与目录继承链。

### 1.3 ReBAC 关系图谱与混合分层选型

2011 年 Fong 提出基于关系的访问控制（ReBAC）[[4]](https://dl.acm.org/doi/10.1145/1943513.1943539)，2019 年 Google 发表的 Zanzibar 论文进一步将其工程化为全球级分布式关系授权底座 [[5]](https://www.usenix.org/conference/atc19/presentation/pang)。ReBAC 把「角色归属、群组嵌套、目录父子层级、单实例直接分享」全部统一建模为主体与客体之间的有向边，使一次鉴权等价于有向图上的受控集合可达性判定。

![关系图谱模型同时消除角色爆炸与反向权限审计盲区](assets/08-iam-rbac-policy/fig-01.svg)

对照上图三代模型的工程边界，现代大型基础设施最稳健的做法是分层正交组合：

- **基础设施粗粒度职能底座保留 RBAC**：节点组件身份、只读巡检角色等固定边界沿用 RBAC，享受 `O(1)` 角色成员盘点与直观职责分离。
- **多租户协作与资源层级继承采用 ReBAC**：代码仓库、知识库文档、多租户云项目树、工单与微服务数据集统一沉淀为关系元组，策略规模仅随真实共享边线性增长，配合反向索引在 `< 10 ms` 内双向回答「谁能访问该资源」与「某人能看到哪些资源」[[5]](https://www.usenix.org/conference/atc19/presentation/pang) [[7]](https://openfga.dev/docs/concepts)。
- **在关系边之上叠加条件属性（Conditional Tuples / Caveats）**：在 ReBAC 元组或外层 OPA / Cedar 策略上附加时间窗（JIT 授权到期时间戳）、源网段、硬件 `AAL3` 鉴权状态等环境约束，兼顾图谱拓扑表达力与动态零信任风控 [[8]](https://authzed.com/docs/spicedb/concepts/consistency) [[19]](https://docs.cedarpolicy.com/)。

---

## 第 2 章 · Google Zanzibar 关系型授权底座：元组重写代数、Leopard 索引与 Zookie 防新敌人协议

Google Zanzibar 为 Calendar、Cloud、Drive、Maps、Photos 与 YouTube 等数百项客户服务提供统一授权裁决：生产集群持久化存储超过 `2 万亿`（`2 trillion`）条访问控制关系元组，承载峰值超过 `10,000,000 QPS` 的客户端在线请求，在跨越全球数十个数据中心部署下保持 `p95 < 10 ms` 延迟（服务端测量）与连续 `3` 年 `99.999%` 以上的服务可用性 [[5]](https://www.usenix.org/conference/atc19/presentation/pang)。理解它的元组代数与一致性令牌机制，是构建高并发细粒度授权服务（包括开源同源系统 CNCF OpenFGA 与 SpiceDB）的必修课。

### 2.1 `object#relation@user` 元组语法与集合重写代数

Zanzibar 摒弃了零散的自定义权限表，规定全系统所有授权事实均以统一的关系元组（Relation Tuple）格式落盘 [[5]](https://www.usenix.org/conference/atc19/presentation/pang)：

$$
\langle \text{tuple} \rangle ::= \langle \text{object} \rangle \text{\#} \langle \text{relation} \rangle \text{@} \langle \text{user} \rangle
$$

其中 `object` 为 `namespace:object_id`（如 `doc:incident-42`、`folder:sre-postmortem`），而 `@` 右侧的 `user` 既可以是原子主体 `user:alice`，也可以是一个间接用户集（Userset） `object#relation`（如 `group:sre-oncall#member`）。仅靠这一条递归定义，就能无损编码任意深度的群组嵌套与容器继承：

- `group:sre-oncall#member@user:alice`：`user:alice` 是值班组 `sre-oncall` 的成员；
- `group:sre-oncall#member@user:mallory` 与 `doc:incident-42#blocked@group:blocked#member`（含 `group:blocked#member@user:mallory`）：`user:mallory` 虽在值班组内，但同时处于利益冲突隔离组 `blocked#member`；
- `folder:sre-postmortem#viewer@group:sre-oncall#member`：整个值班组对复盘目录 `sre-postmortem` 拥有 `viewer` 关系；
- `doc:incident-42#parent@folder:sre-postmortem`：文档 `doc:incident-42` 挂载在父目录 `sre-postmortem` 下。

为了在不复制元组的前提下表达「编辑者自动拥有查看权」「继承父目录查看权但剔除隔离黑名单」，每个命名空间通过用户集重写规则（Userset Rewrite Rules）定义集合代数运算（并集 `union` $`\cup`$、交集 `intersection` $`\cap`$、差集 `exclusion` $`\setminus`$，以及沿关联对象跳转的 `tupleToUserset`）[[5]](https://www.usenix.org/conference/atc19/presentation/pang) [[7]](https://openfga.dev/docs/concepts)。例如文档 `viewer` 的有效主体集合定义为：

$$
\text{Users}(\text{doc},\, \text{viewer}) = \Bigl(\text{Direct}(\text{doc},\, \text{viewer}) \;\cup\; \text{Users}(\text{doc},\, \text{editor}) \;\cup\; \bigcup_{f \in \text{Parent}(\text{doc})} \text{Users}(f,\, \text{viewer})\Bigr) \;\setminus\; \text{Users}(\text{doc},\, \text{blocked})
$$

![统一关系元组将角色与目录继承收敛为图可达查询](assets/08-iam-rbac-policy/fig-02.svg)

下面使用 CNCF 开源的 OpenFGA CLI（`fga`）完整演示上述关系模型声明、元组写入、正反向鉴权及自动化单测断言 [[7]](https://openfga.dev/docs/concepts)：

```bash
# 1. 编写 schema.fga：声明 user / group / folder / doc 四个命名空间与 union + exclusion 重写规则
cat <<'EOF' > schema.fga
model
  schema 1.1

type user

type group
  relations
    define member: [user, group#member]

type folder
  relations
    define viewer: [user, group#member]

type doc
  relations
    define parent: [folder]
    define blocked: [user, group#member]
    define editor: [user, group#member]
    define viewer: ([user, group#member] or editor or viewer from parent) but not blocked
EOF

# 2. 校验模型语法（断言测试需另写 .fga.yaml，用 fga model test --tests 运行）
fga model validate --file schema.fga

# 3. 验证 user:alice 因继承 folder#viewer 获准访问，而 user:mallory 命中 blocked 差集被拒止
fga query check --store-id "${FGA_STORE_ID}" user:alice viewer doc:incident-42 \
  --contextual-tuple "user:alice member group:sre-oncall" \
  --contextual-tuple "group:sre-oncall#member viewer folder:sre-postmortem" \
  --contextual-tuple "folder:sre-postmortem parent doc:incident-42"
# 预期输出: {"allowed":true}

# 4. 反向审计（Reverse Lookup）：毫秒级枚举所有对 doc:incident-42 具备 viewer 权限的原子主体
fga query list-users --store-id "${FGA_STORE_ID}" --object doc:incident-42 --relation viewer --user-filter user
```

### 2.2 权限吊销与内容更新竞态：New Enemy Problem（新敌人问题）解剖

分布式授权系统最隐蔽的漏洞，常源于研发在网关上顺手加了一层 `5 s`（`5,000 ms`）本地盲缓存，或直接无条件读取异地异步只读从库。Google Zanzibar 论文 `§2.2` 将此类权限吊销与内容更新乱序可见导致的越权严格定义为 New Enemy Problem（新敌人问题）[[5]](https://www.usenix.org/conference/atc19/presentation/pang)：

1. **`t=100 ms`（吊销权限）**：Alice 将调离团队的 Bob 从文档 `doc` 移除，提交 `Delete(doc#viewer@bob)`，底层数据库分配全局单调提交点 `100`。
2. **`t=120 ms`（写入新机密）**：Alice 确认踢出成功后写入最新并购底价（因果序 $`T_{\text{acl}} = 100 < T_{\text{doc}} = 120`$），Bob 从未获准查看这版新内容。
3. **`t=150 ms`（滞后副本漏放）**：Bob 请求读取文档，存储层取出 `t=120 ms` 新内容并调 `Check(doc, viewer, bob)`。若命中仅同步到 `t=90` 的滞后只读副本（或 `5,000 ms` 盲缓存），在 `t=90` 切片里 `doc#viewer@bob` 尚存，引擎误判放行返回 HTTP `200`，直接泄露除名后产生的新机密。同理，若求差集 `but not blocked` 时左右分支读到不同时间戳快照，黑名单也会在时间裂缝中短暂失效。

![陈旧权限副本晚于内容更新会触发新敌人越权泄露](assets/08-iam-rbac-policy/fig-03.svg)

### 2.3 Zookie 按需新鲜度协议与 Leopard 索引的尾延迟算术

若强迫每次在线 `Check` 都走跨洲线性化强一致事务，跨区共识往返会把 `p95` 推高至 `135.0 ms`（示意值；论文实测需跨区回源的 Check Recent `p95` 为 `60.0 ms`，Write 中位数 `127.0 ms`）。Zanzibar 用不透明一致性令牌 Zookie 解开了安全性与尾延迟死结 [[5]](https://www.usenix.org/conference/atc19/presentation/pang) [[6]](https://www.usenix.org/conference/osdi12/technical-sessions/presentation/corbett)：

- **写入铸造因果水位**：Alice 在 `t=100 ms` 撤权并于 `t=120 ms` 保存新内容时，文档服务向 Zanzibar 铸造编码了 Spanner TrueTime 时间戳下界的令牌 `Zookie=120`（利用原子钟与 GPS 将时钟不确定性 $`\epsilon`$ 压在几毫秒内，commit-wait 保证因果保序 $`T_B > T_A`$）[[6]](https://www.usenix.org/conference/osdi12/technical-sessions/presentation/corbett)，随文档元数据原子落盘。
- **读取校验 `at_least_as_fresh(Zookie)`**：Bob 在 `t=150 ms` 读取时，文档服务传入 `Zookie>=120`。超 `99%` 稳态读命中已越过 `120` 水位的就近副本，零跨区等待直接在同一时间戳快照上求值；仅当刚编辑完撞上滞后副本检出 `90<120` 时，才需跨区向主副本读取更新的数据，追平至 `>=120` 确认除名并返回 `DENY`（HTTP `403`）；论文把 zookie 不足 `10 s` 的这类请求记为 Recent，Check Recent 的 `p95` 为 `60.0 ms`，不是几毫秒。

针对高达 `8 层` 的嵌套群组（沿 SQL 逐跳递归查库 `p95` 达 `42.0 ms`），Zanzibar 叠加一致性哈希亲和路由 + 对冲请求（Hedging）与 Leopard 扁平化内存跳表索引，将多层群组预展开为有序集合，把在线判定化为亚毫秒级 `O(min(|A|, |B|))` 跳表求交 [[5]](https://www.usenix.org/conference/atc19/presentation/pang)。

![Zookie 按需新鲜度兼顾零越权漏放与低尾延迟](assets/08-iam-rbac-policy/fig-04.svg)

对照上图（`135.0 ms`、`42.0 ms`、`0.8 ms` 三档是按 `8 层` 群组构造的示意值，只有 Zanzibar 一档取自论文实测）：跨区线性化强一致事务（`135.0 ms`）与无索引递归查库（`42.0 ms`）均刺穿在线鉴权 `p95` 预算 `10 ms`；本地盲缓存（`TTL = 5,000 ms`）虽仅 `0.8 ms` 却敞开 `5,000 ms` 新敌人越权窗；Zanzibar 论文实测 Check Safe（zookie 早于 `10 s`）的 `p95` 约 `9.5 ms`（`9.46 ms`，`< 10 ms`），zookie 不足 `10 s` 的 Check Recent `p95` 为 `60.0 ms`；靠 Safe 请求约多两个数量级，整体兼顾零因果越权与千万级吞吐 [[5]](https://www.usenix.org/conference/atc19/presentation/pang) [[8]](https://authzed.com/docs/spicedb/concepts/consistency)。

---

## 第 3 章 · 云 IAM 与 Kubernetes RBAC 隐式提权图谱：从混淆代理人到 90 天遥测收敛

安全审计中最危险的错觉，是以为扫描完策略库确认没有 `"Action": "*", "Resource": "*"` 和 `cluster-admin` 直接绑定，系统就处于最小权限状态。真实云环境与容器编排集群是一张有向委托图：只要低权限主体握有一条能创建高权限工作负载、传递特权角色或读取集群凭据池的隐式提权边（Privilege Escalation Edge），攻击者就能在一两次 API 调用内跃迁为云账号或集群最高管理员。

### 3.1 云 IAM 布尔求值逻辑与两类高频提权链路

以 AWS IAM 为代表的现代公有云授权引擎遵循严格的交集与显式拒绝优先代数 [[9]](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)。对任意跨层请求 `(p, a, r)`，设显式拒绝谓词为 $`D_{\text{exp}}`$，组织服务控制策略（SCP）上限为 $`S_{\text{scp}}`$，委托权限边界（Permissions Boundary）上限为 $`B_{\text{pb}}`$，会话策略为 $`S_{\text{sess}}`$，身份策略与资源策略允许集为 $`A_{\text{id}}`$、$`A_{\text{res}}`$，则同账号内最终放行充要条件为：

$$
\text{Allow}(p, a, r) = \neg D_{\text{exp}} \;\wedge\; S_{\text{scp}} \;\wedge\; B_{\text{pb}} \;\wedge\; S_{\text{sess}} \;\wedge\; \bigl(A_{\text{id}} \vee A_{\text{res}}\bigr)
$$

即便单条身份策略表面不含 `*`，两条跨服务委托边仍会击穿防线：

1. **`iam:PassRole` + 计算拉起 = 借壳夺取特权角色**：研发角色无 `s3:*` 或 `iam:*`，但拥有 `iam:PassRole`（`Resource="*"`）及 `ec2:RunInstances`（或 `lambda:CreateFunction` + `lambda:InvokeFunction`）[[10]](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)。攻击者调用 `RunInstances` 拉起受控实例并挂载同账号高特权角色 `ProdBackupAdminRole`，再从实例元数据读取 STS 令牌即可完整继承特权。防御基线：避免 `iam:PassRole` 写 `Resource="*"`，枚举目标角色 ARN 并限定 `"iam:PassedToService"` [[10]](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)，自建子角色附加 `iam:PermissionsBoundary` [[12]](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)。
2. **跨账号 `sts:AssumeRole` 与混淆代理人（Confused Deputy）**：采购外部 SaaS 扫描器（账号 `111122223333`）时，若客户账号（`999988887777`）的 Trust Policy 漏检租户级秘密 `sts:ExternalId`，攻击者只需在该 SaaS 注册试用租户并填入受害者 Role ARN，即可诱导 SaaS 后端代调 `AssumeRole` 拉走数据 [[11]](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)；面向云托管服务的信任策略则需同时绑定 `aws:SourceAccount` 与 `aws:SourceArn` [[11]](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CrossAccountSaaSWithAntiConfusedDeputy",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:role/scanner-dispatcher" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "ext-9f4b2c81-7d3e-4a10-b8e2-5109c7a6d412"
        }
      }
    }
  ]
}
```

### 3.2 Kubernetes RBAC 等价管理员动词与横向窃取路径

Kubernetes 原生 RBAC 是纯累加白名单模型（不存在 `Deny` 规则），角色一旦经 `RoleBinding` 或 `ClusterRoleBinding` 聚合便只增不减 [[14]](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)。生产集群中最致命的隐患是给 CI 机器人、监控插件或命名空间管理员发放了看似无害、实则等价于 `cluster-admin` 的两类特权动词 [[14]](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) [[15]](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)：

- **RBAC 控制面自放大三剑客（`escalate` / `bind` / `impersonate`）**：默认情况下，Kubernetes API Server 会阻止主体创建或修改超出自身现有权限集合的 Role。但只要角色在 `rbac.authorization.k8s.io` 组上拥有 `escalate` 动词，该检查即被绕过，主体可直接向自身 Role 写入 `*/*`；若拥有 `bind` 动词，则可直接将系统内置的 `cluster-admin` 绑定给任意 `ServiceAccount`；若对 `users`、`groups` 或 `serviceaccounts` 拥有 `impersonate` 动词，一条 `kubectl auth can-i '*' '*' --as=admin --as-group=system:masters` 即可接管控制面（因 `system:masters` 硬编码绕过 RBAC 鉴权器，详见 [SEC-14](./14-k8s-controlplane-security.md)）[[14]](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)。
- **数据面凭据收割边（集群级 `secrets` `list`/`watch` 与 `pods/exec`）**：许多可观测性或配置同步组件申请了 ClusterRole 级别的 `resources: ["secrets"], verbs: ["list", "watch"]`——在 API Server 实现中，`list` 和 `watch` 会一次性返回全集群所有命名空间 Secret 对象的完整明文 `data` 载荷（包含 Helm 发布记录、Ingress 私钥及数据库口令）[[15]](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)。同样，若用户在共享命名空间拥有 `pods/exec`、`pods/attach`、`pods/ephemeralcontainers` 的 `create` 权限，或能在运行特权 DaemonSet 的节点上创建挂载宿主机目录的 Pod，即可跳入高权限容器读取挂载的投射令牌横向提权。

![四类隐式提权边让低权限主体跃迁为云与集群管理员](assets/08-iam-rbac-policy/fig-05.svg)

下面是一组可直接用于生产巡检的云 IAM 策略模拟与 Kubernetes 隐式提权角色扫描命令：

```bash
# 1. 使用 AWS IAM Policy Simulator 离线验证某研发角色是否仍能传递非白名单特权 Role 或关停审计
aws iam simulate-principal-policy \
  --policy-source-arn "arn:aws:iam::999988887777:role/app-ci-deployer" \
  --action-names "iam:PassRole" "cloudtrail:StopLogging" "kms:ScheduleKeyDeletion" \
  --resource-arns "arn:aws:iam::999988887777:role/ProdBackupAdminRole" "*" \
  --query 'EvaluationResults[].{Action:EvalActionName,Decision:EvalDecision}' --output table

# 2. 扫描 Kubernetes 全集群 ClusterRole，揪出包含 escalate / bind / impersonate 或集群级列举 Secret 的高危角色
kubectl get clusterroles -o json | jq -r '
  .items[]
  | select(.metadata.name | startswith("system:") | not)
  | .metadata.name as $cr
  | .rules[]?
  | select(
      ((.verbs // []) | any(. == "escalate" or . == "bind" or . == "impersonate" or . == "*")) or
      (((.resources // []) | any(. == "secrets" or . == "pods/exec" or . == "*")) and
       ((.verbs // []) | any(. == "list" or . == "watch" or . == "get" or . == "create" or . == "*")))
    )
  | "\($cr)\tverbs=\(.verbs | join(","))\tresources=\(.resources | join(","))"
' | sort -u
```

### 3.3 四层权限收敛漏斗与 90 天访问遥测自动裁剪

靠人工定期审阅数千份 JSON/YAML 策略注定赶不上微服务迭代速度。工程化的最小权限收敛需建立自顶向下的四层漏斗 [[12]](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) [[13]](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html)：

1. **第一层：组织硬护栏（SCP，`0` 例外上限）**：在云组织根节点下发显式 `Deny` 护栏，封禁根账号 Access Key、禁止停用 CloudTrail 审计与删除生产 KMS 主密钥、锁定允许拉起算力的合规 Region。
2. **第二层：委托权限边界（Permissions Boundary）**：对所有自动化流水线或业务团队自建的 IAM Role 附加边界策略（`Effective = Boundary ∩ Identity`），并显式 `Deny` 普通工作负载修改 `env`、`owner` 等安全敏感标签，堵死 PassRole 与 ABAC 标签自提权。
3. **第三层：基于 `90 d` 访问遥测的未使用权限自动裁剪（Right-Sizing）**：串联 CloudTrail / IAM Access Analyzer 服务动作级 `LastAccessed` 时间戳与 Kubernetes API Audit 日志 [[13]](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html)。之所以将观测滑窗定为 `90 d`（而非过短的 `7 d`），是为了完整覆盖月度财务批处理与每季度一次的跨机房容灾切流演练。在典型存量微服务治理算例中，初始挂着托管宽泛策略（如 `AmazonS3FullAccess` + `PowerUser` 子集，平均暴露约 `320` 项 API 动作）的工作负载，经 `90 d` 实际调用轨迹对账并自动生成精确资源 ARN 策略后，平均活跃所需动作仅 `14` 项，直接削减 `95.6%`（$`(320 - 14)/320 = 95.625\%`$）的冗余攻击面。
4. **第四层：人类运维日常零写权限与按需 JIT 提权（`TTL ≤ 1 h`）**：取消工程师个人账号对生产环境的一切常驻写绑定；排障变更时通过关联事故单或变更单申请 JIT 临时会话（绑定硬件 FIDO2 二次核验，`TTL ≤ 1 h`），到期由控制面秒级自动摘除绑定（与主机侧临时 SSH 证书协同见 [SEC-13](./13-bastion-ssh-audit.md)）。

![四层权限收敛漏斗将工作负载暴露动作数压降 95.6%](assets/08-iam-rbac-policy/fig-06.svg)

---

## 第 4 章 · 策略即代码（Policy as Code）：OPA Rego 与 AWS Cedar 的亚毫秒评估与防自锁发布

当东西向服务网格（见 [SEC-07](./07-spiffe-zero-trust.md)）把细粒度授权下沉到每一次 RPC 请求入口时，策略引擎从低频后台组件变成了串联在关键路径上的高频热核：它既不能拖慢尾延迟，也不能因为集中式策略中心抖动或一次错误的规则提交把全站打成 `403`/`503` 中断。

### 4.1 远程集中式 PDP 的延迟税与本地签名 Bundle 解耦算术

NIST SP 800-207 零信任架构将授权切分为策略执行点（PEP，如 Envoy）与策略决策点（PDP，如 OPA 或 Cedar）[[20]](https://csrc.nist.gov/pubs/sp/800/207/final)。若把 PDP 部署为跨网络调用的集中式微服务，每次请求到达 Envoy `ext_authz` [[17]](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter) 都发起远程 gRPC 鉴权，在串联 $`K = 6`$ 跳微服务 RPC 的调用链上代价极高：

- **远程集中式 PDP**：即便同可用区单跳 `p99` 控制在 `4.5 ms`，`6` 跳串联纯鉴权延迟就达 $`6 \times 4.5\text{ ms} = 27.0\text{ ms}`$；若 PDP 集群可用性为 `99.95%` 且采取 `Fail-Closed`（不可达即返回 `503`/`403`），按 `tools/arith.py webhook_avail 6 0.9995` 复算，`6` 跳串联可用性跌至 $`0.9995^6 = 99.7004\%`$（故障时长放大 `6 倍`），控制面断连 `30 min` 全站即停摆。
- **控制面签名 Bundle 分发 + 数据面本地内存求值**：策略打包为数字签名 Bundle，按 `10–30 s` 周期（ETag `304` 协商）异步同步；数据面由 Pod 内 OPA Sidecar / Envoy Wasm [[16]](https://www.openpolicyagent.org/docs) 或进程内 AWS Cedar Rust 库 [[18]](https://arxiv.org/abs/2403.04651) 无网络求值：
  - **OPA 本地 Sidecar/Wasm**（示意预算值）：单跳 `p99` 降至 `0.35 ms`（均值 `120 μs`），`6` 跳累计 `2.1 ms`（延迟削减 `92.2%`）；单台 `64` 核节点承载 `20,000 QPS` 时，运行 `tools/arith.py ebpf_budget 20000 120000 64` 得耗核 `2.40` 核，占整机 CPU `3.75%`。
  - **AWS Cedar 进程内库**（示意预算值；论文在 m5.4xlarge 上测核心 `is_authorized()`，中位数 `4–11 μs`、`p99` 低于 `20 μs`，不含序列化）：省去跨进程序列化，单跳 `p99` 压至 `0.08 ms`（均值 `35 μs`），`6` 跳累计 `0.48 ms`；运行 `tools/arith.py ebpf_budget 20000 35000 64` 仅耗 `0.70` 核（整机 CPU `1.09%`）。
  - **控制面断连免疫**：即便 Bundle 分发中心断连 `30 min`，在线节点凭内存已验签 Bundle 维持 `100%` 本地续跑。

![本地策略包内存求值将六跳鉴权延迟压至 2.1 ms](assets/08-iam-rbac-policy/fig-07.svg)

### 4.2 OPA Rego 与 AWS Cedar 的语言边界、索引加速与外部调用禁忌

两款主流引擎针对不同场景做了取舍：

- **Open Policy Agent（Rego）**[[16]](https://www.openpolicyagent.org/docs)：源自 Datalog，擅长处理任意嵌套异构 JSON（K8s 准入、Terraform、Envoy 上下文）。守住 `< 0.35 ms` `p99` 需守住两条边界：避免热路径调用 `http.send()` 同步拉外部接口（外部参考数据统一走异步 Bundle 注入 `data.*`）；保持等值匹配触发规则哈希索引（Rule Indexing），以 `O(1)` 查找避免 `O(N)` 全表扫描。
- **AWS Cedar** [[18]](https://arxiv.org/abs/2403.04651) [[19]](https://docs.cedarpolicy.com/)：OOPSLA 2024 提出的验证引导策略语言，语法固定为 `permit`/`forbid`（`forbid` 优先）并原生内建 `in` 关系图层级遍历，剔除无界循环以锁定微秒级上界；团队在 Lean 中为 Cedar 建模并证明了验证器健全性等性质，Rust 实现靠大量差分随机测试与 Lean 模型对齐；配套 SMT 自动化推理可在上线前验证策略等价性与越权边界 [[18]](https://arxiv.org/abs/2403.04651)。

下面给出守护订单退款接口的生产 OPA Rego 策略（并列输出主裁决 `allow` 与影子规则 `dryrun_allow`）：

```rego
package envoy.authz

import rego.v1

default allow := false
default dryrun_allow := false

# 校验上游网关透传的 SPIFFE 工作负载身份与请求路径映射（命中哈希索引 O(1)）
allow if {
    valid_caller_spiffe
    allowed_route_methods[input.attributes.request.http.path][input.attributes.request.http.method]
}

# 影子新策略（Dry-Run）：额外要求大额退款 (> 10000) 携带有效人工审批票声明
dryrun_allow if {
    allow
    not high_value_refund_missing_ticket
}

valid_caller_spiffe if {
    startswith(input.attributes.source.principal, "spiffe://prod.example.internal/ns/checkout/sa/")
}

high_value_refund_missing_ticket if {
    input.attributes.request.http.path == "/v1/orders/refund"
    to_number(input.parsed_body.amount_cents) > 1000000
    not input.parsed_jwt.payload.approval_ticket_id
}

allowed_route_methods := {
    "/v1/orders/query":  {"GET": true},
    "/v1/orders/refund": {"POST": true},
}
```

在 CI 流水线中对上述策略执行严格类型检查、签名打包与微秒级基准压测 [[16]](https://www.openpolicyagent.org/docs)：

```bash
# 1. 静态严检 + 扫描禁止在热路径出现 http.send 外部阻塞调用
opa check --strict policy/
! grep -rn "http\.send" policy/

# 2. 执行单元测试（断言覆盖率 >= 90%）并运行 opa bench 核验单次求值均值 < 150 us
opa test policy/ -v --coverage --threshold 90
opa bench -d policy/ -i testdata/refund_input.json 'data.envoy.authz.dryrun_allow'

# 3. 构建带 RSA（RS256）/ ECDSA 数字签名的不可篡改策略 Bundle（节点端开启签名强制核验）
opa build -b policy/ --signing-key private_bundle_key.pem --signing-alg RS256 -o authz-bundle.tar.gz
```

### 4.3 阻断全网 `403` 故障：四阶段影子双跑与自动熔断流水线

缺乏变更护栏时，重构 JWT 路径把 `input.parsed_jwt.payload.groups` 误写为 `input.parsed_jwt.groups` 就会命中 `default allow := false`；一旦控制面在 `10 s` 内同步全网，`100%` 线上流量将返回 HTTP `403` 甚至锁死回滚接口。策略与 RBAC 裁剪规则应穿过四阶段防自锁流水线：

1. **CI 严检与压测**：阻断未过 `--strict`、覆盖率 `< 90%`（需 `≥ 90%`）、含外部调用或 `opa bench` 均值 `>= 150 μs`（需 `< 150 μs`）的提交。
2. **线上影子双跑满 `24 h`**：新逻辑写入 `dryrun_allow` 并跑，Envoy 仍按旧 `allow` 放行，决策日志统计非预期误拒率 $`\Delta_{\text{deny}} = \text{Count}(\text{allow}=\text{true} \wedge \text{dryrun\_allow}=\text{false}) / N_{\text{total}}`$，观察满 `24 h` 且误拒率 `< 0.01%` 方可准入。
3. **四档金丝雀强控**：按 `1% → 10% → 50% → 100%`（`4` 档）渐进切流，每档驻留 `≥ 15 min` 核对 `403` 斜率与 `p99`。
4. **签名验真与 `< 15 s` 熔断回滚**：`opa run` 配置 `--verification-key`（或在 bundle 配置里声明 signing keys）拒载未签名或签名不符的包；强控期若 `403` 突增 `> 0.5%` 或本地评估 `p99 > 2.0 ms`，控制面在 `< 15 s` 内自动切回上一版签名好包，并保留独立静态 mTLS 应急 Break-glass 通道。

![影子双跑与分歧率门禁阻断错误策略引发全网 403 自锁](assets/08-iam-rbac-policy/fig-08.svg)

---

## 第 5 章 · 授权越权与策略控制面故障复盘（2019–2026）

回看 2019 至 `2025–2026` 演进周期内四类有代表性的故障，两类源于过度授权与跨租户混淆代理导致爆炸半径失控，两类源于 API Server 匿名访问误配被植入 RBAC 后门、服务令牌发布缺陷覆写内部凭据引发自锁。

![四类授权失守与自锁案例印证最小权限与灰度边界](assets/08-iam-rbac-policy/fig-09.svg)

### 5.1 【公开事故·媒体报道】Capital One 反向代理 SSRF 叠加过度授权 IAM Role 数据泄露（`2019.07`）

2019 年 7 月披露的 Capital One 泄露案中，攻击者利用 AWS EC2 上的 WAF 反向代理配置缺陷发起 SSRF，访问无会话保护的 `169.254.169.254`（IMDSv1）盗取 IAM Role 临时凭据 [[22]](https://web.mit.edu/smadnick/www/wp/2020-16.pdf)。因该角色绑定了宽泛对象存储读权限，攻击者横扫超 `700` 个 S3 桶或目录、窃取约 `1.06 亿`人敏感资料 [[22]](https://web.mit.edu/smadnick/www/wp/2020-16.pdf)，2020-08-06 又被美国货币监理署（OCC）处以 `8,000 万美元`民事罚款 [[25]](https://www.occ.gov/news-issuances/news-releases/2020/nr-occ-2020-101.html)。2019-11-19 AWS 发布 IMDSv2：先 `PUT` 换取会话令牌，令牌响应的 IP TTL 默认为 `1` [[21]](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)（该博文没有提到 Capital One），并印证按 `90 d` 遥测清退冗余 `List*`/`Get*` 的必要性。

### 5.2 【示意】跨账号 `sts:AssumeRole` 漏验 ExternalId / SourceArn 的混淆代理

示意场景（按 AWS 混淆代理文档构造）：客户给第三方 SaaS 建的跨账号 Role 仅信任服务商账号，漏配 `sts:ExternalId` 或 `aws:SourceArn` [[11]](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)，另一租户只要在该 SaaS 填入受害者 Role ARN，就能借平台身份跨租户读写；防线是第三方角色校验 `sts:ExternalId`、云服务角色校验 `aws:SourceArn` / `aws:SourceAccount` [[11]](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html) [[13]](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html)。

### 5.3 【公开事故】Cloudflare 内部服务令牌被异常覆写引发 `121 min` 控制面级联拒止（`2023.01`）

2023 年 1 月 24 日，Cloudflare 发布用于记录服务令牌「最近使用时间」（辅助清理闲置令牌）的 Zero Trust Access 代码变更时，更新「last seen at」的读写事务读到的是默认脱敏、不含 client secret 的令牌记录，写回时把 client secret 写成空字符串，而数据库字段只有 not null 检查、拦不住空字符串；发布约 10 分钟内用服务令牌认证过的 `4` 个 Cloudflare 内部账号中招，其中两个账号支撑多项服务，WARP / Zero Trust、Cache Purge、Cache Reserve、Images 与 R2 等请求失败 [[23]](https://blog.cloudflare.com/cloudflare-incident-on-january-24th-2023/)，引发内部 RPC 级联鉴权拒止约 `121 min` [[23]](https://blog.cloudflare.com/cloudflare-incident-on-january-24th-2023/)。复盘列出的整改是：补单元测试拦截服务令牌被覆写、对服务令牌认证失败激增自动告警、改进流程以便对特定数据库表快速回滚、相关字段在 not null 之外再查空字符串 [[23]](https://blog.cloudflare.com/cloudflare-incident-on-january-24th-2023/)。

### 5.4 【公开事件·审计报告】Kubernetes API Server 匿名访问误配被植入 RBAC 后门（RBAC Buster，`2023.04`）

2023 年 4 月 21 日 Aqua Security Nautilus 披露，其 K8s 蜜罐因 API Server 误配、允许带特权的匿名未认证请求而被入侵：攻击者先列举 Secret，再在 `kube-system` 建近乎管理员权限的 ClusterRole、ServiceAccount `kube-controller` 和伪装成系统绑定的 ClusterRoleBinding `system:controller:kube-controller`，并用 DaemonSet 部署门罗币挖矿容器，事后关掉匿名访问后门仍在；Aqua 另在公网发现至少 `60` 个集群有该攻击者的活动痕迹 [[24]](https://www.aquasec.com/blog/leveraging-kubernetes-rbac-to-backdoor-clusters/)。报告没有说明受害集群为何开着匿名访问。对应的防线是关闭匿名访问、不给 `system:anonymous` / `system:unauthenticated` 授权，并定期审查非内置的 ClusterRoleBinding（攻击者正是靠 `system:controller:` 前缀混过审计日志）[[15]](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) [[24]](https://www.aquasec.com/blog/leveraging-kubernetes-rbac-to-backdoor-clusters/)。

---

## 第 6 章 · Runbook：细粒度授权、云 IAM 收敛与 OPA 策略防自锁检查清单

设计新业务鉴权底座、开展季度云与 Kubernetes 权限大盘收敛或上线 Envoy + OPA / Cedar 策略网关时，逐条核对以下 12 项量化门禁：

- [ ] **访问控制模型与角色膨胀度审计**：统计各业务系统与云账号角色/策略数量及增长斜率；判定阈值：单一系统静态角色数 `< 500` 且不存在仅因项目/目录 ID 不同而重复克隆的角色模板；若多租户共享层级超过 `3 层` 或角色逼近千级，立项迁往 OpenFGA / SpiceDB 等 Zanzibar 关系型授权服务。
- [ ] **ReBAC 撤权一致性与新敌人越权红队验证**：在预发环境模拟 `t=0` 删除 `doc#viewer@bob`、`t=20 ms` 写入新内容、`t=50 ms` 以 Bob 身份并发压测只读节点 `1,000` 次；判定阈值：携带 `Zookie`（或 SpiceDB `at_least_as_fresh` 令牌）时越权读取成功次数 `= 0`，且常规稳态读 `p95 < 10 ms`；禁止在网关外层对撤权敏感资源自行包裹无版本感知的秒级 TTL 盲缓存。
- [ ] **ABAC 资源与会话标签防自提权封堵**：核查所有依赖 `ResourceTag` / `PrincipalTag` 做授权判定的云账号 SCP 与身份策略；判定阈值：非平台管理员角色对安全分类标签（如 `env`、`project`、`data_tier`）的 `CreateTags`/`DeleteTags`/`TagSession` 未受限放行率 `= 0%`；发现缺口立即补齐 `aws:TagKeys` 显式 `Deny` 护栏。
- [ ] **云 `iam:PassRole` 通配符清零与服务源锁定**：扫描全量 IAM Policy JSON 中含 `iam:PassRole` 的语句；判定阈值：`Resource: "*"` 的 `PassRole` 语句数 `= 0`，且 `100%` 包含 `iam:PassedToService` 条件键与目标受管角色 Permissions Boundary 约束。
- [ ] **跨账号与云服务委托防混淆代理人核查**：运行 AWS IAM Access Analyzer 外部访问扫描并审计所有 `sts:AssumeRole` Trust Policy；判定阈值：面向第三方 SaaS 的跨账号角色 `100%` 校验高熵 `sts:ExternalId`，面向云托管服务的角色 `100%` 同时声明 `aws:SourceAccount` 与 `aws:SourceArn`。
- [ ] **云工作负载 IMDSv2 启用与 `90 d` 未使用权限收敛**：巡检全量云主机元数据配置与 IAM Access Analyzer 报告；判定阈值：`100%` 实例设置 `HttpTokens=required` 且 `HttpPutResponseHopLimit=1`，连续 `90 d` 零调用的高危写/列举权限（如 `s3:ListAllMyBuckets`、`iam:*`、`kms:Decrypt` 通配）清退率 `= 100%`。
- [ ] **Kubernetes 匿名与特权动词零容忍门禁**：执行第 3.2 节 `kubectl get clusterroles` 巡检脚本并扫描全部 `ClusterRoleBinding`；判定阈值：绑定至 `system:anonymous`、`system:unauthenticated` 或 `system:authenticated` 的非公开健康检查角色数 `= 0`，非系统内置角色持有 `escalate`、`bind`、`impersonate` 动词数 `= 0`。
- [ ] **Kubernetes `secrets` 集群级列举与 `pods/exec` 拆解**：审计所有挂载了非默认 `ServiceAccount` 的工作负载权限；判定阈值：业务与普通采集组件持有 ClusterRole 级 `secrets` `list`/`watch` 的数量 `= 0`（确需读取单个证书应按 `Namespace` + `resourceNames` 白名单精确绑定），生产命名空间日常常驻人类 `pods/exec` 写权限 `= 0`（统一走审计录屏 JIT 通道）。
- [ ] **人类运维 JIT 临时提权到期自动回收验证**：抽检特权访问管理（PAM）平台过去 `30 d` 的生产提权记录；判定阈值：`100%` 生产写会话关联有效审批工单、通过硬件 FIDO2 `AAL3` 核验、单次授权 `TTL ≤ 1 h`，且超时后 `60 s` 内远端 RoleBinding / STS 会话自动失效零残留。
- [ ] **数据面策略引擎本地化与节点 CPU / 延迟预算压测**：核验 Envoy `ext_authz` 与 OPA Sidecar / Wasm 或 Cedar 部署拓扑并跑峰值 `2x` 压测；判定阈值：数据面热路径零跨机远程 PDP 调用、Rego 代码库零 `http.send()` 调用，单跳本地评估 `p99 ≤ 0.5 ms`，宿主机策略引擎 CPU 占用 `< 5%`。
- [ ] **策略 Bundle 数字签名与控制面断网续跑演练**：在预发环境向 OPA 注入篡改签名的恶意 Bundle，随后切断 Bundle 分发服务器网络 `30 min`；判定阈值：篡改包 `100%` 被验签器拒载并告警，断网期间在线节点凭内存既有签名包维持 `100%` 业务鉴权成功率零抖动。
- [ ] **策略变更 `24 h` 影子双跑与 `< 15 s` 自动回滚验收**：审查策略仓库发布流水线配置并注入一条故意拒止 `5%` 流量的演练规则；判定阈值：未经满 `24 h` 影子比对（或非预期误拒率 `>= 0.01%`）的策略无法触发强控合并；金丝雀阶段一旦 `403` 突增 `> 0.5%` 或评估 `p99 > 2.0 ms`，系统在 `< 15 s` 内自动回滚至上一版已知良好签名 Bundle，且应急 Break-glass 运维通道全程畅通。

---

## 延伸阅读

- 上游身份主体防伪底座：人类防钓鱼 FIDO2 登录与短周期 JWT 边界见 [SEC-06｜认证协议与令牌风控](./06-authn-oidc-token.md)，东西向微服务短周期 SVID 签发与跨集群联邦见上一篇 [SEC-07｜零信任网络与工作负载身份](./07-spiffe-zero-trust.md)。
- 动态凭据与运维审计衔接：静态密码清零与数据库动态租约高可用见下一篇 [SEC-09｜动态凭据与机密管理高可用](./09-secrets-vault-ha.md)；工程师 JIT 提权后的会话录屏与 WORM 防擦除审计见 [SEC-13｜生产运维访问与不可篡改审计](./13-bastion-ssh-audit.md)。
- Kubernetes 控制面与算术索引：API Server 鉴权链与元数据 SSRF 封堵见 [SEC-14｜Kubernetes 控制面安全加固](./14-k8s-controlplane-security.md)，准入控制 `failurePolicy` 防死锁算术见 [SEC-15｜准入控制护栏与防死锁设计](./15-admission-webhook-resilience.md)，串联可用性与 CPU 预算公式汇总见 [SEC-22｜安全工程算术速查](./22-security-arithmetic.md)。

## 参考文献

[1] R. Sandhu, E. Coyne, H. Feinstein, C. Youman. *Role-Based Access Control Models (IEEE Computer / NIST RBAC Project)* (1996) [https://csrc.nist.gov/projects/role-based-access-control](https://csrc.nist.gov/projects/role-based-access-control)
[2] D. Ferraiolo, R. Sandhu, S. Gavrila, D. Kuhn, R. Chandramouli. *Proposed NIST Standard for Role-Based Access Control (ACM TISSEC 4(3))* (2001) [https://doi.org/10.1145/501978.501980](https://doi.org/10.1145/501978.501980)
[3] V. Hu et al. *NIST Special Publication 800-162: Guide to Attribute Based Access Control (ABAC) Definition and Considerations* (2014) [https://csrc.nist.gov/pubs/sp/800/162/final](https://csrc.nist.gov/pubs/sp/800/162/final)
[4] P. Fong. *Relationship-Based Access Control: Protection Model and Policy Language (ACM CODASPY)* (2011) [https://dl.acm.org/doi/10.1145/1943513.1943539](https://dl.acm.org/doi/10.1145/1943513.1943539)
[5] R. Pang et al. *Zanzibar: Google's Consistent, Global Authorization System (USENIX ATC 2019)* (2019) [https://www.usenix.org/conference/atc19/presentation/pang](https://www.usenix.org/conference/atc19/presentation/pang)
[6] J. Corbett et al. *Spanner: Google's Globally-Distributed Database (USENIX OSDI 2012)* (2012) [https://www.usenix.org/conference/osdi12/technical-sessions/presentation/corbett](https://www.usenix.org/conference/osdi12/technical-sessions/presentation/corbett)
[7] CNCF OpenFGA. *OpenFGA Documentation: Modeling & Zanzibar Concepts* (2025) [https://openfga.dev/docs/concepts](https://openfga.dev/docs/concepts)
[8] AuthZed. *SpiceDB Documentation: Consistency & Zookies* (2025) [https://authzed.com/docs/spicedb/concepts/consistency](https://authzed.com/docs/spicedb/concepts/consistency)
[9] AWS Identity and Access Management. *Policy Evaluation Logic* (2025) [https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
[10] AWS Identity and Access Management. *Granting a User Permissions to Pass a Role to an AWS Service* (2025) [https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
[11] AWS Identity and Access Management. *The Confused Deputy Problem (`sts:ExternalId` & `aws:SourceArn`)* (2025) [https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)
[12] AWS Identity and Access Management. *Permissions Boundaries for IAM Entities* (2025) [https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
[13] AWS Identity and Access Management. *Using AWS IAM Access Analyzer to Generate Least-Privilege Policies Based on Access Activity* (2025) [https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html)
[14] Kubernetes SIG-Auth. *Using RBAC Authorization & Privilege Escalation Prevention* (2025) [https://kubernetes.io/docs/reference/access-authn-authz/rbac/](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
[15] Kubernetes Documentation. *Role Based Access Control Good Practices* (2025) [https://kubernetes.io/docs/concepts/security/rbac-good-practices/](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
[16] CNCF Open Policy Agent. *OPA Documentation: Policy Language (Rego), Bundles & Decision Logs* (2025) [https://www.openpolicyagent.org/docs](https://www.openpolicyagent.org/docs)
[17] Envoy Proxy. *External Authorization (`ext_authz`) HTTP & gRPC Filter* (2025) [https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)
[18] J. Cutler et al. *Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization (PACMPL / OOPSLA 2024)* (2024) [https://arxiv.org/abs/2403.04651](https://arxiv.org/abs/2403.04651)
[19] Cedar Policy Project. *Cedar Language Specification & Lean 4 Formal Verification* (2025) [https://docs.cedarpolicy.com/](https://docs.cedarpolicy.com/)
[20] NIST. *Special Publication 800-207: Zero Trust Architecture* (2020) [https://csrc.nist.gov/pubs/sp/800/207/final](https://csrc.nist.gov/pubs/sp/800/207/final)
[21] AWS Security Blog. *Add Defense in Depth Against Open Firewalls, Reverse Proxies, and SSRF Vulnerabilities with Enhancements to the EC2 Instance Metadata Service (IMDSv2)* (2019) [https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)
[22] N. Novaes Neto, S. Madnick, A. Moraes G. de Paula, N. Malara Borges (MIT CISL). *A Case Study of the Capital One Data Breach (Revised) (Working Paper CISL# 2020-16)* (2020) [https://web.mit.edu/smadnick/www/wp/2020-16.pdf](https://web.mit.edu/smadnick/www/wp/2020-16.pdf)
[23] Cloudflare. *Cloudflare Incident on January 24th, 2023* (2023) [https://blog.cloudflare.com/cloudflare-incident-on-january-24th-2023/](https://blog.cloudflare.com/cloudflare-incident-on-january-24th-2023/)
[24] M. Katchinskiy, A. Morag (Aqua Security Nautilus). *First-Ever Attack Leveraging Kubernetes RBAC to Backdoor Clusters* (2023) [https://www.aquasec.com/blog/leveraging-kubernetes-rbac-to-backdoor-clusters/](https://www.aquasec.com/blog/leveraging-kubernetes-rbac-to-backdoor-clusters/)
[25] Office of the Comptroller of the Currency. *OCC Assesses $80 Million Civil Money Penalty Against Capital One (News Release 2020-101)* (2020) [https://www.occ.gov/news-issuances/news-releases/2020/nr-occ-2020-101.html](https://www.occ.gov/news-issuances/news-releases/2020/nr-occ-2020-101.html)

---

上一篇：[SEC-07｜身份与机密｜零信任网络与工作负载身份：BeyondCorp 去边界架构、SPIFFE/SPIRE 短周期签发与跨集群身份联邦](./07-spiffe-zero-trust.md) · [目录](./README.md) · 下一篇：[SEC-09｜身份与机密｜动态凭据与机密管理高可用：静态密钥清零、Vault Raft 封存解封、租约续期风暴与泄露秒级轮换](./09-secrets-vault-ha.md)
