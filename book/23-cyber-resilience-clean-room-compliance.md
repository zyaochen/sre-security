# SEC-23｜云原生与供应链｜破坏性攻击与合规韧性：勒索不可变保险库、洁净室恢复与数据主权治理

> 同城双活与异地多活只防机房断电、光缆中断等非恶意硬件故障，时间点恢复（PITR）只防误操作与逻辑缺陷。一旦攻击者接管 Active Directory 域控或云管理员权限，同步复制会把勒索密文与删除指令在数秒内扩散到备区，高权凭据更会在加密生产前清空在线备份并排期销毁 KMS 主密钥。
>
> 本文从对抗威胁模型出发，拆解不可变保险库（WORM）与独立云组织隔离、KMS 删除等待期护栏与 Tier-0 身份控制面冷启动序、洁净室（IRE）二分法定位最后已知干净快照的 RTO 算术，以及 GDPR 被遗忘权与不可变留存冲突下的按主体加密擦除、抑制列表与数据主权隔离方案。文中公开规范、威胁报告与事故披露核对于 2026 年 12 月，五个定量模型可经 `python3 calc/23.py --selftest` 复算。

## 核心结论

对抗性破坏事件（勒索加密、破坏性 wiper 擦除、以及高权控制面误删或劫持）击穿的是完整性边界与身份信任链，单靠可用性冗余无法兜底。构建经得起域控与主云组织失陷考验的网络韧性（Cyber Resilience）体系，须立下四条硬边界：

1. **用五层不可变保险库与独立云组织取代同域在线备份，留存窗口必须覆盖潜伏期加研判期**：同账号快照与生产共享同一身份故障域，失陷管理员可在加密前清空备份。核心数据须写入开启 Compliance 模式 WORM 锁的逻辑气隙保险库（S3 Object Lock Compliance 或 AWS Backup 逻辑气隙保险库），由独立云服务商托管账号承载、绑定跨组织 M-of-N 多方审批（AWS MPA 或 Azure MUA Resource Guard），并经 SCP 封堵注销账号绕过 WORM 的路径 [[8]](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) [[10]](https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html) [[11]](https://docs.aws.amazon.com/mpa/latest/userguide/)。结合 Mandiant M-Trends 2026 披露的勒索中位潜伏 `9 d`、全局 `14 d` 与间谍类 `122 d` [[7]](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)，按 `calc/23.py` 核算 `100 TB` 活跃集，留存从 `30 d` 延至 `180 d` 仅使总容量增至 `2.88` 倍（`80 TB → 230 TB`），可覆盖潜伏上限则从 `23 d` 抬升至 `173 d`。
2. **锁死 KMS `30 d` 删除等待期与带外撤销，按 Tier-0 优先序冷启动重建**：攻击者调 `ScheduleKeyDeletion` 把等待期压至 `7 d` 下限，即可在不加密一字节的情况下毁掉全部密文 [[13]](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html) [[14]](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)。须用组织 SCP 强制 `PendingWindowInDays >= 30`，将 CloudTrail 高危事件实时投递至独立安全账号并保障 `6 h` 内带外撤销（安全余量 `+29.75 d`），同时为跨组织备份配置独立恢复 CMK。重建严守「破窗与 IRE → Tier-0 身份/AD/PKI/DNS → 基础控制面 → 数据层 → 应用切流」：预置热备 IaC 流水重叠总耗时 `16.5 h`（串行 `23.0 h`），避免无序抢修循环死锁返工 `69.0 h`。
3. **严禁拿最新快照裸滚生产，在洁净室用二分法与 `48 h` 遥测门禁杜绝二次感染**：最新备份往往已潜伏后门与特权账号。恢复须在无公网、无生产 VPC Peering 的隔离恢复环境（IRE）执行：对 `90 d` 每日快照链执行二分法定位最后已知干净快照，最坏固定 `7` 轮探测（单轮挂载与扫描 `2.5 h`，检索 `17.5 h`），叠加 `36 TB` 全量还原（`5.0 h`）与 `48.0 h` 洁净遥测观察，总 RTO 锁死在 `70.5 h`（双工位三分法 `5` 轮可压至 `65.5 h`），消除潜伏 `85 d` 时线性扫飙至 `268.0 h`（`11.2 d`）的崩盘。
4. **用按主体加密擦除叠加抑制列表破解“WORM 不可变 vs GDPR 被遗忘权”，守住主权红线**：EDPB 2026 年 2 月发布的 CEF 2025 报告指出，半数欧洲数据保护机构将备份删除列为反复出现的合规短板 [[19]](https://www.edpb.europa.eu/our-work-tools/our-documents/other/coordinated-enforcement-action-implementation-right-erasure_en)。千万级主体平台采用按主体 `256-bit` DEK（密钥表 `2.56 GB`）叠加 `99.8%` 命中率密钥代理热缓存，可把 `50,000 QPS` 业务读回源 KMS 压至 `100 QPS`，并在 `1 s` 内销毁主体 DEK 报废全部 `180 d` 不可变备份里的密文 [[4]](https://csrc.nist.gov/pubs/sp/800/88/r2/final)。配合仅占 `11.52 MB`、恢复过滤耗时 `0.90 s` 的哈希抑制列表，阻断已删主体复活，并在欧/美/亚太三大主权区实现 `0 B` 跨境 PII 流出。

---

## 第 1 章 · 攻击模型边界与不可变保险库：为什么同步多活挡不住勒索与控制面销毁

通过年度同城双活切换演练后，架构团队常误以为多机房冗余天然防勒索。混淆可用性容灾（DR）与对抗性网络韧性（Cyber Resilience），正是多起数亿美元停摆事件的共同根因 [[1]](https://csrc.nist.gov/pubs/ir/8374/r1/final)。

### 1.1 三个故障域的边界：可用性 DR、`DATA-05` 与 `SEC-23`

数据保护面对三类互不替代的故障模型：

![同步多活无法挡住勒索密文与管理员删库指令](assets/23-cyber-resilience-clean-room-compliance/fig-01.svg)

- **同城/异地多活（可用性 DR）**：对抗非恶意硬件与机房失效。主备集群运行同步或准同步复制（如数据库半同步、存储镜像、AD 多主复制），对写入字节保持语义中立：勒索密文或管理员 `DROP DATABASE` 会在数秒内忠实复制到备区，RPO 越低、毒变扩散越快 [[17]](https://docs.aws.amazon.com/whitepapers/latest/disaster-recovery-workloads-on-aws/disaster-recovery-options-in-the-cloud.html)。
- **逻辑损坏与在线 PITR（《SRE-Data》`DATA-05`）**：对抗非恶意误操作与代码缺陷（误删表、坏脚本写脏）。全量基线加 WAL/Binlog 归档可回溯至事故前一秒，前提是备份系统处于善意管控下，无人主动删历史快照或停用归档。
- **对抗性破坏与合规韧性（本文 `SEC-23`）**：直面对手已掌握域控管理员、虚拟化管理面或主云组织高权凭据的极端威胁。Mandiant M-Trends 2026 指出，勒索团伙已全面转向“恢复阻断（Recovery Denial）”：先摧毁在线备份、快照策略、身份目录与虚拟化控制面，再加密业务制造恢复死锁 [[7]](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)。同时组织须兼顾不可变留存与 GDPR 删除权、数据驻留法规 [[18]](https://eur-lex.europa.eu/eli/reg/2016/679/oj)。与平台变更护栏（《SRE-Platform》`PLT-20`）和通用信封性能（[`SEC-05`](./05-kms-hsm-envelope.md)）不同，本章解决“生产身份与控制面彻底不可信时，数据如何存活、洁净重建且不越合规红线”。

### 1.2 不可变保险库（WORM）五层纵深：从 S3 Object Lock 到跨组织多方审批

NIST SP 800-209 存储安全指南 [[2]](https://csrc.nist.gov/pubs/sp/800/209/final) 与 CISA `#StopRansomware` 指南 [[5]](https://www.cisa.gov/stopransomware/ransomware-guide) 均要求为核心数据建立离线、不可变且独立鉴权的黄金备份。纯物理磁带离库（Physical Air-Gap）虽彻底断网，但恢复数十 TB 核心库往往耗时数周。云原生架构靠五层防线平衡小时级 RTO 与抗删改能力：

![不可变保险库靠五层组织与硬件锁阻断勒索删备](assets/23-cyber-resilience-clean-room-compliance/fig-02.svg)

1. **WORM 合规锁（Compliance Mode vs Governance Mode）**：Amazon S3 Object Lock [[8]](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) 与 AWS Backup Vault Lock [[9]](https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html) 均区分治理与合规两种模式。治理模式允许带 `s3:BypassGovernanceRetention` 权限并附加 `x-amz-bypass-governance-retention:true` 请求头的特权用户提前删改（控制台默认附带该头），失陷管理员可轻易绕过 [[8]](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)。抗勒索保险库必须开合规模式：留存到期前连同账号 Root 与云厂商都无法删改或缩短周期。AWS Backup Vault Lock 合规模式设有最短 `3 d`（`72 h`）冷静期（`ChangeableForDays`），满期生效后锁策略永久不可撤 [[9]](https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html)。
2. **托管侧独立时钟防时间倒拨**：自建 WORM 集群若依赖宿主机 OS 时钟判定到期，拿到 root 的攻击者将本地 NTP 或 BIOS 时钟拨快一年即可让历史备份瞬间过期。到期校验必须锚定独立硬件单调时钟或云厂商托管控制面时钟，拒绝信任租户侧 NTP。
3. **逻辑气隙与服务托管账号**：S3 Object Lock 合规模式存在一条隐藏绕路——AWS 文档明确写明，留存期内提前销毁合规对象的唯一办法是注销整个 AWS 账号 [[8]](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)。AWS Backup 逻辑气隙保险库把恢复点存入服务商自有托管账号，出厂自带合规 Vault Lock（最短 `MinRetentionDays >= 7`），且默认零公网、零生产 VPC Peering [[10]](https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html)。
4. **多方审批（M-of-N Quorum）**：AWS Organizations Multi-party approval（MPA）在独立恢复云组织组建审批团队，对 `CreateRestoreAccessBackupVault` 等操作执行 M-of-N 仲裁；哪怕主组织沦陷或关闭，洁净恢复账号仍可经审批拉取备份 [[11]](https://docs.aws.amazon.com/mpa/latest/userguide/)。Azure Backup 多用户授权（MUA）则在独立订阅或独立 Entra 租户部署 `Resource Guard`，备份管理员仅持 `Reader` 角色，关闭软删除或减保护须由独立安全官在 Entra PIM 审批激活临时 `Backup MUA Operator` [[12]](https://learn.microsoft.com/en-us/azure/backup/multi-user-authorization)。
5. **零生产 AD 信任的恢复组织与防关停 SCP**：恢复组织须配独立根账号、独立硬件 FIDO2 密钥与独立身份源，严禁与生产 AD/SSO 联邦（见 [`SEC-06`](./06-authn-oidc-token.md)、[`SEC-08`](./08-iam-rbac-policy.md)）。顶层 SCP 须硬拒绝 `account:CloseAccount` 与锁策略降级：

```bash
# 1. 创建 AWS Backup 逻辑气隙保险库（默认 Compliance Vault Lock，锁死 30~180 天留存边界）
aws backup create-logically-air-gapped-backup-vault \
  --backup-vault-name prod-tier0-lag-vault-eu \
  --min-retention-days 30 \
  --max-retention-days 180 \
  --encryption-key-arn arn:aws:kms:eu-central-1:222233334444:key/mrk-recovery-independent-cmk

# 2. 为归档桶开启 S3 Object Lock Compliance 默认 180 天留存
aws s3api put-object-lock-configuration \
  --bucket prod-immutable-wal-archive-eu \
  --object-lock-configuration '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":180}}}'

# 3. 核验 Vault Lock 状态（确认 Locked=true 且 LockDate 早于当前 UTC、已过 72 h 冷静期）
aws backup describe-backup-vault --backup-vault-name prod-tier0-lag-vault-eu \
  --query '{Vault:BackupVaultName,Type:VaultType,Locked:Locked,LockDate:LockDate,MinDays:MinRetentionDays,MaxDays:MaxRetentionDays}'
```

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAccountClosureAndVaultTampering",
      "Effect": "Deny",
      "Action": [
        "account:CloseAccount",
        "organizations:LeaveOrganization",
        "backup:DeleteBackupVault",
        "backup:DeleteRecoveryPoint",
        "backup:PutBackupVaultLockConfiguration",
        "backup:DeleteBackupVaultLockConfiguration",
        "s3:BypassGovernanceRetention"
      ],
      "Resource": "*"
    }
  ]
}
```

### 1.3 留存窗口算术：驻留时间分布与容量边际成本（`calc/23.py model1`）

合规留存天数 $`T_{\text{retain}}`$ 若短于攻击者潜伏时长 $`T_{\text{dwell}}`$ 加事发研判确认窗口 $`T_{\text{triage}}`$，保险库最早一份快照也会带上后门。安全下界为：

$$T_{\text{retain}} > T_{\text{dwell}} + T_{\text{triage}} + T_{\text{margin}}$$

Mandiant 两份年度一线响应报告给出了真实潜伏分布：M-Trends 2025（2024 年数据）全局中位潜伏 `11 d`，其中攻击者通告（多为勒索信）`5 d`、内部自查 `10 d`、外部实体通告 `26 d` [[6]](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2025)；M-Trends 2026（2025 年超 `500,000 h` 调查）全局中位升至 `14 d`，勒索类 `9 d`（内部 `12 d`、外部 `8 d`、攻击者通告 `5 d`），间谍类高达 `122 d`，而初始接入移交下游勒索团伙的中位耗时已从 2022 年超 `8 h` 压缩到 `22 s` [[7]](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)。

不少团队误以为把留存从 `30 d` 延至 `180 d` 会让费用涨 `6` 倍，却忽略了增量快照下全量基线的摊薄。设活跃集 $`D_{\text{active}} = 100\text{ TB}`$，去重压缩率 `50%`（基线 $`V_{\text{base}} = 50\text{ TB}`$），日块级变更率 `2%`（净增 $`r_{\text{net}} = 1.0\text{ TB/d}`$），存储单价 `23 USD/TB-月`，研判窗 $`T_{\text{triage}} = 7\text{ d}`$：

$$V(T_{\text{retain}}) = V_{\text{base}} + r_{\text{net}} \cdot T_{\text{retain}}, \qquad T_{\text{dwell,max}} = \max\!\left(0,\; T_{\text{retain}} - T_{\text{triage}}\right)$$

运行 `calc/23.py`（`model1_worm_retention_dwell_survival`）得五档对照：

![留存延至 180 天容积仅增 2.88 倍可覆盖长潜伏](assets/23-cyber-resilience-clean-room-compliance/fig-03.svg)

| 留存周期 | 保险库容积（TB） | 相对 `30 d` 倍率 | 月度存储费（USD） | 最大可覆盖潜伏 | 对抗覆盖评估 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `7 d` | `57.0` | `0.71x` | `1,311.0` | `0 d` | 危险：低于 `9 d` 勒索中位线 |
| `14 d` | `64.0` | `0.80x` | `1,472.0` | `7 d` | 危险：低于 `9 d` 勒索中位线 |
| `30 d` | `80.0` | `1.00x` | `1,840.0` | `23 d` | 常规线：外部通告 `26 d` 仍击穿 |
| `90 d` | `140.0` | `1.75x` | `3,220.0` | `83 d` | 强韧线：覆盖绝大多数勒索，长潜伏仍紧 |
| `180 d` | `230.0` | `2.88x` | `5,290.0` | `173 d` | 核心推荐：覆盖 `90 d` 实战与 `122 d` 间谍中位 |

留存翻 `6` 倍仅增 `2.88` 倍容积（月增 `3,450 USD`）。生产应分级留存：高变更日志层 `30 d`，核心交易库与 Tier-0 身份目录一律锁死 `180 d` 合规 WORM。

---

## 第 2 章 · 密钥与身份层防自毁：KMS 防删除与 Tier-0 控制面重建

若不可变保险库里的快照由生产账号同一把 KMS 主密钥（CMK）加密，攻击者无需攻破 WORM——只要在 KMS 控制面排期删密钥或抹毁 AD/IdP 域控，整库快照就会退化为无法解封的乱码。

### 2.1 对抗性 KMS 删除竞速：7–30 天等待期与跨账号双信封

[`SEC-05`](./05-kms-hsm-envelope.md) 拆解了常态信封加密；在对抗视角下，威胁转向合法 API 触发自毁。AWS KMS 销毁客户托管密钥调用 `ScheduleKeyDeletion`，默认等待 `30 d`，调用方可通过 `PendingWindowInDays` 压短至 `7–30 d` [[13]](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html) [[14]](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)。进入 `PendingDeletion` 后加解密立即报错，期满前可 `CancelKeyDeletion` 挽回，期满后硬件永久擦零且无法靠重新导入相同材料恢复对称密文 [[13]](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)。若使用外部导入密钥（BYOK），`DeleteImportedKeyMaterial` 甚至无 `7 d` 等待期即刻清零，故核心备份严禁依赖无离线多份托管的裸 BYOK。

封堵密钥自毁靠四道护栏：

![30 天密钥等待期叠带外审批阻断勒索自毁密文](assets/23-cyber-resilience-clean-room-compliance/fig-04.svg)

1. **SCP 硬锁 `30 d` 等待期并封堵裸 BYOK 清空**：利用条件键 `kms:ScheduleKeyDeletionPendingWindowInDays` 在组织根层拒绝任何低于 `30 d` 的删除排期 [[14]](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)，剥离常规角色的删除与禁用权限。
2. **独立安全账号 CloudTrail 实时告警与 `6 h` 带外撤销**：组织只读日志流直送独立审计账号；捕获 `ScheduleKeyDeletion`、`DisableKey` 或 `PutKeyPolicy` 即绕过可能失陷的企业邮箱，经带外短信/语音通知恢复组织破窗角色在 `6 h` 内冻结失陷主体并撤销排期。
3. **跨账号独立恢复 CMK 双信封封装**：恢复点进入逻辑气隙保险库时由独立恢复账号 CMK（或服务托管密钥）重包数据密钥信封 [[10]](https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html)，即使生产 CMK 全灭，备份仍可独立解封。
4. **线下根信任 Shamir `3-of-5` 分片**：自建 HSM 或离线根 CA 按 [`SEC-05`](./05-kms-hsm-envelope.md) 执行智能卡异地门限托管。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceMaxKmsDeletionWindow30Days",
      "Effect": "Deny",
      "Action": "kms:ScheduleKeyDeletion",
      "Resource": "*",
      "Condition": {
        "NumericLessThan": { "kms:ScheduleKeyDeletionPendingWindowInDays": "30" }
      }
    },
    {
      "Sid": "BlockImmediateByokMaterialWipe",
      "Effect": "Deny",
      "Action": ["kms:DeleteImportedKeyMaterial", "kms:RevokeGrant"],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": { "aws:PrincipalArn": "arn:aws:iam::222233334444:role/BreakGlassQuorumAdmin" }
      }
    }
  ]
}
```

用 `calc/23.py`（`model2_kms_deletion_and_tier0_rebuild`）核算响应成熟度与等待期的存亡余量：

| 告警与带外撤销成熟度 | 响应耗时 $`T_{\text{cancel}}`$ | `7 d` 余量 | `14 d` 余量 | `30 d` 余量 | 裁决 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| 无专用告警，靠月度巡检 | `15.00 d` | `-8.00 d`（永久销毁） | `-1.00 d`（永久销毁） | `+15.00 d`（存活） | 靠 `30 d` SCP 勉强兜底 |
| 值班告警 + 跨周末人工升级 | `2.00 d` | `+5.00 d`（存活） | `+12.00 d`（存活） | `+28.00 d`（存活） | 长假仍存击穿 `7 d` 风险 |
| 隔离 CloudTrail + 带外破窗 | `0.25 d`（`6 h`） | `+6.75 d`（存活） | `+13.75 d`（存活） | `+29.75 d`（存活） | 推荐：余量达响应耗时 `119` 倍 |

### 2.2 Tier-0 身份控制面与五阶段冷启动重建序

微软企业访问模型（Enterprise Access Model）[[16]](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model) 将 Tier-0 界定为掌控全局信任边界的资产：AD 域控、企业 IdP（Entra ID/Okta）、内部 PKI 根与中间 CA、权威内部 DNS、特权访问工作站（PAW）以及备份控制面。全网清零重建时最常见的惨剧是倒序抢修引发循环死锁——先拉数据库却连不上 KMS，修 KMS 又缺 OIDC/PKI 证书，拉 AD 又发现虚拟化宿主机把本地管理员绑在了已瘫痪的 AD 上。

参照微软《Active Directory Forest Recovery Guide》[[15]](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-guide)，重建须严守 Stage 0 → Stage 4 自底向上拓扑序：

![Tier-0 按序重建将冷启动压至 16.5 小时避免死锁](assets/23-cyber-resilience-clean-room-compliance/fig-05.svg)

1. **Stage 0（带外破窗与 IRE 引导，串行 `2.0 h` / 热备 `1.0 h`）**：用离线 FIDO2 破窗账号登录恢复组织，经 MPA 解锁保险库，运行预审 IaC 拉起无公网 IRE 与本地认证宿主机。
2. **Stage 1（Tier-0 身份/AD/PKI/DNS 权威恢复，串行 `6.0 h` / 热备 `5.0 h`）**：恢复首台根域控与 AD 集成 DNS，执行非权威 AD DS 还原、权威 SYSVOL 同步、旧域控元数据清理与五项 FSMO 角色夺取，并连续两次重置 `krbtgt` 密码以彻底作废黄金票据 [[15]](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-guide)；同步重签内部中间 CA 作废全部旧证书（见 [`SEC-03`](./03-pki-ca-revocation.md)）。
3. **Stage 2（基础控制面，串行 `4.0 h` / 热备 `2.5 h`）**：核验独立 KMS、部署全新 K8s 控制面（见 [`SEC-14`](./14-k8s-controlplane-security.md)）、Vault（见 [`SEC-09`](./09-secrets-vault-ha.md)）与 SLSA Build L3 一次性洁净 CI（见 [`SEC-16`](./16-supply-chain-slsa-sigstore.md)），禁复用旧常驻 Runner。
4. **Stage 3（Tier-1 状态数据层，串行 `8.0 h` / 热备 `6.0 h`）**：挂载经洁净室放行的干净快照，回放已校验 WAL/Binlog，执行第 4 章抑制列表过滤。
5. **Stage 4（Tier-2 应用重建与切流，串行 `3.0 h` / 热备 `2.0 h`）**：从已审计源码 Commit 重编无状态应用，端到端冒烟通过后切流 DNS 与 WAF。

按 `calc/23.py`（`model2`）核算：有序串行总耗时 `23.0 h`；预置热备 IaC 与流水重叠压至 `16.5 h`（降幅 `28.3%`）；无手册摸黑抢修触发循环依赖返工 `3` 倍即达 `69.0 h`。

---

## 第 3 章 · 洁净室恢复（IRE）与防二次感染：二分法寻干净快照、遥测门禁与 RTO 算术

拿到不可变快照只保住了数据未灭绝，绝不意味着可拿最新快照（`T - 1 d`）直接回滚生产。若攻击者潜伏两周，最新快照里完整留存着 WebShell、恶意 `systemd` 服务与后门域管，仓促回滚常在 `48 h` 内遭二次加密。

### 3.1 隔离恢复环境（IRE）的四条隔离红线

依 NIST SP 800-184 事件恢复指南 [[3]](https://csrc.nist.gov/pubs/sp/800/184/final)，任何备份重返生产前须先进入 IaC 预置的隔离恢复环境（IRE）完成定界与验收：

![洁净室隔离二分法与 48 小时遥测门禁杜绝二次感染](assets/23-cyber-resilience-clean-room-compliance/fig-06.svg)

1. **零生产路由与零公网出口**：IRE 独立部署在恢复组织账号内，无生产 VPC Peering/TGW，默认出站全拒，仅经 PrivateLink 访问必要控制面 API 与离线威胁规则库，锁死潜伏木马外联与横向探测。
2. **只读保险库挂载与按需即毁工位**：经 MPA + RAM 获得只读恢复访问权 [[10]](https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html) [[11]](https://docs.aws.amazon.com/mpa/latest/userguide/)；任一探测快照命中恶意载荷后，立即销毁该临时子网与克隆卷，防止跨轮污染。
3. **带外干净扫描工具链**：EDR、YARA 规则、基线 SBOM 哈希与取证工具由离线签名源注入，绝不沿用受损生产环境里可能被篡改的安全代理。
4. **数据与可执行层强制剥离**：只从备份救业务数据，操作系统与业务二进制一律从洁净基线镜像和带 SLSA 溯源签名的制品库全新拉起（见 [`SEC-16`](./16-supply-chain-slsa-sigstore.md)）。

### 3.2 二分法与双工位三分法 RTO 算术（`calc/23.py model3`）

对 `90 d` 每日快照链 $`S_1 \dots S_{90}`$，定位最后已知干净快照（Last Known Clean Snapshot）是在单调序列上找最后一个 `Clean` 边界。潜伏 $`d`$ 天时，线性倒序扫描需测 $`d + 1`$ 份；单工位二分法固定压至 $`\lceil \log_2(N + 1) \rceil`$ 轮；双工位三分法每轮并行评测 $`1/3`$ 与 $`2/3`$ 分位点，最坏压至 $`\lceil \log_3(N + 1) \rceil`$ 轮：

$$K_{\text{linear}}(d) = d + 1, \qquad K_{\text{bin}}(N) = \lceil \log_2(N + 1) \rceil, \qquad K_{\text{tern}}(N) = \lceil \log_3(N + 1) \rceil$$

设单轮薄克隆挂载 $`T_{\text{mount}} = 0.5\text{ h}`$，待扫系统与近端增量 $`V_{\text{scan}} = 3,600\text{ GB}`$ 以 8 节点聚合吞吐 $`B_{\text{scan}} = 0.5\text{ GB/s}`$ 扫描耗时 $`2.0\text{ h}`$（单轮 $`T_{\text{probe}} = 2.5\text{ h}`$）；锁定干净点后，全量核心库 $`D_{\text{full}} = 36\text{ TB}`$ 以 $`B_{\text{restore}} = 2.0\text{ GB/s}`$ 还原耗时 $`5.0\text{ h}`$，叠加 $`T_{\text{bake}} = 48.0\text{ h}`$ 洁净遥测门禁：

$$T_{\text{RTO}} = K \cdot \left(T_{\text{mount}} + \frac{V_{\text{scan}}}{B_{\text{scan}}}\right) + \frac{D_{\text{full}}}{B_{\text{restore}}} + T_{\text{bake}}$$

以 `calc/23.py`（`model3_clean_room_binary_search_rto`）复算 `N = 90` 天快照链：

![90 天快照链下二分法将洁净室 RTO 锁在 70.5 h](assets/23-cyber-resilience-clean-room-compliance/fig-07.svg)

| 洁净室检索策略 | 并发工位 | 探测轮次 $`K`$ | 检索耗时（h） | 全量还原（h） | 遥测门禁（h） | 总 RTO（h / d） |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 线性倒序（潜伏 `14 d`） | `1` | `15` | `37.5` | `5.0` | `48.0` | `90.5 h`（`3.77 d`） |
| 线性倒序（潜伏 `45 d`） | `1` | `46` | `115.0` | `5.0` | `48.0` | `168.0 h`（`7.00 d`） |
| 线性倒序（潜伏 `85 d`） | `1` | `86` | `215.0` | `5.0` | `48.0` | `268.0 h`（`11.17 d`） |
| 单工位二分法（任意潜伏） | `1` | `7` | `17.5` | `5.0` | `48.0` | `70.5 h`（`2.94 d`） |
| 双工位三分法（任意潜伏） | `2` | `5` | `12.5` | `5.0` | `48.0` | `65.5 h`（`2.73 d`） |

潜伏 `45 d` 时单工位二分法比线性省 `97.5 h`，潜伏 `85 d` 时把 `11.17 d` 灾难锁死在 `2.94 d`；更进一步，用只读自动化管道日常异步扫描备份，可把事发后 `17.5 h` 检索压至近零。针对攻击者曾中途擦痕造成的非单调假阴性，判定函数须联合二进制基线哈希、特权账号/计划任务/数据库触发器差异与 YARA 规则，并在锁定候选点 $`S_k`$ 后强制复核相邻更早快照 $`S_{k-1}`$（对扫描结果加记忆化缓存，确保 $`N = 90`$ 全边界去重探查仍严格 $`\le 7`$ 轮）。

### 3.3 48–72 小时洁净遥测门禁与编排逻辑

静态扫描过关后，须在 IRE 模拟负载下持续运行 `48 h`（金融与关键基础设施取 `72 h`）动态遥测门禁，核验四项零容忍指标：DNS Sinkhole 与出口防火墙零未授权外联尝试、eBPF 进程树探针（见 [`SEC-12`](./12-ebpf-runtime-detection.md)）零异常 Shell 派生或高频重命名、IAM/AD/K8s RBAC 与基线 `100%` 一致、业务读写与交易流水对账全绿。

```python
#!/usr/bin/env python3
"""IRE clean-room binary search controller (illustrative orchestration)."""
import subprocess
from typing import Callable


def find_last_clean_snapshot(
    snapshots: list[str], is_snapshot_clean: Callable[[str], bool]
) -> str | None:
    """Locate newest clean snapshot in [0..N-1] with memoization, then cross-check k-1."""
    cache: dict[str, bool] = {}

    def probe(snap: str) -> bool:
        if snap not in cache:
            cache[snap] = is_snapshot_clean(snap)
        return cache[snap]

    lo, hi, candidate = 0, len(snapshots) - 1, -1
    while lo <= hi:
        mid = (lo + hi) // 2
        if probe(snapshots[mid]):
            candidate = mid
            lo = mid + 1
        else:
            hi = mid - 1
    if candidate == -1:
        return None
    if candidate > 0 and not probe(snapshots[candidate - 1]):
        return None
    return snapshots[candidate]


def scan_mounted_volume(mount_dir: str, yara_rules: str) -> bool:
    """Run read-only YARA scan inside IRE; return True only on zero matches."""
    proc = subprocess.run(
        ["yara", "-r", "-p", "8", yara_rules, mount_dir],
        capture_output=True, text=True, check=False,
    )
    return proc.returncode == 0 and proc.stdout.strip() == ""
```

---

## 第 4 章 · 数据主权、跨境合规与“不可变 vs 被遗忘权”的工程解法

`180 d` 合规 WORM 保险库刚一落地，隐私合规的正面冲突随即浮出水面：抗勒索要求 `180 d` 内连 Root 都不能删一字节，而欧盟 GDPR Article 17 删除权 [[18]](https://eur-lex.europa.eu/eli/reg/2016/679/oj) 要求无不当延迟地抹除请求用户的个人数据（通例 `1` 个日历月内响应 [[20]](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure/)）。

### 4.1 监管口径：EDPB 2026 CEF 报告、ICO “不可用”标准与 CNIL 审慎立场

欧盟数据保护委员会（EDPB）2026 年 2 月发布的 CEF 2025 报告汇总了 `32` 个监管机构对 `764` 家控制者的核查，将“备份删除”列为七大共性短板之一：半数机构指出控制者缺乏备份删除流程或防恢复复活机制 [[19]](https://www.edpb.europa.eu/our-work-tools/our-documents/other/coordinated-enforcement-action-implementation-right-erasure_en)。综合三方口径须守住三条底线：

1. **备份按固定周期老化须置入“不可用（Beyond Use）”状态**：英国 ICO 指引允许不可变备份按固定日程覆盖淘汰，前提是不用于任何业务决策、不向第三方提供、严加访问隔离与加密，并向个人清晰告知备份保留周期 [[20]](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure/)。
2. **禁止灾备恢复把已删主体复活**：法国 CNIL《GDPR 开发者指南》[[21]](https://github.com/LINCnil/GDPR-Developer-Guide) 与 EDPB 报告 [[19]](https://www.edpb.europa.eu/our-work-tools/our-documents/other/coordinated-enforcement-action-implementation-right-erasure_en) 明确要求：在不能直接改写备份时，须配独立抑制列表，重载历史备份时自动重放删除。
3. **简单掩码不等于擦除，加密擦除须符合 Purge 级标准**：EDPB 否定基础脱敏替代删除 [[19]](https://www.edpb.europa.eu/our-work-tools/our-documents/other/coordinated-enforcement-action-implementation-right-erasure_en)；NIST SP 800-88 Rev. 2（2025 年 9 月）将加密擦除（Cryptographic Erase）定为 Purge 级清除，要求数据从未明文落盘备份、采用 `>= 128-bit` 安全强度算法（如 AES-256-GCM）、主体级密钥严格隔离，并按 ISO/IEC 19790 彻底擦零密钥及其全部副本且留存审计证据 [[4]](https://csrc.nist.gov/pubs/sp/800/88/r2/final)。

### 4.2 按主体加密擦除的密钥表膨胀与 KMS 吞吐算术（`calc/23.py model4`）

按主体加密擦除（Crypto-Shredding）为每个用户 $`u`$ 分配独立 `256-bit` 随机 $`\text{DEK}_u`$，PII 字段在入库前本地 AES-256-GCM 加密，而经区域 KMS 包装后的 `EncryptedDEK_u` 单独存入可变（非 WORM）的主体密钥表。如此流向 `180 d` WORM 保险库的全部快照与 WAL 天然仅含密文；收到删除请求时物理删掉 `EncryptedDEK_u` 并清空缓存，全部 `180` 份不可变历史备份中的该用户密文瞬间不可解。

设主体总数 $`N_{\text{subj}} = 10,000,000`$，单条包装密钥记录 `256 B`，业务读 $`R_{\text{read}} = 50,000\text{ QPS}`$，日均删除 `1,000` 次（$`0.0116\text{ req/s}`$）：

$$S_{\text{keydb}} = N_{\text{subj}} \times 256\text{ B}, \qquad Q_{\text{kms}} = R_{\text{read}} \times (1 - h_{\text{cache}})$$

运行 `calc/23.py`（`model4_crypto_shredding_keytable_overhead`）对比五种方案：

![按主体加密擦除叠密钥代理压 KMS 至 100 QPS](assets/23-cyber-resilience-clean-room-compliance/fig-08.svg)

| 密钥粒度与缓存架构 | 密钥总数 | 密钥表体积 | 命中率 | KMS 回源 QPS | `1 亿` 主体表体积 | WORM 擦除结论 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| 全局单把表级 DEK | `1` | `0.0003 MB` | `100.0%` | `0.0` | `0.00 GB` | 无法按人擦除，依赖抑制列表 |
| 分桶队列 DEK（千人一桶） | `10,000` | `2.56 MB` | `99.9%` | `50.0` | `0.03 GB` | 删单人连坐 `999` 正常主体 |
| 按主体 DEK（无缓存直调） | `10,000,000` | `2,560 MB` | `0.0%` | `50,000.0` | `25.60 GB` | 秒级擦除，但击穿区域 KMS |
| 按主体 DEK + Pod LRU | `10,000,000` | `2,560 MB` | `95.0%` | `2,500.0` | `25.60 GB` | 秒级擦除，需专用 KMS 配额池 |
| 按主体 DEK + 密钥代理 | `10,000,000` | `2,560 MB` | `99.8%` | `100.0` | `25.60 GB` | 推荐：`2.56 GB` 表压低 `500` 倍 |

即使扩至 `1 亿` 用户，包装密钥表也仅 `25.6 GB`，可全量常驻一对高可用密钥代理（Key Broker）节点。工程落地须补三项细节：第一，删除事务提交后经可靠总线主动广播 `EVICT(subject_id)` 清空全部代理内存，缓存页开 `mlock` 防 Swap 并禁 Core Dump；第二，主体密钥表绝不可随业务库一起进入 `180 d` 合规 WORM 快照（否则等于把钥匙锁进了同一座保险库），密钥表灾备恢复时须先过抑制列表阻断已删密钥回灌；第三，外键与倒排索引等明文元数据须交由抑制列表收尾。

### 4.3 抑制列表防复活算术与多司法辖区主权隔离（`calc/23.py model5`）

抑制列表（Suppression List）是独立于业务库的单向只增合规索引，绝不存明文 PII，仅存加盐不可逆摘要 `HMAC-SHA256(K_pepper, canonical_subject_id)`（`32 B`）加时间戳（`8 B`）、辖区码（`8 B`）与审计哈希（`16 B`），单条精确 `64 B`。恢复重放时加载进内存按 `200,000 rec/s` 过滤，经 `calc/23.py`（`model5_suppression_list_and_residency_overhead`）复算：

| 平台删除规模（日请求 × 留存窗） | 活跃墓碑数 | 抑制列表体积（MB） | 恢复过滤耗时（s / min） | 占 `5.0 h` 还原比例 |
| :--- | :---: | :---: | :---: | :---: |
| 中型：`1,000/d × 180 d` | `180,000` | `11.52` | `0.90 s`（`0.02 min`） | `0.005%` |
| 大型：`10,000/d × 365 d` | `3,650,000` | `233.60` | `18.25 s`（`0.30 min`） | `0.101%` |
| 超大型：`100,000/d × 365 d` | `36,500,000` | `2,336.00` | `182.50 s`（`3.04 min`） | `1.014%` |

即便超大型平台全年 `3,650 万` 条墓碑，也仅占 `2.34 GB`、恢复过滤仅多花 `3.04 min`，与 GDPR Article 83(5) 最高全球年营业额 `4%` 罚单相比几乎零成本 [[18]](https://eur-lex.europa.eu/eli/reg/2016/679/oj)。

另一条极易被忽视的红线是数据主权与跨境数据驻留在容灾和日志中的隐性越境。欧盟法院 2020 年 7 月 `Schrems II`（Case C-311/18）判决撤销欧美隐私盾，要求跨境转移欧盟个人数据须具等效保护与补充措施 [[22]](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62018CJ0311)。哪怕业务主库留在法兰克福，跨大洲复制到美国统一保险库、把含 PII 堆栈日志集中拉往北美 SIEM、或把欧盟快照拉去北美 IRE 取证，都会直接踩线。

![区域主权保险库与抑制列表阻断复活及跨境泄露](assets/23-cyber-resilience-clean-room-compliance/fig-09.svg)

硬解法是按司法辖区划分自治主权单元：以欧、美、亚太三区各 `50 TB`（合计 `150 TB`）为例，每区只做辖区内双区域 WORM 复制（法兰克福 → 都柏林、弗吉尼亚 → 俄勒冈、新加坡 → 东京），配本地独占 KMS、本地日志落盘与本地 IRE，跨区只汇纯指标。按 `calc/23.py`（`model5`）核算，三套独立主权控制面合计占 `18.0%` 控制面开销，相对单套全球统一方案（`6.0%`）仅净增 `+12.0%`（即每新增一区 `+6.0%`），即可换取跨辖区 PII 流出 `0 B`，并用区域 SCP 硬锁复制目标：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceEuRegionForBackupCopyAndKmsCreation",
      "Effect": "Deny",
      "Action": ["backup:CopyIntoBackupVault", "kms:CreateKey"],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": { "aws:RequestedRegion": ["eu-central-1", "eu-west-1"] }
      }
    },
    {
      "Sid": "EnforceEuReplicaRegionForKmsReplication",
      "Effect": "Deny",
      "Action": "kms:ReplicateKey",
      "Resource": "*",
      "Condition": {
        "StringNotEquals": { "kms:ReplicaRegion": ["eu-central-1", "eu-west-1"] }
      }
    },
    {
      "Sid": "RestrictS3ReplicationConfigToGovernanceRole",
      "Effect": "Deny",
      "Action": "s3:PutReplicationConfiguration",
      "Resource": "*",
      "Condition": {
        "StringNotEquals": { "aws:PrincipalArn": "arn:aws:iam::222233334444:role/DataResidencyGovernanceAdmin" }
      }
    }
  ]
}
```

---

## 第 5 章 · 公开一手案例复盘与端到端示意推演

以下四起公开事件分别击穿了同步复制、长潜伏域控、帮助台身份防线与单云控制面故障域，最后附端到端示意推演串联全章五个模型。

### 5.1 【公开事故·媒体报道】Maersk 2017 NotPetya：150 台同步域控全灭与加纳断电“意外气隙”

2017 年 6 月 27 日，航运巨头 A.P. Moller–Maersk 遭破坏性 wiper NotPetya 攻击。据 Andy Greenberg 于 2018 年 8 月发表在《WIRED》的调查报道 [[23]](https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/)，攻击经乌克兰税务软件 M.E.Doc 投毒更新潜入，借 EternalBlue 与 Mimikatz 在扁平全球网络里迅速横扫全部已打补丁主机。Maersk 全球约 `150` 台域控原设计为实时互备同步，面对破坏性擦除反而同步毁灭，且当时无任何离线 AD 备份；最终仅加纳（Ghana）办公室一台因当地停电离线的域控幸存，工程师拆下硬盘经尼日利亚机场接力飞运至英国伦敦希思罗机场才保住重建火种 [[23]](https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/)。Maersk 被迫重建约 `4,000` 台服务器与 `45,000` 台 PC，核心设施重建耗时 `10 d`（部分软件历时近两月），董事长估算财务损失 `2.5–3.0 亿美元` [[23]](https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/)。教训直截了当：多主实时复制绝不是离线防破坏备份。

### 5.2 【公开事故】Norsk Hydro 2019 LockerGoga：拒付赎金、IT/OT 隔离与从零洁净重建

2019 年 3 月 19 日凌晨，铝业与能源制造商 Norsk Hydro 遭全球范围 LockerGoga 勒索攻击。据 Norsk Hydro 官方事故摘要 [[24]](https://www.hydro.com/en/global/media/on-the-agenda/cyber-attack/) 与挪威国家安全局（NSM）等公开通报，攻击者在约三个月前借伪造邮件附件潜入，夺取 AD 管理权后借企业自身域控推送加密程序。Norsk Hydro 公开拒绝支付赎金，第一时间联合 Kripos、NSM 与外部应急团队透明通报；尽管型材挤压业务受损最重，但冶炼、轧制与能源板块果断隔离工厂控制系统与受损 IT 网络，靠手工流程维持接近正常生产；团队 `24×7` 逐台核查清洗并从备份重建全球服务器与 PC，随后重组安全团队，官方估算总财务成本约 `8 亿挪威克朗`（`800 MNOK`）[[24]](https://www.hydro.com/en/global/media/on-the-agenda/cyber-attack/)。三个月级潜伏直接印证第 1.3 节结论：核心资产 WORM 留存不能止步于 `30 d`，须拉升至 `180 d`。

### 5.3 【公开事故·媒体报道】MGM Resorts 2023 网络攻击：主动关停止血与 1 亿美元损失

2023 年 9 月，MGM Resorts International 遭网络入侵。据其 2023 年 10 月 5 日向 SEC 提交的 Form 8-K [[25]](https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm)，MGM 于 9 月 12 日发布公开声明披露遭遇网络安全事件并主动关停部分美国系统，虽造成预订、房卡与现场设施中断（9 月入住率从去年同期 `93%` 降至 `88%`），但成功阻止犯罪行为人窃取客户银行账户与支付卡信息；攻击者窃得部分 2019 年 3 月前交易客户的姓名、联系方式、驾照号及少数人的社保号与护照号。MGM 披露事件对 2023 Q3 调整后物业 EBITDAR 造成约 `1 亿美元`负面影响，另产生不足 `1,000 万美元`一次性顾问费 [[25]](https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm)。（Form 8-K 原文仅称“犯罪行为人”与“网络安全事件”，未点名具体攻击路径；Mandiant M-Trends 2026 则指出针对帮助台语音钓鱼 Vishing 绕过 MFA 已升为 2025 年全球第二大初始向量 `11%` 与云端头号向量 `23%` [[7]](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)。）恢复组织与审批账号必须彻底剥离常规帮助台重置流程。

### 5.4 【厂商公告】UniSuper 2024 Google Cloud 私有云误删：同控制面双地域失效与跨商备份救回

2024 年 5 月，服务超 `620,000` 名会员的澳大利亚养老基金 UniSuper 发生约两周中断。据 5 月 8 日 UniSuper 与 Google Cloud CEO 联合声明 [[26]](https://www.unisuper.com.au/about-us/media-centre/2024/a-joint-statement-from-unisuper-and-google-cloud) 与 5 月 24 日 Google Cloud GCVE 事故说明 [[27]](https://cloud.google.com/blog/products/infrastructure/details-of-google-cloud-gcve-incident)：2023 年初运维人员通过内部工具部署一套 GCVE 私有云时留空了一项参数，触发了此前未知的默认 `1 年` 固定期限与到期无预警自动删除。尽管 UniSuper 在两个地理区域建有冗余复制，但私有云订阅级删除仍同时抹毁两地数百台虚机与应用 [[26]](https://www.unisuper.com.au/about-us/media-centre/2024/a-joint-statement-from-unisuper-and-google-cloud)；最终凭借未受影响的同区 GCS 备份 [[27]](https://cloud.google.com/blog/products/infrastructure/details-of-google-cloud-gcve-incident) 以及事先保存在另一家独立服务商处的备份完成恢复 [[26]](https://www.unisuper.com.au/about-us/media-centre/2024/a-joint-statement-from-unisuper-and-google-cloud)。这证明：挂在同一控制面与订阅下的双地域多活在控制面删除面前仍属单个故障域，黄金备份须跨账号、跨组织乃至跨供应商隔离。

### 5.5 【示意】综合推演：千万级主体平台遭 45 天潜伏勒索的洁净室与合规恢复

以一家在欧/美/亚太三地运营、`1,000 万` 活跃主体的虚构 SaaS 平台为例，串联 `calc/23.py` 全部五个模型复盘其遭遇 `45 d` 潜伏勒索后的全链路恢复：

1. **留存设防（`model1`）**：`100 TB` 核心集（基线 `50 TB` + 日净增 `1 TB/d`）开 `180 d` 逻辑气隙 WORM（总容积 `230 TB`，月费 `5,290 USD`），扣 `7 d` 研判窗可覆 `173 d` 潜伏，`T - 46 d` 及更早洁净快照全数保全。
2. **密钥拦截与 Tier-0 重建（`model2`）**：攻击者试将生产 CMK 设 `7 d` 删除被 SCP 拦截，改提 `30 d` 排期即触发独立安全账号带外告警，破窗团队 `6 h` 内撤销（余量 `+29.75 d`）；随后热备 IaC 流水重叠执行 Stage 0→4，耗时 `16.5 h` 重建身份、K8s 与 CI 控制面（较无序返工 `69.0 h` 省 `52.5 h`）。
3. **洁净室寻干净点（`model3`）**：针对 `90 d` 快照链，相比线性扫 `46` 轮耗时 `115.0 h`（总 RTO `168.0 h`），单工位二分法仅 `7` 轮 `17.5 h`（双工位三分法 `5` 轮 `12.5 h`）即锁定 `T - 46 d` 并加测 `T - 47 d` 复核；加 `36 TB` 还原 `5.0 h` 与 `48.0 h` 遥测门禁，单工位总 RTO `70.5 h`（双工位 `65.5 h`）。
4. **合规擦除与防复活（`model4` & `model5`）**：千万主体独立 DEK 表 `2.56 GB` 配 `99.8%` 密钥代理，平时 KMS 回源仅 `100 QPS`。恢复欧盟区 `50 TB` 时，近 `46 d` 内已销毁 DEK 的约 `46,000` 名主体密文天然失效；加载欧盟 `180 d` 抑制列表（`180,000` 条 `64 B` 墓碑，`11.52 MB`）仅耗 `0.90 s` 清光残余索引，全过程留守法兰克福与都柏林，跨辖区 PII 流出 `0 B`。

```bash
python3 calc/23.py --selftest
python3 calc/23.py --json | jq '{
  m1_180d: .model1_worm_retention_dwell_survival[4],
  m2_tier0: .model2_kms_deletion_and_tier0_rebuild.tier0_rebuild_modes,
  m3_bin: .model3_clean_room_binary_search_rto[3],
  m4_broker: .model4_crypto_shredding_keytable_overhead[4],
  m5_supp: .model5_suppression_list_and_residency_overhead.suppression_list[0]
}'
```

---

## 第 6 章 · Runbook：破坏性攻击与合规韧性 12 项验收清单

- [ ] **不可变保险库 Compliance 模式硬校验（每月巡检）**：核查全部核心对象归档桶与云备份保险库 `100%` 启用 Compliance 模式（禁仅开 Governance）、Vault Lock `Locked = true` 且 `LockDate` 早于当前 UTC 时间（已过 `72 h` 冷静期）；执行 ``aws backup list-backup-vaults --query 'BackupVaultList[?Locked==`false` || !LockDate].BackupVaultName'`` 确认返回空列表，并对已锁库逐一验证 `LockDate` 早于当前 UTC。
- [ ] **逻辑气隙与防注销账号 SCP 门禁（每季度审计）**：核验 Tier-0/1 黄金备份落地于服务托管逻辑气隙保险库或独立恢复组织，顶层 SCP 拒绝 `account:CloseAccount`、`backup:DeleteRecoveryPoint`、`backup:DeleteBackupVaultLockConfiguration` 与 `s3:BypassGovernanceRetention`，保险库账号对生产 AD/IdP 信任关系数为 `0`。
- [ ] **多方审批（MPA / MUA）端到端实测（每半年演练）**：确认 AWS MPA 审批池（`M >= 2`）或 Azure Resource Guard 位于独立恢复组织/独立 Entra 租户且备份管理员仅持 `Reader`；发起一次受保护保险库共享或策略变更，验证单人无法通过且须多人带外审批放行。
- [ ] **WORM 留存窗口与驻留时间复算（每半年评审）**：运行 `python3 calc/23.py` 按最新容量与日变更率核算，确认核心交易与 Tier-0 目录 `MinRetentionDays >= 90`（高敏与长潜伏目标 `>= 180 d`），且严格高于 `T_dwell + T_triage + 14 d`。
- [ ] **KMS `30 d` 删除等待期与带外撤销演练（每季度验证）**：确认组织 SCP 强制 `kms:ScheduleKeyDeletionPendingWindowInDays >= 30` 并封堵未授权 `DeleteImportedKeyMaterial`；在演练账号对专用 CMK 调用 `ScheduleKeyDeletion`，核验独立安全账号 `5 min` 内告警并在 `6 h` 内完成 `CancelKeyDeletion`。
- [ ] **跨账号独立恢复 CMK 与离线根托管核验（每半年盘点）**：核查保险库加密密钥与生产账号完全解耦；对自建 HSM 或离线根 CA，盘点 Shamir `3-of-5` 智能卡物理清点登记表与异地封存状态，并在隔离实验室实测门限解封。
- [ ] **Tier-0 零循环依赖与 AD 森林冷启动演练（每年全量实操）**：核查宿主机、KMS/Vault 与备份破窗认证脱离生产 AD/SSO；在隔离实验室按 `Stage 0 → Stage 4` 实操一次 AD 权威恢复、FSMO 夺取与双次 `krbtgt` 重置，实测总耗时 `<= 23.0 h`（热备 IaC 目标 `<= 16.5 h`）。
- [ ] **洁净室（IRE）网络零直连与 IaC 拉起验收（每季度演练）**：扫描确认 IRE 账号公网路由（`0.0.0.0/0 -> igw-*`）为 `0`、生产 VPC Peering/TGW 附件为 `0`，仅保留 PrivateLink；实测从零跑 Terraform 模板 `<= 1.0 h` 拉起探测工位。
- [ ] **洁净室二分法扫描与 `48 h` 遥测门禁演练（每半年抽测）**：在 IRE 抽测历史快照挂载、`yara -r` 扫描与 SBOM 哈希比对，验证单轮探查 `<= 2.5 h`、二分法总 RTO `<= 70.5 h`；同步验证 DNS Sinkhole 与 eBPF 探针可即时捕获模拟异常外联与加密行为。
- [ ] **按主体加密擦除密钥隔离与缓存主动失效验收（每季度实测）**：确认主体 `EncryptedDEK` 表未随业务库写入 `180 d` 合规 WORM 快照，密钥代理命中率 `>= 99.5%`；抽测一名测试主体删除，验证事务提交 `< 5 s` 内全网代理缓存清空且旧 WORM 快照解密失败。
- [ ] **抑制列表防复活全链路校验（每季度恢复测试）**：确认抑制列表仅存加盐 `HMAC-SHA256` 摘要（明文 PII 字段数为 `0`）；在 IRE 挂载 `30 d` 前快照并完整重放，核验近 `30 d` 新增测试删除主体 `100%` 被剔除、恢复后复活数为 `0`。
- [ ] **数据主权区域 SCP 锁死与日志零越境审计（每季度巡检）**：核验各司法辖区顶层 SCP 用 `aws:RequestedRegion` 将 `backup:CopyIntoBackupVault` 与 `kms:CreateKey` 锁在辖区内白名单区域，用 `kms:ReplicaRegion` 约束 `kms:ReplicateKey` 目标区域，并将 `s3:PutReplicationConfiguration` 仅豁免给主权治理角色；抽查跨区可观测与 SIEM 管道，确认跨辖区 PII 流出字节数为 `0 B`。

---

## 延伸阅读

- 关于 FIPS 140-3 Level 3 HSM 擦零边界、三级信封加密与 DEK 缓存限流算术，回看 [`SEC-05｜硬件安全模块与信封加密`](./05-kms-hsm-envelope.md)。
- 身份令牌风控、防社工 MFA 与云上 SCP 权限边界，参阅 [`SEC-06｜认证协议与令牌风控`](./06-authn-oidc-token.md) 与 [`SEC-08｜IAM 与云上权限边界`](./08-iam-rbac-policy.md)。
- Stage 2 需拉起的 Vault 高可用集群、K8s 控制面安全加固与洁净室 eBPF 运行时检测，见 [`SEC-09｜动态机密与密钥库高可用`](./09-secrets-vault-ha.md)、[`SEC-12｜eBPF 运行时入侵检测与阻断`](./12-ebpf-runtime-detection.md) 与 [`SEC-14｜Kubernetes 控制面安全与多租户隔离`](./14-k8s-controlplane-security.md)。
- 洁净室全新编译与验签流水线衔接 [`SEC-16｜软件供应链安全`](./16-supply-chain-slsa-sigstore.md)；非恶意误删 PITR 见《SRE-Data》`DATA-05`，平台变更护栏见《SRE-Platform》`PLT-20`。

## 参考文献

[1] NIST. *NIST IR 8374 Rev. 1: Ransomware Risk Management — A Cybersecurity Framework 2.0 Community Profile* (2026-06) [https://csrc.nist.gov/pubs/ir/8374/r1/final](https://csrc.nist.gov/pubs/ir/8374/r1/final)
[2] NIST. *NIST SP 800-209: Security Guidelines for Storage Infrastructure* (2020-10) [https://csrc.nist.gov/pubs/sp/800/209/final](https://csrc.nist.gov/pubs/sp/800/209/final)
[3] NIST. *NIST SP 800-184: Guide for Cybersecurity Event Recovery* (2016-12) [https://csrc.nist.gov/pubs/sp/800/184/final](https://csrc.nist.gov/pubs/sp/800/184/final)
[4] NIST. *NIST SP 800-88 Rev. 2: Guidelines for Media Sanitization* (2025-09) [https://csrc.nist.gov/pubs/sp/800/88/r2/final](https://csrc.nist.gov/pubs/sp/800/88/r2/final)
[5] CISA, MS-ISAC, NSA, & FBI. *#StopRansomware Guide (v3.0)* (2023-10) [https://www.cisa.gov/stopransomware/ransomware-guide](https://www.cisa.gov/stopransomware/ransomware-guide)
[6] Mandiant (Google Cloud Threat Intelligence). *M-Trends 2025: 16th Annual Edition* (2025-04) [https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2025](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2025)
[7] Mandiant (Google Cloud Threat Intelligence). *M-Trends 2026: Data, Insights, and Strategies From the Frontlines* (2026-03) [https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)
[8] AWS Documentation. *Locking objects with Object Lock (Amazon S3 User Guide)* (2026) [https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
[9] AWS Documentation. *AWS Backup Vault Lock (AWS Backup Developer Guide)* (2026) [https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html](https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html)
[10] AWS Documentation. *Logically air-gapped vault (AWS Backup Developer Guide)* (2026) [https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html](https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html)
[11] AWS Documentation. *AWS Organizations Multi-party approval User Guide* (2026) [https://docs.aws.amazon.com/mpa/latest/userguide/](https://docs.aws.amazon.com/mpa/latest/userguide/)
[12] Microsoft Learn. *Multi-user authorization for Azure Backup using Resource Guard* (2026) [https://learn.microsoft.com/en-us/azure/backup/multi-user-authorization](https://learn.microsoft.com/en-us/azure/backup/multi-user-authorization)
[13] AWS Documentation. *Deleting AWS KMS keys (AWS KMS Developer Guide)* (2026) [https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
[14] AWS Documentation. *ScheduleKeyDeletion API Reference (AWS KMS)* (2026) [https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)
[15] Microsoft Learn. *Active Directory Forest Recovery Guide* (2025) [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-guide](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-guide)
[16] Microsoft Learn. *Enterprise access model — Securing privileged access* (2025) [https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model)
[17] AWS Whitepapers. *Disaster Recovery of Workloads on AWS: Recovery in the Cloud* (2025) [https://docs.aws.amazon.com/whitepapers/latest/disaster-recovery-workloads-on-aws/disaster-recovery-options-in-the-cloud.html](https://docs.aws.amazon.com/whitepapers/latest/disaster-recovery-workloads-on-aws/disaster-recovery-options-in-the-cloud.html)
[18] European Union. *Regulation (EU) 2016/679 (General Data Protection Regulation, GDPR — Article 17 & Chapter V)* (2016) [https://eur-lex.europa.eu/eli/reg/2016/679/oj](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
[19] European Data Protection Board (EDPB). *Coordinated Enforcement Action: Implementation of the right to erasure by controllers (CEF 2025 Report)* (2026-02) [https://www.edpb.europa.eu/our-work-tools/our-documents/other/coordinated-enforcement-action-implementation-right-erasure_en](https://www.edpb.europa.eu/our-work-tools/our-documents/other/coordinated-enforcement-action-implementation-right-erasure_en)
[20] UK Information Commissioner's Office (ICO). *Right to erasure (UK GDPR Guidance)* (2025) [https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure/](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure/)
[21] CNIL (LINC). *GDPR Developer's Guide (Open Source Repository)* (2024) [https://github.com/LINCnil/GDPR-Developer-Guide](https://github.com/LINCnil/GDPR-Developer-Guide)
[22] Court of Justice of the European Union (CJEU). *Judgment in Case C-311/18 (Data Protection Commissioner v Facebook Ireland Ltd and Maximillian Schrems — Schrems II)* (2020-07-16) [https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62018CJ0311](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62018CJ0311)
[23] Greenberg, A. *The Untold Story of NotPetya, the Most Devastating Cyberattack in History* (WIRED, 2018-08-22) [https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/](https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/)
[24] Norsk Hydro ASA. *Cyber-attack on Hydro (Official Incident Summary)* (updated 2024-05-15) [https://www.hydro.com/en/global/media/on-the-agenda/cyber-attack/](https://www.hydro.com/en/global/media/on-the-agenda/cyber-attack/)
[25] MGM Resorts International. *Form 8-K Current Report (Items 2.02 & 7.01)* (SEC EDGAR, 2023-10-05) [https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm](https://www.sec.gov/Archives/edgar/data/789570/000119312523251667/d461062d8k.htm)
[26] UniSuper & Google Cloud. *A joint statement from UniSuper and Google Cloud* (2024-05-08，2024-05-25 更新) [https://www.unisuper.com.au/about-us/media-centre/2024/a-joint-statement-from-unisuper-and-google-cloud](https://www.unisuper.com.au/about-us/media-centre/2024/a-joint-statement-from-unisuper-and-google-cloud)
[27] Google Cloud Blog. *Details of Google Cloud GCVE incident* (2024-05-24) [https://cloud.google.com/blog/products/infrastructure/details-of-google-cloud-gcve-incident](https://cloud.google.com/blog/products/infrastructure/details-of-google-cloud-gcve-incident)

---

上一篇：[SEC-20｜AI 安全与韧性｜AI 推理网关与 Agent 执行护栏：间接提示词注入、工具最小权限、微虚机出口白名单与多租户防刷爆](./20-agent-sandbox-llm-guardrails.md) · [目录](./README.md) · 下一篇：[SEC-21｜索引｜安全与韧性 Runbook 总表与安全故障案例库](./21-security-runbook-index.md)
