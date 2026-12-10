# SEC-13｜主机与内核｜生产运维访问与不可篡改审计：SSH CA 短期证书、JIT 临时提权、会话录屏与 WORM 审计防擦除

> 🎯 **这篇文档解决什么问题**：Linux 内核凭借 Capabilities、SELinux/Seccomp 与 eBPF 锁住工作负载进程后（见 [SEC-10](./10-linux-dac-capabilities.md)～[SEC-12](./12-ebpf-runtime-detection.md)），防线最大的豁口往往来自合法的人类运维通道——散落在 `5,000` 台主机 `~/.ssh/authorized_keys` 里的孤儿公钥无人清理，`ssh -A` 代理转发让失陷跳板机反向穿透全网，常驻 `NOPASSWD: ALL` 的 `sudo` 随时可被终端木马借用，而排障时 SSO IdP 宕机又会把 SRE 锁在门外；更致命的是，攻击者夺取 `root` 后执行 `unset HISTFILE` 并清空本地日志即可让取证归零。本文拆解 OpenSSH 双向短周期 CA 证书与硬件 FIDO2 绑定、零常驻特权（ZSP）与 JIT 双人审批、Break-Glass 逃生机制、PTY 与内核 eBPF 双轨采集，以及前向安全哈希链叠加跨账号 S3 Object Lock 合规模式的 WORM 审计工程。
>
> 使用方式：淘汰静态公钥与代理转发先读「导读」与第 1–2 章；设计按需提权与 IdP 宕机逃生看第 3 章；建设防 `root` 擦除取证与核算 WORM 容量看第 4–5 章；巡检验收逐条执行第 6 章的 12 项量化 Runbook。

## 导读 · 先给结论

生产主机运维访问与审计失守，绝大多数源于长效静态凭据散落、代理套接字反向劫持、常驻特权滥用与本地日志可被 `root` 自擦除四个架构缺陷：

1. **静态 `~/.ssh/authorized_keys` 与 `ForwardAgent` 是横向渗透的常见捷径**：静态公钥无自然过期时间，人员离职或丢机后极易沦为长期后门；开启 `ssh -A` 会在跳板机挂载权限 `0600` 的 `SSH_AUTH_SOCK` 套接字，跳板机失陷后本地 `root` 在会话存续期间可随时连入代签挑战，`100%` 穿透管理员有权登录的全部后端节点（如 2019 年 Matrix.org 事故）[[3]](https://datatracker.ietf.org/doc/html/rfc4254) [[4]](https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent) [[5]](https://matrix.org/blog/2019/05/08/post-mortem-and-remediations-for-apr-11-security-incident/)。生产宜禁用 `AllowAgentForwarding`，改用端到端密文透传的 `ProxyJump`（`ssh -J`）。
2. **OpenSSH 双向 CA 短周期证书将「全网删键止血」收敛为「自然过期 + HSM 签发门禁」**：服务端配 `TrustedUserCAKeys`、客户端配 `@cert-authority` 后，主机零静态公钥落盘且消除首次盲信指纹（TOFU）的中间人劫持 [[6]](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/PROTOCOL.certkeys) [[8]](https://man.openbsd.org/sshd_config.5)。结合 OIDC WebAuthn `AAL3` 与硬件驻留密钥 `ed25519-sk`（开启 `verify-required` 要求每次连接物理触摸），签发 `4–12 h`（典型 `8 h`）短寿命用户证书，私钥不可导出且到期自动作废 [[7]](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) [[12]](https://goteleport.com/docs/reference/architecture/authentication/) [[15]](https://pages.nist.gov/800-63-4/sp800-63b.html)。
3. **零常驻特权（ZSP）需配对独立于 IdP 的 Break-Glass 离线逃生闭环**：日常生产主机保持 `0` 人类常驻特权，排障时绑定 P1 事故工单与异组双人 FIDO2 复核，按需签发 `30 min` 窄域证书并到期发 `SIGTERM` 清场 [[13]](https://doi.org/10.6028/NIST.SP.800-207) [[16]](https://docs.cloud.google.com/docs/security/beyondprod)。防 OIDC IdP 返回 `503` 自锁，须异地双保险柜封存 `2 把`离线硬件密钥，启用后 `1 s` 内旁路直推 SOC P0 告警、`24 h` 内完成轮换 [[14]](https://doi.org/10.6028/NIST.SP.800-53r5)。
4. **用户态 `HISTFILE` 零成本可绕过，防毁证靠内核采集 + 前向安全哈希链 + 跨账号 WORM 锁定**：`HISTFILE` 被 `unset` 或 `kill -9 $$` 即可规避；须以代理层 PTY 录屏（`1%–2%` CPU）配合内核 `auditd`（`auditctl -e 2` 锁死）或 eBPF `execve`/LSM 钩子（`< 1.5%` CPU）锁定全量进程树与不可变 `loginuid` [[17]](https://man7.org/linux/man-pages/man8/auditctl.8.html) [[18]](https://man7.org/linux/man-pages/man8/pam_loginuid.8.html) [[19]](https://tetragon.io/docs/use-cases/process-lifecycle/)。日志每秒演化纪元密钥后单向写入独立安全云账号 S3 Object Lock 合规模式：按 `tools/arith.py audit_storage` 复算，`50,000 ev/s`（`600 B/条`、`zstd` `5x` 压缩）持续写入仅 `6.00 MB/s`（`518.4 GB/day`），锁定 `180 d` 共 `93.31 TB`（`84.87 TiB`），生产 `root` 与云管双双沦陷亦无法删改半字节记录 [[20]](https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html) [[22]](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)。

---

## 第 1 章 · 静态公钥与共享跳板机的失陷链条

SSH 协议（RFC 4251–4254）本身的密码学通道足够坚固 [[1]](https://datatracker.ietf.org/doc/html/rfc4251) [[2]](https://datatracker.ietf.org/doc/html/rfc4252)，但把「静态非对称密钥对 + 共享跳板机（Bastion / Jumpbox）」直接搬进数千节点的生产集群时，密钥分发、主机身份核验与多跳代理转发三个环节会迅速劣化为隐蔽的持久化攻击面。

### 1.1 静态 `~/.ssh/authorized_keys` 孤儿后门与 TOFU 首次信任盲区

传统公钥认证将工程师公钥追加到目标机共享账号（如 `ubuntu` 或 `root`）的 `~/.ssh/authorized_keys` 中 [[2]](https://datatracker.ietf.org/doc/html/rfc4252)。集群突破百台并经历数轮人员变动后，这套静态机制会暴露三项顽疾：

1. **寿命无限且吊销依赖全网可达**：裸 SSH 公钥不含 `notAfter` 时间戳（对比 X.509 见 [SEC-03](./03-pki-ca-revocation.md)）。员工离职或丢机时，必须遍历全部 `5,000` 台主机逐一删键；只要当时有少数维护节点离线或漏配管理代理，该私钥即沦为永久「孤儿公钥」后门。
2. **共享系统账号抹平个体归因**：多人共用 `root` 下的 `authorized_keys` 时，派生的子进程在 `ps` 下全显示为 `uid=0(root)`；一旦本地 `/var/log/auth.log` 被攻击者轮转覆盖，连「哪把公钥登进来执行的破坏命令」都无法还原。
3. **TOFU（首次信任）培养中间人盲签**：首次连新扩容实例弹出指纹确认，弹性 IP 复用又报 `REMOTE HOST IDENTIFICATION HAS CHANGED!`。高频变更下运维普遍习惯敲 `yes` 甚至在脚本硬编码 `-o StrictHostKeyChecking=no`，将服务端验真退化为零保护。

### 1.2 `SSH_AUTH_SOCK` 代理转发劫持原理与 `ProxyJump` 密文隔离

比静态公钥更隐蔽的是 SSH Agent Forwarding（`ssh -A` / `ForwardAgent yes`）。为避免把私钥拷上跳板机硬盘，代理转发将私钥留在笔记本内存 `ssh-agent` 中，经 `auth-agent-req@openssh.com` 通道将签名请求回传本地 [[3]](https://datatracker.ietf.org/doc/html/rfc4254) [[4]](https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent)。

但执行 `ssh -A bastion.example.com` 时，跳板机 `sshd` 会在 `/tmp/ssh-XXXXXXX/agent.<ppid>` 创建权限 `0600` 的 Unix 域套接字并赋给 `SSH_AUTH_SOCK`。只要跳板机已有攻击者拿到 `root`，内核 `CAP_DAC_OVERRIDE` 使其无视一切文件属主限制（见 [SEC-10](./10-linux-dac-capabilities.md)）——攻击者无需导出私钥字节，直接将恶意客户端指向该套接字，即可在会话存续期间随时请求远端笔记本 `ssh-agent` 代签握手挑战 [[4]](https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent)。

![ForwardAgent 转发套接字让失陷跳板机反向接管全集群](assets/13-bastion-ssh-audit/fig-01.svg)

只要会话未断且本地 `ssh-agent` 未要求每次物理按键确认，攻击者就能以该管理员身份 `100%` 穿透其有权访问的全部数据库与核心节点：

```bash
# [隔离靶场验证] 失陷跳板机 root 枚举并借用活跃转发的 agent 域套接字
find /tmp -maxdepth 2 -type s -name "agent.*" -printf "%p\towner=%u\tmode=%m\n" 2>/dev/null
SSH_AUTH_SOCK=/tmp/ssh-XXXXXX/agent.14820 ssh-add -l
# 输出：256 SHA256:k9XmP2... ops-admin@laptop (ED25519) —— 免口令直接代签挑战！
```

根除套接字暴露必须用 OpenSSH 7.3+ 的 `ProxyJump`（`ssh -J`） 替代 `ForwardAgent`，并在跳板机 `sshd_config` 锁死 `AllowAgentForwarding no` [[8]](https://man.openbsd.org/sshd_config.5)。`ProxyJump` 经 `direct-tcpip` 通道让跳板机仅向内层主机 `22` 端口盲转纯 TCP 字节流，本机与目标主机在隧道内直接完成端到端密钥交换与认证 [[3]](https://datatracker.ietf.org/doc/html/rfc4254)，跳板机 `0` 套接字暴露、零明文可见：

```ssh-config
# ~/.ssh/config 客户端安全基线：全局封死代理转发，强制使用 ProxyJump 端到端加密穿透
Host *
    ForwardAgent no
    IdentitiesOnly yes
    StrictHostKeyChecking yes

Host prod-*.internal.example.com
    ProxyJump bastion.example.com
    User sre-oncall
```

### 1.3 【公开事故】Matrix.org 生产集群遭代理劫持与公钥植门（2019.03–04）

2019 年 4 月 Matrix.org 披露的生产失陷事故，完整串联了边缘漏洞、`ForwardAgent` 劫持与 `authorized_keys` 植门三重盲区 [[5]](https://matrix.org/blog/2019/05/08/post-mortem-and-remediations-for-apr-11-security-incident/)：

![Matrix.org 2019 入侵链暴露静态公钥与代理转发三重盲区](assets/13-bastion-ssh-audit/fig-02.svg)

1. **外围突破（`2019.03.13`）**：攻击者利用未修补的 Jenkins 插件沙箱绕过漏洞（`CVE-2019-1003000`）攻陷公网 Jenkins，再拿下一台 Jenkins 构建从机，在上面布下等待运维带转发密钥登录的陷阱 [[5]](https://matrix.org/blog/2019/05/08/post-mortem-and-remediations-for-apr-11-security-incident/)。
2. **劫持代理植入公钥（`2019.04.04 12:32 GMT`）**：一名运维成员带着转发的 SSH 密钥登录该构建从机做维护，陷阱借用转发的 agent，把攻击者公钥写进尽可能多主机的 `root` 用户；`04.05` 攻击者又借另一名开发者登录生产机时转发的 agent 拿下两台主机。
3. **静态公钥潜伏（`2019.04.04`–`04.10`）**：攻击者公钥藏在冷门的 `/root/.ssh/authorized_keys2`，共 `19` 台主机；主要访问发生在 `04.04`–`04.06`。`04.09` 晚安全研究者提醒 Jenkins 版本过旧，`04.10` 升级排查时才发现这把不在密钥库里的公钥。
4. **驱逐与推倒重建（`2019.04.11`）**：攻击者访问过生产数据库，加盐哈希的用户密码（`bcrypt`）很可能被导出，软件包签名密钥所在主机也被攻陷（复盘未发现源码或软件包被篡改）；团队约凌晨 2 点完成首轮驱逐，随后作废全部 access token、轮换全部机密、新建主机重新部署 [[5]](https://matrix.org/blog/2019/05/08/post-mortem-and-remediations-for-apr-11-security-incident/)。

---

## 第 2 章 · OpenSSH 双向 CA 短周期证书与硬件 FIDO2 绑定

OpenSSH 5.4+ 内置了不依赖繁重 X.509 ASN.1 解析器（见 [SEC-03](./03-pki-ca-revocation.md)）的紧凑二进制证书格式 `PROTOCOL.certkeys` [[6]](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/PROTOCOL.certkeys)。自 Netflix 开源 `BLESS` 落地无状态签发后 [[10]](https://netflixtechblog.com/bless-bastions-lambda-ephemeral-ssh-service-a589b79ef097)，Smallstep `step-ca`、HashiCorp Vault SSH 与 `Teleport` 已将其与企业 OIDC SSO 及硬件 FIDO2 融合为零静态公钥标准件 [[11]](https://smallstep.com/docs/ssh/) [[12]](https://goteleport.com/docs/reference/architecture/authentication/) [[24]](https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates)。

![双向 SSH CA 短周期证书彻底替代静态公钥与首次信任盲签](assets/13-bastion-ssh-audit/fig-03.svg)

### 2.1 `PROTOCOL.certkeys` 证书解剖与 User CA / Host CA 职责双隔离

OpenSSH 证书（如 `sk-ssh-ed25519-cert-v01@openssh.com`）将核心授权边界直接签在公钥之上 [[6]](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/PROTOCOL.certkeys)：

| 二进制字段 | 典型取值示例 | 安全工程语义与防御边界 |
|---|---|---|
| `nonce` / `public key` | `32 B` 随机串 + `ed25519-sk` 公钥 | 防前缀碰撞，绑定被授权实体公钥 |
| `serial` | `uint64` 递增序号（`2026120300891`） | 关联签发审计与 KRL 二进制按序号吊销 |
| `type` | `1`（`USER`）或 `2`（`HOST`） | 协议层硬隔离，禁拿用户证书冒充服务端 |
| `key id` | `alice@example.com#inc-48219` | `sshd` 验签后直接将该身份标识打入系统与内核日志 |
| `valid principals` | 角色 `sre-prod` 或主机 FQDN | 限定允许登录的目标 OS 账号或服务端域名 |
| `valid after / before` | Unix 时间戳（窗口 `4–12 h`） | 硬过期截止线，超期微秒级拒止 |
| `critical options` | `source-address`、`verify-required` | 强约束：目标 `sshd` 若不识别某项必无条件拒登 |
| `extensions` | 仅留 `permit-pty` | 显式拔除 `permit-agent-forwarding` 等转发能力 |

部署首要原则是 User CA 与 Host CA 密钥物理分离（分驻独立 KMS/HSM 槽位，见 [SEC-05](./05-kms-hsm-envelope.md)）[[11]](https://smallstep.com/docs/ssh/) [[24]](https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates)：
- **Host CA（`30–90 d` 自动轮换）**：新节点引导阶段经云实例证明或 SPIRE（见 [SEC-07](./07-spiffe-zero-trust.md)）签发绑定 FQDN 的主机证书；终端全局 `/etc/ssh/ssh_known_hosts` 仅需一行 `@cert-authority *.internal.example.com ssh-ed25519 AAAAC3...` 即可自动验真万台弹性节点，消除 TOFU 盲签 [[8]](https://man.openbsd.org/sshd_config.5) [[9]](https://man.openbsd.org/ssh-keygen.1)。
- **User CA（日常 `4–12 h`，特权 `30 min`）**：目标机 `sshd_config` 配 `TrustedUserCAKeys /etc/ssh/user_ca.pub` 与 `AuthorizedKeysFile none`，全网 `5,000` 台主机实现零静态公钥文件且纯本地离线验签，既无 LDAP 在线查库断网失联风险，又在 `4–12 h` 后自动作废 [[8]](https://man.openbsd.org/sshd_config.5) [[12]](https://goteleport.com/docs/reference/architecture/authentication/)（Netflix `BLESS` 示例配置更短，证书只在签发时刻前后各 `120 s` 内有效 [[10]](https://netflixtechblog.com/bless-bastions-lambda-ephemeral-ssh-service-a589b79ef097)）。

### 2.2 OIDC SSO 联动 FIDO2 硬件密钥（`ed25519-sk` + `verify-required`）签发闭环

若 `8 h` 证书对应的私钥以明文躺在 `~/.ssh/id_ed25519`，终端感染窃密木马仍会被打包盗走异地重放。OpenSSH 8.2+ 原生 FIDO2 硬件密钥类型（`ed25519-sk` 与 `ecdsa-sk`；下文的 `verify-required` 要 8.4+）从芯片层封死窃取面 [[7]](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) [[9]](https://man.openbsd.org/ssh-keygen.1)：

1. **私钥不出硬件芯片**：`ssh-keygen -t ed25519-sk -O resident -O verify-required` 在物理安全密钥内部生成私钥，本机 `~/.ssh/id_ed25519_sk` 仅存加密密钥句柄（`key_handle`），脱离物理硬件无法签名 [[7]](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f)。
2. **签发与建连双层在场核验**：值班开始执行 `step ssh login` 或 `tsh login` 完成 OIDC PKCE + WebAuthn `AAL3` 核身（见 [SEC-06](./06-authn-oidc-token.md)）获签 `8 h` 证书 [[11]](https://smallstep.com/docs/ssh/) [[12]](https://goteleport.com/docs/reference/architecture/authentication/) [[15]](https://pages.nist.gov/800-63-4/sp800-63b.html)；每次连入生产 `sshd` 时，`verify-required` 强制校验 PIN 与手指物理触摸（`0x01` 与 `0x04` 标志同时置位），阻断本机木马后台静默拨号 [[7]](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) [[8]](https://man.openbsd.org/sshd_config.5)。

![SSO 联动硬件 FIDO2 签发 8 小时 SSH 证书并完成双向验签](assets/13-bastion-ssh-audit/fig-04.svg)

### 2.3 生产级 `sshd_config`、证书签发与 KRL 二进制紧急吊销实战

下面给出可直接落地的完整命令链：涵盖硬件 `ed25519-sk` 密钥生成、带严苛边界的 `8 h` 证书签发、`ssh-keygen -L` 结构核验、目标主机 `AuthorizedPrincipalsFile` 角色映射，以及人员突发违纪时无需等待 `8 h` 自然过期的 KRL（Key Revocation List） 二进制秒级封禁 [[8]](https://man.openbsd.org/sshd_config.5) [[9]](https://man.openbsd.org/ssh-keygen.1)：

```bash
# 1. [SRE 终端] 在 FIDO2 硬件密钥内生成驻留型 ed25519-sk 密钥对（强制每次连接校验 PIN + 物理触摸）
ssh-keygen -t ed25519-sk \
  -O resident \
  -O application=ssh:prod.example.com \
  -O verify-required \
  -C "alice@example.com" \
  -f ~/.ssh/id_ed25519_sk

# 2. [CA 签发服务逻辑演示（生产中由 step-ca / Vault / Teleport 调 HSM 完成）]
# 签发 8 h（+8h）短期用户证书：清除默认转发权限（-O clear），仅授伪终端（permit-pty），锁死出口网关源网段
ssh-keygen -s /etc/ca/user_ca_key \
  -I "alice@example.com#oncall-20261203" \
  -n "sre-readonly,sre-prod" \
  -V -5m:+8h \
  -z 2026120300891 \
  -O clear \
  -O permit-pty \
  -O verify-required \
  -O source-address=10.64.12.0/24 \
  ~/.ssh/id_ed25519_sk.pub

# 3. 检查签出证书的明文约束结构（注意 Key ID、Valid 窗口、Critical Options 与 Extensions）
ssh-keygen -L -f ~/.ssh/id_ed25519_sk-cert.pub
# 输出关键行核验：
#   Type: sk-ssh-ed25519-cert-v01@openssh.com user certificate
#   Key ID: "alice@example.com#oncall-20261203"
#   Serial: 2026120300891
#   Valid: from 2026-12-03T19:55:00 to 2026-12-04T04:00:00
#   Principals: sre-readonly, sre-prod
#   Critical Options:
#           source-address 10.64.12.0/24
#           verify-required
#   Extensions:
#           permit-pty
```

在全部 `5,000` 台生产目标节点上，统一收敛 `/etc/ssh/sshd_config` 配置并挂载二进制吊销列表 `RevokedKeys`（KRL 采用紧凑位图与树结构编码，吊销数千个证书序号仅占几 `KiB` 内存，`sshd` 每次握手读取无需重启守护进程）[[8]](https://man.openbsd.org/sshd_config.5) [[9]](https://man.openbsd.org/ssh-keygen.1)：

```text
# /etc/ssh/sshd_config —— 零静态公钥、双向 CA 认证与防转发加固基线
Protocol 2
HostKey /etc/ssh/ssh_host_ed25519_key
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub

# 彻底废除口令与静态落盘 authorized_keys，仅信任内部 User CA 签名的短期证书
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile none
TrustedUserCAKeys /etc/ssh/user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
RevokedKeys /etc/ssh/revoked_keys.krl

# 要求 sk-* 硬件证书必须附带物理触摸与用户核验标志（防静默后台盗签）
PubkeyAuthOptions verify-required

# 全面关闭代理转发、TCP 隧道与 X11 转发，收敛横向跳板面
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
PermitUserEnvironment no
LogLevel VERBOSE
```

当需要按证书序列号 `2026120300891` 在 `8 h` 自然过期前紧急阻断某张已签发证书时，由控制面生成增量二进制 KRL 并秒级推送到各主机 `/etc/ssh/revoked_keys.krl`：

```bash
# 按 CA 公钥与指定序列号编译紧凑二进制 KRL 吊销文件，并用 -Q 验证命中状态
cat <<'EOF' > /tmp/revoke.spec
serial: 2026120300891
EOF
ssh-keygen -k -u -f /etc/ssh/revoked_keys.krl -s /etc/ssh/user_ca.pub /tmp/revoke.spec
ssh-keygen -Q -f /etc/ssh/revoked_keys.krl ~/.ssh/id_ed25519_sk-cert.pub
# 输出：~/.ssh/id_ed25519_sk-cert.pub (alice@example.com#oncall-20261203): REVOKED
```

此外，生产机器的时钟同步必须纳入前置强门禁：注意上面签发参数写了 `-V -5m:+8h`（生效起点前拨 `5 min`），正是为了吸收新扩容虚拟机启动瞬间轻微的 NTP 未对齐抖动；若主机时钟漂移超过 `5 min`，短周期证书将大面积报 `Certificate invalid: not yet valid` 或提前失效（时钟偏置治理详见 [SEC-04](./04-cert-rotation-outages.md)）。

### 2.4 主流 SSH CA 控制面工程选型：`BLESS`、Vault、`step-ca` 与 `Teleport`

生产落地 `PROTOCOL.certkeys` [[6]](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/PROTOCOL.certkeys) 时，四类主流控制面在私钥边界与代理耦合度上各有取舍：

1. **无服务器事件驱动（Netflix `BLESS`）**：User CA 私钥经 KMS 信封加密（见 [SEC-05](./05-kms-hsm-envelope.md)）后部署为无公网入口的 AWS Lambda，验完 IAM + MFA 后短暂解密签发并写 CloudTrail 审计 [[10]](https://netflixtechblog.com/bless-bastions-lambda-ephemeral-ssh-service-a589b79ef097)。优势是零常驻控制面且弹性极强，短板是不含会话录屏与多协议网关。
2. **机密引擎内嵌（HashiCorp Vault `ssh`）**：直接复用高可用 Vault Raft 集群（见 [SEC-09](./09-secrets-vault-ha.md)）的 OIDC 后端与策略模板签发证书 [[24]](https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates)；但须将人类应急 SSH CA 与业务动态凭据实例拆分，防止业务重启租约风暴耗尽配额时锁死运维登录。
3. **轻量统一签发器（Smallstep `step-ca`）**：原生对接云 KMS 或 PKCS#11 HSM 使 CA 私钥不出硬件，`step ssh login` 一键串起 OIDC、WebAuthn 与本地代理注入，目标机维持标准上游 `sshd` 零侵入 [[11]](https://smallstep.com/docs/ssh/)。
4. **身份感知访问代理（Gravitational `Teleport`）**：除充当 SSH CA 外，通过 Proxy 统一收敛 SSH、Kubernetes API、数据库与内部 Web 访问，内置 PTY 与 BPF 结构化录屏 [[25]](https://goteleport.com/docs/reference/architecture/session-recording/) [[26]](https://goteleport.com/docs/enroll-resources/server-access/guides/bpf-session-recording/)；代价是代理集群成为 Tier-0 枢纽，须实施多可用区容灾与严苛补丁管理。

容量上须防并发重复求签：假设 `800` 名工程师在早高峰 `900 s` 内登录 `8 h` 证书，稳态仅 $`800 / 900 \approx 0.89\text{ QPS}`$；但 P0 故障期间若批量脚本未复用本地已签出的 `8 h` 证书、对 `500` 台目标机逐连接重复调 KMS 签名，瞬时峰值会打穿云 KMS 配额（`300–1,000 sign/s`）。客户端工具链必须本地缓存复用有效期内证书。

---

## 第 3 章 · 零常驻特权（ZSP）、JIT 双人审批与 Break-Glass 防自锁逃生

即便切到了 `8 h` 证书，若每张日常证书都默认携带 `root` 权限，在 `8 h` 窗口内生产集群仍暴露于单人误操作或被控终端破坏风险。现代运维进一步解耦身份认证与特权激活，推行零常驻特权（ZSP）与按需即时提权（JIT） [[13]](https://doi.org/10.6028/NIST.SP.800-207) [[16]](https://docs.cloud.google.com/docs/security/beyondprod)。

### 3.1 零常驻特权（ZSP）与关联工单的双人复核状态机

ZSP 基线下，生产集群日常保持 `0` 人类常驻特权：常规排障走可观测性平台（见 [`SRE-Observability`](https://zyaochen.github.io/sre-observability/)）与绑定白名单观测脚本的只读 `principal: sre-diag`，主机清空 `NOPASSWD: ALL` 的常驻 `sudoers`。确需写操作止血时，经 JIT 网关走四步状态机 [[14]](https://doi.org/10.6028/NIST.SP.800-53r5) [[16]](https://docs.cloud.google.com/docs/security/beyondprod)：

1. **事故单与窄域绑定**：提权请求必须关联活跃 P1/P2 事故单号，精确锁定单服务 `principal`（如 `svc-payment-db-admin`），默认上限 `30 min`。
2. **异组双人 FIDO2 复核**：禁止自批，须由兄弟组或安全值班人员核对单据后触摸本人硬件 FIDO2 密钥联署签批，使单台失陷终端无法独立激活生产 `root`。
3. **短时窄域签发**：双签通过后下发 `30 min` 证书，`key_id` 同时焊死申请人、审批人与工单号。
4. **会话硬超时与 cgroup 强制清场**：OpenSSH 证书 `valid_before` 仅在建连瞬间校验。若不限会话总长，在 `29 min 59 s` 建连后挂着 `tmux` 或 `nohup` 即可无限驻留。目标机与代理必须在满 `30 min` 时发 `SIGTERM`（`10 s` 后补 `SIGKILL`），且 `/etc/pam.d/sshd` 启用 `pam_systemd.so` 配合 `KillUserProcesses=yes` 连根销毁整个 `session-XX.scope` 控制组，确保 `0` 孤儿进程残留。

![零常驻特权通过工单状态机与双人审批把特权窗口压至 30 分钟](assets/13-bastion-ssh-audit/fig-05.svg)

### 3.2 当 OIDC IdP 挂死时：Break-Glass 离线逃生与防滥用闭环

将生产登录收口到「OIDC IdP + JIT + SSH CA」后必须回答防自锁问题：若核心网故障或基础集群瘫痪恰好令企业 OIDC IdP 持续返回 HTTP `503`，SRE 如何登进底层宿主机救活 IdP？ 不留逃生口会导致机房级死锁，留静态共享私钥又会退化为全天候暗门。可以按下面的 Break-Glass 五步闭环设计；NIST SP 800-53 `AC-2(2)` 只要求临时与应急登录身份（temporary and emergency accounts）在组织设定的时限后自动移除或停用 [[14]](https://doi.org/10.6028/NIST.SP.800-53r5)：

1. **双保险柜物理分片**：离线预生成绑定独立应急 CA 槽位的 `2 把`物理 FIDO2 `ed25519-sk` 硬件密钥，异地锁入两处带机械封条的物理保险柜（或 Shamir `2-of-3` 分片保管）。
2. **客观激活门禁**：仅当外部探针确认主 IdP 或在线 CA 连续 `3 min` 探活失败（返回 `503` 或超时）且阻塞 P0/P1 恢复时方可拆封。
3. **独立旁路 `1 s` 级 P0 广播**：宿主机 PAM / 内核规则识别 `key_id="breakglass-*"` 登录瞬间，绕过内部监控总线，经独立出口向异云寻呼网关在 `1 s` 内向全体安全与 SRE 负责人拨打 P0 强告警电话，杜绝静默盗用。
4. **受限 `60 min` 窗口与强制留痕**：离线签发脚本硬编码寿命 `60 min`，期间内核 `auditd` / eBPF 全量不可关闭落盘。
5. **事后 `24 h` 销毁轮换**：IdP 恢复后 `24 h` 内将已用应急序号打入全网 KRL 吊销（或重签应急 CA），逐行对账逃生期内核 `execve` 记录 [[14]](https://doi.org/10.6028/NIST.SP.800-53r5)。

![Break-Glass 离线逃生通道用五步闭环兼顾故障恢复与防滥用](assets/13-bastion-ssh-audit/fig-06.svg)

---

## 第 4 章 · 会话录屏与内核级不可绕过审计采集

解决了「谁能进来、待多久」的准入问题后，后半场的核心矛盾转向「进来之后究竟干了什么，以及如果进来的是拿到 `root` 的攻击者，怎样让他既绕不过采集、也抹不掉证据」。

### 4.1 为什么基于 `HISTFILE` 或 Shell 钩子的审计形同虚设

在 `/etc/profile` 配置 `readonly HISTFILE` 与 `PROMPT_COMMAND` 开销虽接近 `~0% CPU`，但存在五种零成本绕过：未设只读时 `unset HISTFILE` 即停记，设了只读直接执行 `kill -9 $$` 即可令内存缓冲未刷盘即终止；登录后敲 `python3`、`vim` 内 `:!/bin/sh` 或用 `ssh user@host /tmp/payload` 非交互式执行可直接跳过 `/etc/profile`；将恶意逻辑写进 `./fix.sh` 或静态 ELF 二进制时历史只剩文件名黑盒；而工程师误在命令行传入密码时又会被明文落盘。

### 4.2 跳板网关 PTY 字节流录屏 vs. Linux `auditd` vs. 内核 eBPF 双轨互补

不可绕过的运维取证必须在代理层伪终端（PTY）与宿主机内核态钩子双轨布防 [[25]](https://goteleport.com/docs/reference/architecture/session-recording/) [[17]](https://man7.org/linux/man-pages/man8/auditctl.8.html) [[19]](https://tetragon.io/docs/use-cases/process-lifecycle/)：

![四层运维行为采集机制在防绕过边界与结构化检索上职责互补](assets/13-bastion-ssh-audit/fig-07.svg)

1. **代理层 PTY 字节流录屏（`1%–2%` 代理 CPU）**：`Teleport`（默认在目标节点录制，可改为 Proxy 录制模式）或在目标机上充当登录 Shell 的 `tlog`（自有 JSON 格式）截获伪终端流并打毫秒时间戳，直观还原终端现场；只有录制放在代理上时，目标机 `root` 才碰不到录制数据 [[25]](https://goteleport.com/docs/reference/architecture/session-recording/)；但看不透混淆管道与二进制内部调用，且避免录制关闭 `ECHO` 回显态的密码输入。
2. **Linux `auditd` 与不可变 `loginuid`（高并发损耗 `3%–8%` CPU）**：`sshd` 登录瞬间由 `pam_loginuid` 将初始 UID（如 `2048`）写入 `/proc/self/loginuid`；后续即便嵌套 `sudo -i` 切为 `euid=0`，内核 `auid` 始终锁死 `2048`，开启 `--loginuid-immutable` 后连 `root` 写 `/proc/self/loginuid` 都会遭 `-EPERM` 拒绝 [[17]](https://man7.org/linux/man-pages/man8/auditctl.8.html) [[18]](https://man7.org/linux/man-pages/man8/pam_loginuid.8.html)。末尾配 `auditctl -e 2` 锁死规则表后，不重启宿主机谁也无法停用审计。
3. **内核 eBPF 结构化追踪（`< 1.5%` 节点 CPU）**：高密节点上传统 `auditd` Netlink 多行序列化会产生 `3%–8%` 损耗；改用 eBPF（如 `Tetragon` 或 `Teleport` BPF 探针，见 [SEC-12](./12-ebpf-runtime-detection.md)）挂载 `sched_process_exec` 与 LSM `bprm_check_security`，经 Ring Buffer 零拷贝输出包含完整父子进程树、证书 `key_id` 与外联五元组的 JSON，并在内核态抹除 `--password=*` 敏感参数，单机开销 `< 1.5%` CPU（量级估计，所引文档未给开销数字，需按事件率实测）[[19]](https://tetragon.io/docs/use-cases/process-lifecycle/) [[26]](https://goteleport.com/docs/enroll-resources/server-access/guides/bpf-session-recording/)。Teleport 文档同时提醒，`root` 或 `sudo` 用户可以卸载、停用录制组件或篡改内核功能来干扰增强录制，须与主机加固配合 [[26]](https://goteleport.com/docs/enroll-resources/server-access/guides/bpf-session-recording/)。

生产宿主机 `/etc/audit/rules.d/99-sre-immutable.rules` 加固基线如下 [[17]](https://man7.org/linux/man-pages/man8/auditctl.8.html) [[18]](https://man7.org/linux/man-pages/man8/pam_loginuid.8.html)：

```text
# /etc/audit/rules.d/99-sre-immutable.rules —— 锁定 loginuid 归因与特权执行审计
-D
# 增大内核审计环形队列缓冲至 16384 条，防止突发进程风暴丢包；失败模式设为告警（1=printk）
-b 16384
-f 1

# 1. 硬性锁死 loginuid 不可变：任何进程（含 root）均无法篡改初始 SSH 登录身份归因！
--loginuid-immutable

# 2. 捕获全部人类登录会话（auid>=1000 且排除未设置态）发起的 64/32 位进程执行系统调用
-a always,exit -F arch=b64 -S execve,execveat -F auid>=1000 -F auid!=unset -k human_exec
-a always,exit -F arch=b32 -S execve,execveat -F auid>=1000 -F auid!=unset -k human_exec

# 3. 严密监控 SSH CA 配置、吊销列表、PAM 栈、sudoers 与审计配置自身的任何写入或属性变更
-w /etc/ssh/sshd_config -p wa -k sshd_tamper
-w /etc/ssh/user_ca.pub -p wa -k sshd_tamper
-w /etc/ssh/revoked_keys.krl -p wa -k sshd_tamper
-w /etc/sudoers -p wa -k priv_esc_conf
-w /etc/sudoers.d/ -p wa -k priv_esc_conf
-w /etc/audit/ -p wa -k audit_tamper

# 4. 捕获内核模块加载与 bpf 系统调用（防范 rootkit 注入或恶意 eBPF 探针挂载）
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,bpf -F auid>=1000 -F auid!=unset -k kernel_mod

# 5. [必须置于全文件最后一行] 进入不可变锁定模式（2）：重启机器前，root 亦无法增删改任何规则！
-e 2
```

加载并验证不可变状态的巡检命令如下：

```bash
# 编译加载规则集并核验内核锁定标志（enabled 2 即代表已进入不可重启修改的硬件级软锁死态）
augenrules --load
auditctl -s
# 预期关键输出：
# enabled 2
# loginuid_immutable 1 locked
# backlog_limit 16384
# lost 0
```

---

## 第 5 章 · 防擦除审计存储（WORM）：前向安全哈希链与跨账号锁定算术

采集到了不可绕过的内核级事件还只走完一半路程。如果审计日志只存在本机 `/var/log/audit/audit.log`，或者推到了同一个生产云账号下的普通 Elasticsearch / S3 桶里，一旦攻击者拿下主机 `root`（直接 `dd if=/dev/zero` 覆写本地磁盘分区）或通过窃取高权限云凭据横向控制了该生产云账号，第一件事就是清空日志桶毁灭证据。真正的取证工程必须正面扛住「生产主机 `root` 沦陷 + 生产云账号管理员沦陷」的双重极端假设。

![前向安全哈希链叠加跨账号 S3 Object Lock 阻断 root 毁证](assets/13-bastion-ssh-audit/fig-08.svg)

### 5.1 前向安全密封（Forward-Secure Audit Logs）：让当下 `root` 无法伪造历史

若主机用固定静态 HMAC 密钥签名日志，攻击者夺取 `root` 瞬间读出内存密钥即可重算伪造全天历史记录。Schneier 与 Kelsey 提出的前向安全审计日志模型通过单向哈希棘轮破解该难题（`systemd-journald` 的 FSS 同属前向安全密封，但基于 Marson 与 Poettering 的可寻址顺序密钥生成器，密封密钥默认每 `15 min` 演化一次） [[20]](https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html) [[21]](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)：

节点初始化时将验证锚注册到远端审计中心，本机按纪元步长 $`\Delta t = 1\text{ s}`$ 演化密钥。第 $`t`$ 纪元的事件 $`M_{t,i}`$ 串入链式哈希 $`H_{t,i} = \text{SHA-256}(H_{t,i-1} \,\|\, M_{t,i})`$ 并计算 $`\tau_{t,i} = \text{HMAC-SHA256}_{K_t}(H_{t,i})`$；跨入第 $`t+1`$ 秒时单向迭代新密钥并立即调用 `explicit_bzero` 擦除旧钥物理内存：

$$
K_{t+1} = \text{SHA-256}(K_t), \qquad \text{Erase}(K_t)
$$

若攻击者在 $`t = 3600\text{ s}`$ 提权拿到 `root` 转储内存，最多只能读到 $`K_{3600}`$，因 `SHA-256` 单向不可逆，在计算上无法回推 $`K_0 \dots K_{3599}`$ 去篡改或抽删提权前的登录与漏洞触发记录；一旦强杀进程断流，远端立即定位到 $`t = 3600\text{ s}`$ 的最后合法密封锚点 [[20]](https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html) [[21]](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)。

### 5.2 单向只写管道、独立安全云账号与 S3 Object Lock 合规模式

日志离机后需跨过物理账号隔离墙落入 WORM（一次写入多次读取）模型的对象存储（满足 SEC Rule 17a-4(f) 等防篡改合规要求）[[22]](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) [[23]](https://www.law.cornell.edu/cfr/text/17/240.17a-4)：

- **微批 `zstd` `5x` 压缩与只写凭证**：按每 `5 s` 或满 `64 MiB` 封包计算 Merkle 根后经 mTLS 推送；采集端 IAM 角色仅授 `s3:PutObject`，剥夺 `Get`/`List`/`Delete*`，失陷节点既读不到他机日志也删不掉前序分片。
- **独立安全云账号隔离**：存储桶建在独立的 Security 专属云账号内，由云组织 SCP 全局 `Deny s3:DeleteObject*` 并使用安全账号自管 KMS 密钥加密（防生产管理员销毁 KMS 密钥实施逻辑毁证，见 [SEC-05](./05-kms-hsm-envelope.md)）。
- **强制 `COMPLIANCE` 合规模式**：不应选用可凭 `s3:BypassGovernanceRetention` 绕过的 `GOVERNANCE` 模式。开启 Versioning 与 `COMPLIANCE` 锁定（如 `180 d`）后，锁定期内包括该安全云账号根用户（Root User）在内无人能覆盖版本、缩短保留期或物理删除（普通删除仅追加零字节 `DeleteMarker`；AWS 文档注明，保留期到期前唯一的删除途径是关闭所属的整个 AWS account）[[22]](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)。上线前务必先过滤调试刷屏噪音并核准 `180 d` / `365 d` 周期，切忌误配成百年锁定期产生不可删计费容量。

### 5.3 WORM 审计吞吐与存储容量定量算术（`tools/arith.py audit_storage`）

建设全量内核级 WORM 审计前，须精确核算持续带宽与多档留存周期下的存储账单。设聚合事件速率为 $`R_{\text{ev}}`$（`events/s`），单条原始平均字节数为 $`S_{\text{raw}}`$（`B`），无损压缩比为 $`C_{\text{comp}}`$，合规锁定期限为 $`D_{\text{ret}}`$（`d`）。压缩后写入吞吐率 $`W_{\text{MB/s}}`$（$`10^6\text{ B/s}`$）、日增归档量 $`G_{\text{day}}`$（$`10^9\text{ B}`$）及十进制云计费容量 $`V_{\text{TB}}`$（$`10^{12}\text{ B}`$）与二进制口径 $`V_{\text{TiB}}`$（$`1024^4\text{ B}`$）为：

$$
W_{\text{MB/s}} = \frac{R_{\text{ev}} \cdot S_{\text{raw}}}{C_{\text{comp}} \cdot 10^6}, \qquad G_{\text{day}} = \frac{86400 \cdot R_{\text{ev}} \cdot S_{\text{raw}}}{C_{\text{comp}} \cdot 10^9}
$$

$$
V_{\text{TB}} = \frac{G_{\text{day}} \cdot D_{\text{ret}}}{10^3}, \qquad V_{\text{TiB}} = \frac{V_{\text{TB}} \cdot 10^{12}}{1024^4}
$$

代入典型参数 $`S_{\text{raw}} = 600\text{ B}`$、`zstd` 压缩比 $`C_{\text{comp}} = 5`$（`5x`），运行 `tools/arith.py audit_storage` 复算大型集群（`5,000` 节点，$`R_{\text{ev}} = 50,000\text{ ev/s}`$）与中型集群（`1,000` 节点，$`R_{\text{ev}} = 10,000\text{ ev/s}`$）在五档锁定期下的指标：

```bash
$ for d in 30 90 180 365 730; do
    printf "50k ev/s, %3d d -> " "$d"
    python3 tools/arith.py audit_storage 50000 600 5 "$d"
  done
50k ev/s,  30 d -> write 6.00 MB/s, 518.4 GB/day, WORM total 15.55 TB (14.14 TiB)
50k ev/s,  90 d -> write 6.00 MB/s, 518.4 GB/day, WORM total 46.66 TB (42.43 TiB)
50k ev/s, 180 d -> write 6.00 MB/s, 518.4 GB/day, WORM total 93.31 TB (84.87 TiB)
50k ev/s, 365 d -> write 6.00 MB/s, 518.4 GB/day, WORM total 189.22 TB (172.09 TiB)
50k ev/s, 730 d -> write 6.00 MB/s, 518.4 GB/day, WORM total 378.43 TB (344.18 TiB)

$ for d in 30 90 180 365 730; do
    printf "10k ev/s, %3d d -> " "$d"
    python3 tools/arith.py audit_storage 10000 600 5 "$d"
  done
10k ev/s,  30 d -> write 1.20 MB/s, 103.7 GB/day, WORM total 3.11 TB (2.83 TiB)
10k ev/s,  90 d -> write 1.20 MB/s, 103.7 GB/day, WORM total 9.33 TB (8.49 TiB)
10k ev/s, 180 d -> write 1.20 MB/s, 103.7 GB/day, WORM total 18.66 TB (16.97 TiB)
10k ev/s, 365 d -> write 1.20 MB/s, 103.7 GB/day, WORM total 37.84 TB (34.42 TiB)
10k ev/s, 730 d -> write 1.20 MB/s, 103.7 GB/day, WORM total 75.69 TB (68.84 TiB)
```

![5 万事件每秒经 5 倍压缩后 180 天 WORM 审计需 93.31 TB](assets/13-bastion-ssh-audit/fig-09.svg)

数据表明：每秒 `50,000` 条内核事件经 `5x` 压缩后，跨账号推送带宽仅 `6.00 MB/s`（`518.4 GB/day`），半年（`180 d`）WORM 总容量仅 `93.31 TB`（`84.87 TiB`）（中型集群 `10,000 ev/s` 为 `1.20 MB/s`、`103.7 GB/day`，`180 d` 共 `18.66 TB` / `16.97 TiB`）。配合热检索与冷归档解耦——ClickHouse 热索引仅存 `7–14 d`，原始签名分片满 `30 d` 自动经 S3 Lifecycle 沉降至 Glacier 冷层（`COMPLIANCE` 对象锁属性跨层保持不变）——按 us-east-1 标价，`180 d` 稳态下仅存储费约 `640` 美元/月（`15.55 TB` 存 Standard，每 GB·月 `0.023` 美元；`77.76 TB` 存 Glacier Flexible Retrieval，每 GB·月 `0.0036` 美元）；但若 `5,000` 台节点各自每 `5 s` 直写一个对象，每月约 `26` 亿次 PUT，请求费约 `1.3` 万美元/月，转入 Glacier 也按对象数计费，须先汇聚成大对象再落桶 [[22]](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)。

---

## 第 6 章 · Runbook：生产 SSH CA、JIT 提权与 WORM 防擦除审计排障加固清单

推进零静态密钥改造、开展红蓝验收或排查线上拒登与审计断流时，逐项核对以下 12 条量化门禁：

- [ ] **静态 `authorized_keys` 清零与 `sshd` 基线巡检**：执行 `sshd -T | grep -E '^(authorizedkeysfile|passwordauthentication|trustedusercakeys|allowagentforwarding|allowtcpforwarding)'`；阈值：`authorizedkeysfile none`、`passwordauthentication no`、`allowagentforwarding no`、`allowtcpforwarding no` 覆盖率 `= 100%`，残留非空 `authorized_keys` 文件数 `= 0`；违规节点立即收敛并清理静态公钥。
- [ ] **双向消除 TOFU 盲签校验**：检查主机 `HostCertificate` 与终端 `/etc/ssh/ssh_known_hosts` 及脚本库；阈值：`@cert-authority` 覆盖率 `= 100%`，代码仓含 `StrictHostKeyChecking=no` 行数 `= 0`；违规脚本统一改为信任 Host CA。
- [ ] **短期证书与 `ed25519-sk` 触摸约束核验**：执行 `ssh-keygen -L -f ~/.ssh/id_ed25519_sk-cert.pub`；阈值：类型为 `sk-ssh-ed25519-cert-v01@openssh.com`（或 `sk-ecdsa-*`），有效期 `≤ 12 h`（标准 `8 h`），`Critical Options` 含 `verify-required` 与 `source-address`，`Extensions` 不含 `permit-agent-forwarding`。
- [ ] **双 CA 硬件隔离与主机 NTP 偏置检查**：核查 KMS/HSM 密钥与节点 `chronyc tracking`；阈值：User CA 与 Host CA 分驻独立不可导出硬件密钥，全网时钟偏移 `< 100 ms`；偏移 `> 60 s` 立即告警修复 `chronyd`。
- [ ] **KRL 二进制紧急吊销秒级演练**：执行 `ssh-keygen -k -u -f /etc/ssh/revoked_keys.krl -s /etc/ssh/user_ca.pub revoke.spec` 并用 `ssh-keygen -Q` 拨测；阈值：返回 `REVOKED`，全集群 `5,000` 台节点阻断收敛耗时 `≤ 60 s`。
- [ ] **零常驻特权（ZSP）与 `sudoers` 清底审计**：扫描 `/etc/sudoers*`；阈值：个人或常驻组 `NOPASSWD: ALL` 条目数 `= 0`，日常人类常驻 `root` 权限 `= 0`；高危 `principal` 须关联活跃 P1/P2 单据经双人 WebAuthn 复核后按 `≤ 30 min` 签发。
- [ ] **JIT 会话到期清场防驻留测试**：持 `30 min` 证书启动 `tmux` 与 `nohup sleep 3600 &`；阈值：满 `30 min` 后 `10 s` 内断连且 `session-*.scope` 残留进程数 `= 0`；若有残留立即开启 `KillUserProcesses=yes`。
- [ ] **Break-Glass 逃生季度盲测与 `1 s` 告警验证**：模拟主 IdP 返回 `503` 超 `3 min`，启用异地 `2 把`离线硬件密钥之一签发 `60 min` 应急证书；阈值：独立旁路 `≤ 1 s` 拨通安全与 SRE 负责人电话，演练后 `24 h` 内完成序号 KRL 封禁与重置。
- [ ] **不可变 `loginuid` 与 `auditd` 规则锁定巡检**：执行 `auditctl -s` 与 `auditctl -l`；阈值：必含 `enabled 2`、`loginuid_immutable 1 locked` 与 `lost 0`，人类 `execve`/`execveat` 规则在列；若 `enabled=1` 则补齐 `-e 2` 重载。
- [ ] **eBPF 与 PTY 开销及敏感参数脱敏压测**：在 `2,000` 短进程/秒负载下执行带 `--password=Secret123` 命令；阈值：节点 eBPF CPU `< 1.5%`、代理 PTY 录屏 `≤ 2%`，落盘参数 `100%` 掩码为 `[REDACTED]`。
- [ ] **前向安全密封防篡改红队校验**：修改 `1 s` 纪元密封日志副本中 `1 B` 字符或删 `1` 行后运行 `journalctl --verify`；阈值：`100%` 检出哈希链断裂并精确报出被篡改纪元时间窗。
- [ ] **跨账号 S3 Object Lock 合规模式与容量对账**：执行 `aws s3api get-object-lock-configuration` 并用生产管理员凭证尝试带版本号物理删除；阈值：`Mode: COMPLIANCE`、`Days ≥ 180`，删除 `100%` 报 `AccessDenied`，且与 `python3 tools/arith.py audit_storage` 容量对账偏差 `< 15%`。

---

## 延伸阅读

- Ed25519 签名与熵源见 [SEC-01｜工程密码学底座](./01-crypto-primitives-pitfalls.md)；短周期证书与 NTP 时钟偏置故障见 [SEC-04｜全自动证书生命周期](./04-cert-rotation-outages.md)；CA 私钥与独立安全账号 KMS 边界见 [SEC-05｜硬件安全模块与信封加密](./05-kms-hsm-envelope.md)。
- OIDC PKCE 与 WebAuthn FIDO2 `AAL3` 防钓鱼机制见 [SEC-06｜认证协议与令牌风控](./06-authn-oidc-token.md)；机器工作负载身份与 Vault 高可用见 [SEC-07｜零信任网络与工作负载身份](./07-spiffe-zero-trust.md) 与 [SEC-09｜动态凭据与机密管理高可用](./09-secrets-vault-ha.md)。
- 宿主机内核隔离与 eBPF 防线见前序 [SEC-10｜Linux 权限模型与最小特权](./10-linux-dac-capabilities.md)、[SEC-11｜强制访问控制与系统调用过滤](./11-lsm-selinux-seccomp.md) 与上一篇 [SEC-12｜eBPF 运行时入侵检测与阻断](./12-ebpf-runtime-detection.md)；下一篇进入集群编排层 [SEC-14｜Kubernetes 控制面安全加固](./14-k8s-controlplane-security.md)。公式与应急总表见 [SEC-22｜安全工程算术速查](./22-security-arithmetic.md) 与 [SEC-21｜安全与韧性 Runbook 总表](./21-security-runbook-index.md)。

## 参考文献

[1] T. Ylonen, C. Lonvick (Ed.). *RFC 4251: The Secure Shell (SSH) Protocol Architecture* (2006) [https://datatracker.ietf.org/doc/html/rfc4251](https://datatracker.ietf.org/doc/html/rfc4251)
[2] T. Ylonen, C. Lonvick (Ed.). *RFC 4252: The Secure Shell (SSH) Authentication Protocol* (2006) [https://datatracker.ietf.org/doc/html/rfc4252](https://datatracker.ietf.org/doc/html/rfc4252)
[3] T. Ylonen, C. Lonvick (Ed.). *RFC 4254: The Secure Shell (SSH) Connection Protocol* (2006) [https://datatracker.ietf.org/doc/html/rfc4254](https://datatracker.ietf.org/doc/html/rfc4254)
[4] D. Miller. *draft-miller-ssh-agent: SSH Agent Protocol* (2024) [https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent](https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent)
[5] Matthew Hodgson (Matrix.org). *Post-mortem and remediations for Apr 11 security incident* (2019) [https://matrix.org/blog/2019/05/08/post-mortem-and-remediations-for-apr-11-security-incident/](https://matrix.org/blog/2019/05/08/post-mortem-and-remediations-for-apr-11-security-incident/)
[6] OpenBSD Project. *OpenSSH PROTOCOL.certkeys: OpenSSH Certificate Key Specification* (2024) [https://github.com/openssh/openssh-portable/blob/V_9_9_P1/PROTOCOL.certkeys](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/PROTOCOL.certkeys)
[7] OpenBSD Project. *OpenSSH PROTOCOL.u2f: FIDO/U2F Token Support in OpenSSH* (2024) [https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f)
[8] OpenBSD Project. *sshd_config(5) — OpenSSH Daemon Configuration File Manual* (2025) [https://man.openbsd.org/sshd_config.5](https://man.openbsd.org/sshd_config.5)
[9] OpenBSD Project. *ssh-keygen(1) — OpenSSH Authentication Key Utility Manual* (2025) [https://man.openbsd.org/ssh-keygen.1](https://man.openbsd.org/ssh-keygen.1)
[10] Ryan Spangler, Netflix Cloud Security. *BLESS: Bastion's Lambda Ephemeral SSH Service* (2016) [https://netflixtechblog.com/bless-bastions-lambda-ephemeral-ssh-service-a589b79ef097](https://netflixtechblog.com/bless-bastions-lambda-ephemeral-ssh-service-a589b79ef097)
[11] Smallstep Labs. *SSH Certificate Authentication Architecture with step-ca* (2024) [https://smallstep.com/docs/ssh/](https://smallstep.com/docs/ssh/)
[12] Gravitational Teleport. *Teleport Authentication* (2025) [https://goteleport.com/docs/reference/architecture/authentication/](https://goteleport.com/docs/reference/architecture/authentication/)
[13] S. Rose et al. *NIST Special Publication 800-207: Zero Trust Architecture* (2020) [https://doi.org/10.6028/NIST.SP.800-207](https://doi.org/10.6028/NIST.SP.800-207)
[14] NIST. *Special Publication 800-53 Rev. 5: Security and Privacy Controls for Information Systems and Organizations* (2020) [https://doi.org/10.6028/NIST.SP.800-53r5](https://doi.org/10.6028/NIST.SP.800-53r5)
[15] NIST. *Special Publication 800-63B-4: Digital Identity Guidelines — Authentication and Authenticator Management* (2025) [https://pages.nist.gov/800-63-4/sp800-63b.html](https://pages.nist.gov/800-63-4/sp800-63b.html)
[16] Google Cloud Security. *BeyondProd: A new approach to cloud-native security* (2020) [https://docs.cloud.google.com/docs/security/beyondprod](https://docs.cloud.google.com/docs/security/beyondprod)
[17] Linux Audit Project. *auditctl(8) — Utility to assist controlling the kernel's audit system* (2024) [https://man7.org/linux/man-pages/man8/auditctl.8.html](https://man7.org/linux/man-pages/man8/auditctl.8.html)
[18] Linux-PAM Project. *pam_loginuid(8) — Record user's login uid to the process attribute* (2024) [https://man7.org/linux/man-pages/man8/pam_loginuid.8.html](https://man7.org/linux/man-pages/man8/pam_loginuid.8.html)
[19] CNCF Cilium Tetragon. *Process lifecycle* (2025) [https://tetragon.io/docs/use-cases/process-lifecycle/](https://tetragon.io/docs/use-cases/process-lifecycle/)
[20] B. Schneier, J. Kelsey. *Secure Audit Logs to Support Computer Forensics* (ACM TISSEC, 1999) [https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html](https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html)
[21] systemd Project. *journalctl(1) — Print log entries from the systemd journal* (2024) [https://www.freedesktop.org/software/systemd/man/latest/journalctl.html](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
[22] AWS Documentation. *Locking objects with Amazon S3 Object Lock (Governance vs. Compliance Mode)* (2025) [https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
[23] U.S. Securities and Exchange Commission. *17 CFR § 240.17a-4(f): Electronic Recordkeeping Requirements (SEC Release No. 34-96034)* (2022) [https://www.law.cornell.edu/cfr/text/17/240.17a-4](https://www.law.cornell.edu/cfr/text/17/240.17a-4)
[24] HashiCorp Vault Documentation. *SSH Secrets Engine: Signed SSH Certificates* (2025) [https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates](https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates)
[25] Teleport Documentation. *Teleport Session Recording* (2026) [https://goteleport.com/docs/reference/architecture/session-recording/](https://goteleport.com/docs/reference/architecture/session-recording/)
[26] Teleport Documentation. *Enhanced Session Recording for SSH with BPF* (2026) [https://goteleport.com/docs/enroll-resources/server-access/guides/bpf-session-recording/](https://goteleport.com/docs/enroll-resources/server-access/guides/bpf-session-recording/)

---

上一篇：[SEC-12｜主机与内核｜eBPF 运行时入侵检测与阻断：kprobe TOCTOU 绕过、LSM-BPF 同步拦截、Tetragon/Falco 性能预算与降噪](./12-ebpf-runtime-detection.md) · [目录](./README.md) · 下一篇：[SEC-14｜云原生与供应链｜Kubernetes 控制面安全加固：API Server 认证鉴权链、etcd 静态加密、Pod 安全标准与元数据 SSRF 封堵](./14-k8s-controlplane-security.md)
