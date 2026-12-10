# SEC-10｜主机与内核｜Linux 权限模型与最小特权：User Namespace 映射、SUID 提权面、Capabilities 拆解与 no_new_privs

> 🎯 **这篇文档解决什么问题**：即使上游服务配齐了 SPIFFE 工作负载身份（[SEC-07](./07-spiffe-zero-trust.md)）与 Vault 动态凭据（[SEC-09](./09-secrets-vault-ha.md)），一旦业务进程遭远程代码执行（RCE），攻击者立刻在容器或主机内寻找提权与逃逸跳板——镜像残留的 SUID `04000` 二进制（如 `pkexec` 或 `sudo`）可把低权进程瞬间拉回 `euid=0`；运维顺手追加的 `CAP_SYS_ADMIN`、`CAP_DAC_READ_SEARCH` 或 `CAP_BPF`（配合 `CAP_PERFMON`）即可等价宿主机 `root`；盲目裸开非特权 User Namespace 会把 `nf_tables` 等内核攻击面直接暴露给无特权负载；而 `runc` 在初始化交接瞬间的 `/proc/self/exe` 覆写与 `fd=7` 目录句柄泄漏更曾直接凿穿容器根边界。本文从内核 `struct cred` 出发，拆解 Linux DAC、Capabilities 五集合状态机、`PR_SET_NO_NEW_PRIVS` 单向锁、User Namespace 映射算术与容器逃逸机理。
>
> 使用方式：评审容器 `securityContext` 或排查 `EPERM` 报错先读「导读」与第 1–3 章；推进 Kubernetes `hostUsers: false` 隔离、Ubuntu 24.04 AppArmor UserNS 门禁或复盘 `runc` 逃逸看第 4–5 章；生产巡检与准入验收直接核对第 6 章的 12 条量化 Runbook。

## 导读 · 先给结论

把进程运行账号从 `root` 改成 `UID 1000` 远未完成最小特权收敛。Linux 内核访问裁决由四道串联关卡与多层命名空间共同决定，线上提权与逃逸事故集中出在四个盲区：

1. **传统 DAC 只管初始身份，残留 SUID 位与动态加载器漏洞随时重夺 `UID 0`**：内核 `struct cred` 维护 `ruid / euid / suid / fsuid` 四元组，VFS 鉴权只认 `fsuid` [[1]](https://docs.kernel.org/security/credentials.html) [[2]](https://man7.org/linux/man-pages/man7/credentials.7.html)。只要镜像未剥离 `04000` 位且未置 `no_new_privs=1`，`sudo`（`CVE-2021-3156`）[[4]](https://www.openwall.com/lists/oss-security/2021/01/26/3)、Polkit `pkexec`（`CVE-2021-4034`）[[5]](https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt) 或 `glibc` `ld.so`（`CVE-2023-4911`）[[6]](https://www.openwall.com/lists/oss-security/2023/10/03/2) 均可在数秒内令普通账号跃迁为 `euid=0`。
2. **Capabilities 并非半特权玩具，十余项特权位单独授予即等价宿主机 `root`**：Linux 6.x 定义 `41` 项 Capability（`0..40`）[[8]](https://man7.org/linux/man-pages/man7/capabilities.7.html)，Docker / containerd 默认保留 `14` 项 [[13]](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)。追加 `CAP_SYS_ADMIN`（`cgroup` `release_agent` 注入）[[10]](https://lwn.net/Articles/486306/) [[24]](https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/)、`CAP_DAC_READ_SEARCH`（`open_by_handle_at` Shocker 逃逸读穿 `/etc/shadow`）[[11]](http://stealth.openwall.net/xSports/shocker.c) 或 `CAP_BPF` + `CAP_PERFMON`（可加载跟踪程序读取内核内存）[[12]](https://lwn.net/Articles/820560/) 会破坏容器隔离。微服务应执行 `drop: ["ALL"]` 并监听 `≥ 1024` 的非特权端口（如 `8080`）将特权位压至 `0` 项 [[15]](https://kubernetes.io/docs/concepts/security/pod-security-standards/)。
3. **`PR_SET_NO_NEW_PRIVS`（`allowPrivilegeEscalation: false`）是阻断跨 `execve()` 提权的不可逆单向锁**：父进程调用 `prctl(38, 1)` 置位 `no_new_privs=1` 后，子孙进程永久继承且无法清零（传 `0` 返回 `EINVAL`）[[14]](https://docs.kernel.org/userspace-api/no_new_privs.html)，内核在 `execve()` 入口废止 `04000` / `02000` 变号并将文件 `fP` 钳制在旧允许集内。
4. **User Namespace 解耦容器伪 `root` 的同时会暴露内核网络栈，需叠加 AppArmor 门禁**：`uid_map` 将容器 `UID 0` 映射至宿主机 `131072..196607`（跨度 `65536`）可把逃逸进程困在低权空壳 [[17]](https://man7.org/linux/man-pages/man7/user_namespaces.7.html) [[18]](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)；但裸开 `unprivileged_userns=1` 会让任意进程自建子空间获取全量 `41` 项特权并触发 `nf_tables` 漏洞（`CVE-2024-1086`）提权宿主机 [[20]](https://pwning.tech/nftables/)。生产节点宜同步开启 Ubuntu `24.04` 的 `kernel.apparmor_restrict_unprivileged_userns=1` [[21]](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces)。

---

## 第 1 章 · Linux DAC 凭据四元组与 SUID 历史提权面

工作负载发起 `openat()`、`kill()` 或 `mount()` 陷入内核态时，VFS 与子系统入口按固定顺序串联执行四道裁决关卡 [[1]](https://docs.kernel.org/security/credentials.html) [[3]](https://man7.org/linux/man-pages/man7/path_resolution.7.html)。

![内核四层访问裁决串联执行，传统 DAC 仅守首道门](assets/10-linux-dac-capabilities/fig-01.svg)

请求先经 `no_new_privs=1` 与 Seccomp-BPF（Docker 默认配置文件在 `300+` 个系统调用中禁用约 `44` 个，见 [SEC-11](./11-lsm-selinux-seccomp.md)）做入口过滤；再进入 `fs/namei.c:generic_permission()` 核对传统 DAC 凭据与目标 Inode 的 `12-bit` 模式位；若 DAC 拒绝，内核调用 `ns_capable()` / `capable()` 检查 `41` 项 Capabilities 有效掩码决定是否特权豁免；前三关放行后，最终由 `security_inode_permission()` 触发 SELinux、AppArmor、Landlock 或 LSM-BPF（见 [SEC-12](./12-ebpf-runtime-detection.md)）终审 [[1]](https://docs.kernel.org/security/credentials.html)。注意布尔关系：Capabilities 对 DAC 是「或」豁免，而 LSM / Seccomp 对前序结果是「与」交集（任一拒止即返回 `EACCES` / `EPERM`）。

### 1.1 `struct cred` 写时复制凭据与 `ruid / euid / suid / fsuid`

内核 `task_struct` 通过 RCU 只读指针 `const struct cred __rcu *cred` 引用权限凭据 [[1]](https://docs.kernel.org/security/credentials.html)。每次 `setresuid()`、`capset()` 或 `execve()` 变更权限时，内核调用 `prepare_creds()` 拷贝新副本并经 `commit_creds()` 原子替换指针，消除多线程并发改写竞态。进程自主身份由四组 UID（及对称四组 GID 与 `groups[]` 附属组）构成 [[2]](https://man7.org/linux/man-pages/man7/credentials.7.html)：

- **真实用户 ID（`ruid`）**：标识启动者身份，用于进程间信号（`kill()`）与 `/proc/<pid>/` 访问校验。
- **有效用户 ID（`euid`）**：决定非文件系统子系统（共享内存、调度优先级、网络控制）的有效身份；执行 SUID 程序时切换为文件属主 UID。
- **保存的设置用户 ID（`suid`）**：留存 `execve()` 时的特权快照。特权服务若要永久降权，需调用 `setresuid(uid, uid, uid)` 同时覆盖三者；若仅调 `seteuid(uid)` 漏改 `suid`，被注入代码只需一行 `seteuid(0)` 即可恢复 `euid=0` [[2]](https://man7.org/linux/man-pages/man7/credentials.7.html)。
- **文件系统用户 ID（`fsuid`）**：VFS 层文件打开、读写与目录遍历唯一核对的身份标识 [[2]](https://man7.org/linux/man-pages/man7/credentials.7.html)。常规态内核保持 $`\text{fsuid} = \text{euid}`$ 同步，用户态文件服务可通过 `setfsuid()` 单独切换磁盘鉴权身份。

磁盘 Inode 的 `i_mode` 低 `12-bit` 由高位 `3-bit` 特殊控制位与低位 `9-bit` `u/g/o` 访问位拼成 [[3]](https://man7.org/linux/man-pages/man7/path_resolution.7.html)：

$$
\text{mode}_{12} = \underbrace{b_{11}(\text{SUID } 04000) \;\Vert\; b_{10}(\text{SGID } 02000) \;\Vert\; b_{9}(\text{Sticky } 01000)}_{\text{3-bit 特殊控制位}} \;\Vert\; \underbrace{\text{rwx}_{\text{user}} \;\Vert\; \text{rwx}_{\text{group}} \;\Vert\; \text{rwx}_{\text{other}}}_{\text{9-bit 基础访问位 (0777)}}
$$

可执行文件带 `04000`（`S_ISUID`）时，`execve()` 将子进程 `euid / suid / fsuid` 切换为文件属主（常为 `UID 0`）；`02000`（`S_ISGID`）切换 `egid` 或令目录新建文件继承父组；`01000`（`S_ISVTX`）用于 `/tmp`（`1777`），限制仅文件属主、目录属主或 `CAP_FOWNER` 持有者可删除重命名。线上直接读 `/proc/<pid>/status` 即可核查四元组与 SUID 暴露面：

```bash
# 核查进程四元组 UID/GID (Real / Effective / Saved / Filesystem)、附属组与 NoNewPrivs
awk '/^(Name|Uid|Gid|Groups|NoNewPrivs):/' /proc/self/status
# Uid: 1000 1000 1000 1000 | Gid: 1000 1000 1000 1000 | Groups: 4 24 27 1000 | NoNewPrivs: 0

# 扫描本地磁盘全部带 SUID (04000) 或 SGID (02000) 的可执行文件
find / -xdev -type f \( -perm -04000 -o -perm -02000 \) -printf "%m %u:%g %s %p\n" 2>/dev/null | sort -k4
```

排障时注意核查 `Groups`：若 Dockerfile 仅写 `USER 1000` 而漏设 `runAsGroup`，容器进程默认落入 `GID 0`（`root` 组），或残留 `shadow`、`docker` 附属组，对 `0640` / `0660` 组可读写敏感资源照样能越权访问 [[16]](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)。

### 1.2 【公开事件·审计报告】SUID 十年提权高发区：Baron Samedit、PwnKit 与 Looney Tunables

SUID 制造了高风险的跨域信任断层：低权调用者完全控制 `argv[]`、`envp[]`、`cwd`、文件描述符与 `rlimit`，而目标程序及其链接的 `ld.so`、`libc.so.6`、NSS 与 `iconv` 模块从首条指令起就运行在 `euid=0` 特权下 [[5]](https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt) [[6]](https://www.openwall.com/lists/oss-security/2023/10/03/2)。

![默认安装的 SUID 二进制十年间反复成为本机提权跳板](assets/10-linux-dac-capabilities/fig-02.svg)

`2021–2026` 年间四起典型本地提权漏洞全部命中这一断层：

1. **`sudo` Baron Samedit（`CVE-2021-3156`，`2021.01`）**：潜伏 `10 年`。执行 `sudoedit -s '\'` 以单反斜杠结尾时，`set_cmnd()` 越过 `\0` 将后续环境变量拷入堆缓冲区，无需 `/etc/sudoers` 授权即可覆写 NSS `service_user` 加载恶意库夺取 `euid=0` [[4]](https://www.openwall.com/lists/oss-security/2021/01/26/3)。
2. **Polkit `pkexec` PwnKit（`CVE-2021-4034`，`2022.01`）**：潜伏 `12 年`。攻击者直接调 `execve("/usr/bin/pkexec", {NULL}, envp)` 令 `argc=0`；因栈上 `argv[]` 紧邻 `envp[]`，`pkexec` 遍历 `argv[1]` 时越界读写 `envp[0]`，将本该被安全模式剥离的 `GCONV_PATH=.` 重新写回环境表，触发 `iconv_open()` 以 `euid=0` 执行恶意 `.so` [[5]](https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt)。
3. **`glibc` `ld.so` Looney Tunables（`CVE-2023-4911`，`2023.10`）**：动态链接器在进入 `main()` 前解析 `GLIBC_TUNABLES` 重复键值时未递增源指针，越界覆写 `link_map` 的 `DT_RPATH` 搜索路径，令默认安装的绝大多数 SUID-root 程序（如 `/usr/bin/su`）沦为夺取 `UID 0` 的跳板（`sudo` 因自带 `RUNPATH` 等少数程序例外） [[6]](https://www.openwall.com/lists/oss-security/2023/10/03/2)。
4. **`glibc` syslog 堆溢出（`CVE-2023-6246`，`2024.01`）**：`__vsyslog_internal()` 处理超 `1024 B` 的 `argv[0]` 时触发堆越界写，Qualys 以 SUID 程序 `su` 为跳板在 Fedora 38 默认安装上完成本地提权 [[7]](https://www.qualys.com/2024/01/30/cve-2023-6246/syslog.txt)。

工程防线需双管齐下：构建期剥离业务镜像全部 `04000` / `02000` 位，运行期置位内核 `no_new_privs=1`。

---

## 第 2 章 · POSIX Capabilities 五集合状态机与伪最小特权陷阱

为破除 `euid == 0` 的全能耦合，Linux 将超级用户特权拆分为独立布尔位标志 [[8]](https://man7.org/linux/man-pages/man7/capabilities.7.html)。截至 Linux 6.x，`CAP_LAST_CAP` 为 `40`，全集共 `41` 项 Capability（编号 `0..40`），以 `64-bit` 掩码存储，满集为 `0x000001ffffffffff`（$`2^{41} - 1`$）。

### 2.1 五集合状态机与 `execve()` 位运算跃迁公式

内核为每个线程维护五个 `64-bit` 位掩码，每次 `execve()` 时由 `cap_bprm_creds_from_file()` 重算 [[8]](https://man7.org/linux/man-pages/man7/capabilities.7.html) [[9]](https://lwn.net/Articles/636533/)：

- **允许集（`CapPrm`，$`P_{\text{perm}}`$）**：线程可激活的特权上限池，可单向丢弃但不可凭空自增。
- **有效集（`CapEff`，$`P_{\text{eff}}`$）**：内核 `capable()` / `ns_capable()` 鉴权唯一核查的活动集，恒满足 $`P_{\text{eff}} \subseteq P_{\text{perm}}`$。
- **可继承集（`CapInh`，$`P_{\text{inh}}`$）**：仅与可执行文件扩展属性 `security.capability` 的 $`F_{\text{inh}}`$ 按位求交时生效；普通无扩展属性程序满足 $`F_{\text{inh}} = 0`$，单独置 `CapInh` 求交后仍为 `0` [[8]](https://man7.org/linux/man-pages/man7/capabilities.7.html)。
- **边界集（`CapBnd`，$`P_{\text{bnd}}`$）**：单向裁剪天花板。容器运行时借其锁死容器可经文件扩展属性或 Root 模拟获取的最大特权上限。
- **环境集（`CapAmb`，$`P_{\text{amb}}`$，Linux 4.3+）**：非 `root` 进程跨 `execve()` 向普通二进制传递特权的唯一合法通道，恒满足 $`P_{\text{amb}} \subseteq (P_{\text{perm}} \cap P_{\text{inh}})`$；一旦目标文件带 SUID/SGID 或任何 `security.capability` 扩展属性，内核自动令新进程 $`P'_{\text{amb}} = 0`$ 防环境污染 [[9]](https://lwn.net/Articles/636533/)。

![execve 按五集合位运算重算特权，Bounding 锁死天花板](assets/10-linux-dac-capabilities/fig-03.svg)

记文件扩展属性允许集为 $`F_{\text{perm}}`$（`fP`）、可继承集为 $`F_{\text{inh}}`$（`fI`）、有效开关位为 `1` 位布尔值 $`F_{\text{eff}} \in \{0, 1\}`$（`fE`），跨越 `execve()` 的凭据跃迁方程为 [[8]](https://man7.org/linux/man-pages/man7/capabilities.7.html)：

$$
\begin{aligned}
P'_{\text{amb}} &= \begin{cases} 0, & \text{若文件带 SUID/SGID 位或 } F_{\text{perm}} \cup F_{\text{inh}} \neq \varnothing \\ P_{\text{amb}}, & \text{普通无扩展属性文件} \end{cases} \\[4pt]
P'_{\text{perm}} &= (P_{\text{inh}} \cap F_{\text{inh}}) \;\cup\; (F_{\text{perm}} \cap P_{\text{bnd}}) \;\cup\; P'_{\text{amb}} \\[4pt]
P'_{\text{eff}} &= \begin{cases} P'_{\text{perm}}, & \text{若 } F_{\text{eff}} = 1 \\ P'_{\text{amb}}, & \text{若 } F_{\text{eff}} = 0 \end{cases}, \qquad P'_{\text{inh}} = P_{\text{inh}}, \quad P'_{\text{bnd}} = P_{\text{bnd}}
\end{aligned}
$$

当新进程 `euid == 0` 或 `ruid == 0`（且未置 `SECBIT_NOROOT`）时，内核启用 Root 模拟令虚拟文件集 $`F_{\text{perm}} = F_{\text{inh}} = \text{ALL}`$，且仅当 `euid == 0` 时令 $`F_{\text{eff}} = 1`$，代入上式得 $`P'_{\text{perm}} = P_{\text{inh}} \cup P_{\text{bnd}}`$——因此容器内 `UID 0` 进程拿到的有效特权严格受限于运行时预设的 `CapBnd`（Docker / containerd 默认 `14` 项，掩码 `0x00000000a80425fb`）[[13]](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)。下面用 `capsh` 与 `getpcaps` 实操解码并验证 Ambient 传递：

```bash
# 1. 解码容器默认 14 项掩码与 Linux 6.x 全量 41 项掩码
capsh --decode=00000000a80425fb
capsh --decode=000001ffffffffff

# 2. 查看线上进程实时五集合掩码与可读文本
grep '^Cap' /proc/$(pgrep -n nginx)/status && getpcaps $(pgrep -n nginx)

# 3. 通过 Ambient 集令非特权账号跨 execve 仅携带 10 号位 CAP_NET_BIND_SERVICE
sudo capsh --caps="cap_net_bind_service+eip cap_setpcap,cap_setuid,cap_setgid+ep" \
  --keep=1 --user=nobody --addamb=cap_net_bind_service \
  -- -c 'grep -E "^(Uid|Cap)" /proc/self/status'
```

### 2.2 伪最小特权陷阱：单点即可等价宿主机 `root` 的高危 Capability

运维评审中最常见的误区是「没开 `privileged: true`，只加了 `1` 个 Capability 就很安全」。在共享宿主机 User Namespace（`hostUsers: true`）的容器内，以下高频特权位单独授予即具备确定性逃逸或全机渗透原语 [[10]](https://lwn.net/Articles/486306/) [[24]](https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/)：

![高危 Capability 单独授予即可等价宿主机 root 权限](assets/10-linux-dac-capabilities/fig-04.svg)

1. **`CAP_SYS_ADMIN`（编号 `21`，`0x200000`）**：覆盖 `mount()`、`setns()` 等大量内核特权分支（Linux 3.2 源码 `1167` 处能力检查中有 `451` 处是它）[[10]](https://lwn.net/Articles/486306/)。在容器内以 `root` 运行、无 AppArmor/SELinux 拦截且可读写挂载 cgroup v1 的容器中，攻击者执行 `mount -t cgroup -o rdma cgroup /tmp/cgrp` 建子组置 `notify_on_release=1`，从 `/etc/mtab` 读取当前容器 OverlayFS `upperdir` 宿主机路径写入 `release_agent` 并令子组进程归零，宿主机内核即在 `init_nsproxy` 以真实 `UID 0` 执行该脚本完成逃逸 [[24]](https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/)。
2. **`CAP_DAC_READ_SEARCH`（编号 `2`，`0x4`）**：除豁免读检查外，它还是系统调用 `open_by_handle_at(2)` 的唯一门禁 [[11]](http://stealth.openwall.net/xSports/shocker.c)。`shocker.c`（在 Docker 0.11、ext4 上测试）打开容器内来自宿主机文件系统的 `/.dockerinit` 取得挂载句柄，构造目标 Inode 为 `2`（ext2/3/4 根目录 `/` 的 Inode 恒为 `2`，XFS 的根 Inode 号由超级块 `sb_rootino` 记录，不是固定的 `2`）的 `file_handle` 调用 `open_by_handle_at()`，即可越过 `pivot_root` 直接拿到宿主机 `/` 句柄，读穿 `/etc/shadow` 与 kubelet 私钥 [[11]](http://stealth.openwall.net/xSports/shocker.c)。
3. **`CAP_BPF`（编号 `39`）与 `CAP_PERFMON`（编号 `38`）**：Linux 5.8 拆分自 `CAP_SYS_ADMIN` [[12]](https://lwn.net/Articles/820560/)，但二者组合可挂载 `kprobe` 并调 `bpf_probe_read_kernel()` / `bpf_probe_read_user()` 无视 Namespace 嗅探同节点所有 Pod 的 TLS 明文与密钥内存（详见 [SEC-12](./12-ebpf-runtime-detection.md)），禁止授予普通业务 Pod。
4. **`CAP_SYS_MODULE`（`16`）、`CAP_SYS_RAWIO`（`17`）、`CAP_SYS_PTRACE`（`19`）与 `CAP_NET_ADMIN`（`12`）**：分别允许加载 `.ko` 内核 Rootkit、读写 `/dev/mem` 物理页、配合 `hostPID` 注入宿主机进程，以及配合 `hostNetwork` 劫持整机路由表。
5. **默认 `14` 项中的 `CAP_NET_RAW`（编号 `13`，`0x2000`）与 `CAP_NET_BIND_SERVICE`（编号 `10`，`0x400`）**：`CAP_NET_RAW` 可构造二层帧发起同节点 ARP 欺骗，应全量剔除并改配 `sysctl net.ipv4.ping_group_range="0 2147483647"` 支持无特权 ICMP；业务服务改绑 `8080`+ 高位端口经 Service 转发，即可连 `10` 号位一并清零 [[15]](https://kubernetes.io/docs/concepts/security/pod-security-standards/)。

---

## 第 3 章 · `PR_SET_NO_NEW_PRIVS` 单向锁与 K8s 零特权 Pod 契约

既然镜像易残留 SUID `04000` 程序、文件扩展属性又能在 `execve()` 注入 `fP` 特权，能否在内核层拉下一道总闸，确保子孙进程跨 `execve()` 永远无法获得高于父进程现有的任何权限？Linux 3.5 引入的 `PR_SET_NO_NEW_PRIVS`（`prctl` 编号 `38`）正是这道不可逆单向锁 [[14]](https://docs.kernel.org/userspace-api/no_new_privs.html)。

### 3.1 `task_no_new_privs` 内核不可逆语义与 Seccomp 联动机制

早期 Linux 禁止普通用户（`UID 1000`）自行挂载 Seccomp-BPF 过滤器，是因为局部阉割系统调用反而会诱发提权：若攻击者安装规则令 `setuid()` 静默返回 `0`（假装成功却不降权），再 `execve()` 启动一个完成初始化后准备 `setuid()` 降回普通用户的 SUID `root` 工具，后者就会在不知情中以 `euid=0` 执行用户命令 [[14]](https://docs.kernel.org/userspace-api/no_new_privs.html)。

当进程调用 `prctl(38, 1, 0, 0, 0)` 置位 `PFA_NO_NEW_PRIVS`（`/proc/<pid>/status` 显示 `NoNewPrivs: 1`）后，内核施加四条不变量 [[14]](https://docs.kernel.org/userspace-api/no_new_privs.html)：

![no_new_privs 单向锁在 execve 入口永久剥夺提权增益](assets/10-linux-dac-capabilities/fig-05.svg)

1. **全树继承且永久不可逆**：`fork()` / `clone()` 子线程与子进程全量复制该位，跨 `execve()` 持续保留；即便持有 `CAP_SYS_ADMIN`，调用 `prctl(38, 0, ...)` 清零也会被直接拒绝并返回 `-EINVAL` [[14]](https://docs.kernel.org/userspace-api/no_new_privs.html)。
2. **`execve()` 入口废止 SUID / SGID**：`fs/exec.c:bprm_fill_uid()` 检测到该位为真时，直接跳过 Inode `04000` 与 `02000` 变号逻辑，新进程 `euid` / `egid` 保持不变——即使镜像残留漏洞版 `pkexec`（`CVE-2021-4034`）或 `sudo`（`CVE-2021-3156`），`UID 65532` 执行后也不会变成 `euid=0`。
3. **文件 Capabilities 钳制在旧集合内**：`no_new_privs=1` 对 `execve()` 允许集追加按位与钳制：

$$
P'_{\text{perm}}\big|_{\text{NNP}=1} = \Bigl((P_{\text{inh}} \cap F_{\text{inh}}) \;\cup\; (F_{\text{perm}} \cap P_{\text{bnd}})\Bigr) \;\cap\; P_{\text{perm}} \;\cup\; P'_{\text{amb}}
$$

   对已 `drop: ["ALL"]` 令 $`P_{\text{perm}} = P_{\text{inh}} = P_{\text{amb}} = 0`$（`0x0`）的容器，即便执行带 `cap_sys_admin+ep` 的文件，新允许集恒为 `0x0` [[8]](https://man7.org/linux/man-pages/man7/capabilities.7.html) [[14]](https://docs.kernel.org/userspace-api/no_new_privs.html)。
4. **解锁非特权沙箱自限**：因后续 `execve()` 无提权可能，内核允许置位 `no_new_privs=1` 的普通进程免 `CAP_SYS_ADMIN` 直接挂载 `seccomp()` 或 `landlock_restrict_self()` 过滤器（见 [SEC-11](./11-lsm-selinux-seccomp.md)）[[14]](https://docs.kernel.org/userspace-api/no_new_privs.html)。

### 3.2 Kubernetes `allowPrivilegeEscalation` 陷阱与零特权四件套

Kubernetes `securityContext.allowPrivilegeEscalation` 对应 OCI `noNewPrivileges`，但未显式配置时默认值为 `true`（即 `NoNewPrivs: 0`） [[16]](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)。且单配 `runAsNonRoot` 防不住 SUID 跳回 `UID 0`，单配 `drop: ["ALL"]` 防不住 `UID 0` 篡改容器内程序，漏配只读根盘则放任攻击者落地利用载荷。生产 Pod 宜按 PSS `Restricted` 标准（非 root、`drop: ["ALL"]`、禁止提权、`RuntimeDefault` Seccomp）再叠加 PSS 未要求的只读根盘，同时配置四道独立开关 [[15]](https://kubernetes.io/docs/concepts/security/pod-security-standards/)：

![生产工作负载零特权收敛必须同时锁死四道独立开关](assets/10-linux-dac-capabilities/fig-06.svg)

可直接纳入 Helm 模板与准入门禁（见 [SEC-15](./15-admission-webhook-resilience.md)）的标准配置如下：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: prod-trade
spec:
  replicas: 3
  selector:
    matchLabels: { app: checkout-api }
  template:
    metadata:
      labels: { app: checkout-api }
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true                       # 启动前校验非 UID 0
        runAsUser: 65532                         # 固定低权运行账号
        runAsGroup: 65532                        # 阻断默认落入 GID 0
        fsGroup: 65532
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: api
          image: registry.example.com/trade/checkout-api:v2.4.1
          ports:
            - containerPort: 8080                # ≥ 1024 的端口免除 10 号位特权
          securityContext:
            allowPrivilegeEscalation: false      # 内核置 NoNewPrivs: 1
            readOnlyRootFilesystem: true         # 锁死根层阻断篡改与落地
            capabilities:
              drop: ["ALL"]                      # 剥离 14 项默认特权令 CapEff=0x0
          volumeMounts:
            - { name: tmp-vol, mountPath: /tmp }
      volumes:
        - name: tmp-vol
          emptyDir: { medium: Memory, sizeLimit: 64Mi }
```

在宿主机侧抽检容器主进程 `/proc/<pid>/status`，即可一行验证四道锁全部生效：

```bash
PID=$(crictl inspect --output go-template --template '{{.info.pid}}' "$CONTAINER_ID")
awk '/^(Uid|Gid|Groups|NoNewPrivs|CapEff|CapBnd):/' "/proc/${PID}/status"
# 达标输出：Uid/Gid 全 65532 | Groups: 65532 | NoNewPrivs: 1 | CapEff/CapBnd: 0000000000000000
```

---

## 第 4 章 · User Namespace 映射算术与内核提权攻击面悖论

对于需要以容器内 `UID 0` 运行的构建沙箱或遗留系统组件，传统 `hostUsers: true` 让容器 `UID 0` 直接等价宿主机真实 `UID 0`，一旦逃逸即接管整机 [[17]](https://man7.org/linux/man-pages/man7/user_namespaces.7.html) [[18]](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)。User Namespace（`CLONE_NEWUSER`）在内核数据结构层将二者解耦。

### 4.1 `uid_map` 线性区间映射算术与 `ns_capable()` 边界

每个 User Namespace 维护 `/proc/<pid>/uid_map` 与 `gid_map`（最多 `340` 条映射行），每行格式为 `ns_id_start host_id_start length` [[17]](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)。给定内层起点 $`U_{\text{ns},0}`$、宿主机起点 $`U_{\text{host},0}`$ 与跨度 $`L`$，容器内身份 $`u_{\text{ns}}`$ 对应的宿主机真实 `kuid_t` 为：

$$
u_{\text{host}} = U_{\text{host},0} + (u_{\text{ns}} - U_{\text{ns},0}), \qquad \forall\, u_{\text{ns}} \in [U_{\text{ns},0},\; U_{\text{ns},0} + L - 1]
$$

未落入映射区间的宿主机文件（如属主为宿主机 `UID 0` 的 `/etc/shadow`）在容器内 `stat()` 时被折叠为 `overflowuid`（`65534` `nobody`）。按多数 Linux 发行版主机账号落在 `0..65535` 的惯例以 `65536`（$`2^{16}`$）为宽度切分，Kubernetes `KEP-127`（`spec.hostUsers: false`，K8s 1.30 Beta、1.33 默认启用）避开主机 `0..65535`，为每个 Pod 分配互不重叠的 `65536` 独立段 [[18]](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/) [[19]](https://rootlesscontaine.rs/how-it-works/userns/)：

- 例如映射 `0  131072  65536`（区间 `131072..196607`，kubelet 要求段起点是 `65536` 的整数倍）：容器内 `UID 0` 在宿主机上仅是无特权空壳 `UID 131072`。单机并发 `250` 个隔离 Pod 仅耗用 $`250 \times 65536 = 16,384,000`$ 个 ID，约占 `32-bit` `uid_t` 空间的 `0.38%`，且跨 Pod 区间物理零交集 [[18]](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)。
- **全局与局部特权一分为二**：涉及加载内核模块（`CAP_SYS_MODULE`）、改系统时钟或操作物理网卡的全局路径调用 `capable(cap)`（校验宿主机 `init_user_ns`），对子 UserNS 进程恒定 `100%` 拒止；而子命名空间自有的虚拟网络/挂载仅校验 `ns_capable(ns->user_ns, cap)` [[17]](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)。配合 idmap 挂载（`MOUNT_ATTR_IDMAP` 自 Linux 5.12 引入，但 tmpfs 到 6.3 才支持，Kubernetes 文档据此要求实际至少 Linux 6.3）实时映射，无需慢速递归 `chown` 镜像层 [[18]](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)。

### 4.2 非特权 UserNS 暴露内核攻击面与 Ubuntu 24.04 AppArmor 收敛

既然 UserNS 如此有效，为何不能在所有服务器上无条件裸开 `unprivileged_userns=1`？因为任意非特权 UserNS 是近年 Linux 内核本地提权（LPE）漏洞的高频前置放大器 [[20]](https://pwning.tech/nftables/) [[21]](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces)。

![受控 UserNS 将容器伪 root 压成宿主机 131072 低权号](assets/10-linux-dac-capabilities/fig-07.svg)

一旦裸开 `unprivileged_userns_clone=1` 且缺少系统调用或 LSM 门禁，原本 `CapEff = 0x0` 的低权进程（如 `UID 1000`）只需执行一行 `unshare(CLONE_NEWUSER | CLONE_NEWNET)`，就能在新建子空间内合法获得全量 `41` 项 Capability（`0x1ffffffffff`），从而直接跨过 `ns_capable(net->user_ns, CAP_NET_ADMIN)` 门槛触达宿主机共享内核的 `nf_tables` 与流量分类器代码。典型如 `2024` 年公开的 `CVE-2024-1086`：攻击者在自建子空间内经 Netlink 向 `nft_verdict_init()` 注入畸形 `NF_DROP` 触发双重释放（UAF），篡改页表直取宿主机真实 `UID 0` [[20]](https://pwning.tech/nftables/)。

![从特权容器到零特权 Pod 将有效 Capability 从 41 项压至 1 项](assets/10-linux-dac-capabilities/fig-08.svg)

如上图所示，工程实践是在把业务 Pod 有效特权从 `41` 项（及默认 `14` 项、`systemd` 加固单元 `3` 项）压至网关 `1` 项乃至微服务 `0` 项的同时，实施受控映射 + 创建者白名单：容器侧靠 `RuntimeDefault` Seccomp 拦截嵌套 `unshare`；宿主机侧启用 Ubuntu `24.04` LTS 默认开启的 `sysctl kernel.apparmor_restrict_unprivileged_userns=1`，未受 AppArmor 约束的非特权进程仍能创建 UserNS，但默认配置会拒绝它在子空间内使用任何 Capability；只有带显式 `userns,` 规则的 AppArmor 配置（发行版为常见应用和框架预置）才完整放行 [[25]](https://discourse.ubuntu.com/t/noble-numbat-release-notes/39890) [[21]](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces)：

```bash
# 核验容器 uid_map (0 -> 131072, 跨度 65536) 并开启 Ubuntu 24.04 AppArmor UserNS 门禁
cat "/proc/$(pgrep -n my-container-proc)/uid_map"
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1
unshare -Ur id   # 未受约束的进程能建 UserNS，但子空间内的 Capability 被默认 AppArmor 配置拒绝
```

---

## 第 5 章 · 容器运行时 `runc` 逃逸机理复盘：`CVE-2019-5736` 与 `CVE-2024-21626`

低层运行时 `runc` 以宿主机真 `root` 身份跨入容器命名空间移交控制权的那几毫秒里，一旦 `/proc` 魔术符号链接或未关闭的文件描述符泄漏进容器，隔离墙便会被直接击穿 [[22]](https://www.openwall.com/lists/oss-security/2019/02/11/2) [[23]](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)。

![runc 两代经典逃逸均借 /proc 伪文件跨出容器根边界](assets/10-linux-dac-capabilities/fig-09.svg)

### 5.1 【厂商公告】`CVE-2019-5736`：借 `/proc/self/exe` 覆写宿主机 `/usr/bin/runc`

`2019` 年披露的 `CVE-2019-5736` 利用了 `/proc/<pid>/exe` 在 VFS 层无视 `pivot_root` 直接指向底层磁盘 Inode 的魔术链接特性 [[22]](https://www.openwall.com/lists/oss-security/2019/02/11/2)：攻击者将容器入口或 `/bin/sh` 篡改为 `#!/proc/self/exe`；当运维执行 `runc exec` 入容器时，内核在容器内把宿主机 `/usr/bin/runc` 重新执行了一遍；容器内监控进程趁其运行先以只读 `O_RDONLY` 打开 `/proc/<runc-pid>/exe` 占住句柄（避开 `ETXTBSY` 写互斥锁），待 `runc` 退出释放执行锁瞬间改用 `O_WRONLY | O_TRUNC` 打开残留句柄覆写宿主机 `/usr/bin/runc` [[26]](https://blog.dragonsector.pl/2019/02/cve-2019-5736-escape-from-docker-and.html)。

`runc` 的补丁在进入容器前调用 `memfd_create()` 将自身拷入匿名内存，并用 `fcntl(F_ADD_SEALS, F_SEAL_WRITE | ...)` 打上内核防写铅封后从内存克隆体自执行，切断磁盘 Inode 引用 [[22]](https://www.openwall.com/lists/oss-security/2019/02/11/2)。若节点同时开启了第 4 章的 UserNS（容器 `UID 0` 映射为宿主机 `131072`），即便未打补丁也会在写打开宿主机 `root` 属主的 `/usr/bin/runc` 时被 DAC 拦截。

### 5.2 【厂商公告】`CVE-2024-21626`（Leaky Vessels）：漏标 `O_CLOEXEC` 的 `fd=7` 句柄逃逸

`2024` 年披露的 `CVE-2024-21626`（`GHSA-xr7r-f8xq-vfvv`，影响 `runc <= 1.1.11`）源于 `runc` 打开宿主机 `/sys/fs/cgroup` 目录获取句柄（常为 `fd=7`）时漏标 `O_CLOEXEC` [[23]](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)。恶意镜像只需声明 `WORKDIR /proc/self/fd/7`，`runc` 在 `pivot_root` 后、`execve()` 关闭句柄前执行 `chdir("/proc/self/fd/7")`，令子进程工作目录直接落到宿主机真实 `/sys/fs/cgroup` 树上，启动后 `cd ../../../..` 即可读写宿主机根目录 `/`。`runc 1.1.12` 补齐了全路径 `O_CLOEXEC`、`chdir` 后挂载域校验，在 `runc init` 最后阶段、`execve()` 之前关闭全部内部句柄，并在执行 `runc init` 前把所有非 stdio 文件标为 `O_CLOEXEC`（公告建议其他运行时考虑 `close_range(3, UINT_MAX, CLOSE_RANGE_CLOEXEC)`） [[23]](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)。

---

## 第 6 章 · Runbook：Linux 权限收敛、Capabilities 裁剪与容器运行时加固清单

节点验收、准入评审或处置疑似容器提权告警时，逐项核对以下 12 条量化门禁：

- [ ] **业务镜像 SUID / SGID 清零扫描**：在镜像构建末尾执行 `find / -xdev -type f \( -perm -04000 -o -perm -02000 \) | wc -l`；判定阈值：业务镜像命中数 `= 0`；超标则执行 `chmod a-s` 剥离或切换 Distroless 底座。
- [ ] **宿主机历史 SUID 提权补丁核验**：检查节点 `sudo`、`polkit` 与 `glibc` 版本；判定阈值：已修复 `CVE-2021-3156`、`CVE-2023-4911` 与 `CVE-2023-6246`，无头服务器卸载 `polkit` 或 `chmod 0755 /usr/bin/pkexec` 消除 `CVE-2021-4034`。
- [ ] **进程四元组 UID / GID 与附属组巡检**：抽检 `awk '/^(Uid|Gid|Groups):/' /proc/<pid>/status`；判定阈值：业务容器四元 `Uid` / `Gid >= 1000`（推荐 `65532`），`Groups` 不含 `0`、`shadow`（`42`）或 `docker`；漏配则补齐 `runAsGroup: 65532`。
- [ ] **有效 Capabilities 清零与高位端口核查**：核查业务进程 `CapEff` 与监听端口；判定阈值：普通微服务监听 `>= 1024`（如 `8080`）且 `CapEff = 0000000000000000`（`0` 项），网关最多仅留 `0000000000000400`（`1` 项 `CAP_NET_BIND_SERVICE`），禁止裸留默认 `14` 项（`00000000a80425fb`）。
- [ ] **等价 `root` 高危特权位红线拦截**：扫描集群 `privileged: true` 或追加 `SYS_ADMIN`、`DAC_READ_SEARCH`、`DAC_OVERRIDE`、`BPF`、`SYS_MODULE`、`SYS_RAWIO`、`SYS_PTRACE` 的 Pod；判定阈值：业务命名空间命中数 `= 0`。
- [ ] **无特权 ICMP 替代 `CAP_NET_RAW`**：清查存量容器 `NET_RAW` 位；判定阈值：保留数 `= 0`，确需 `ping` 诊断则改配 `net.ipv4.ping_group_range="0 2147483647"` 后剔除 `NET_RAW`。
- [ ] **`NoNewPrivs: 1` 全覆盖门禁**：核查容器 `/proc/<pid>/status` 中 `NoNewPrivs` 值；判定阈值：业务 Pod 为 `1` 的覆盖率 `= 100%`，准入层拦截未显式设 `allowPrivilegeEscalation: false` 的工作负载。
- [ ] **只读根盘与 `emptyDir` 限额检查**：核查 `readOnlyRootFilesystem` 与临时卷；判定阈值：无状态服务 `100%` 开启只读根盘，`/tmp` 内存 `emptyDir` 设 `sizeLimit`（如 `64Mi`）。
- [ ] **K8s `hostUsers: false` 映射隔离验收**：在 K8s `>= 1.30`（Linux `>= 6.3`）节点对容器内 `UID 0` 负载开启 `hostUsers: false`；判定阈值：`/proc/<pid>/uid_map` 映射宿主机起点 `>= 65536` 且为 `65536` 的整数倍（如 `131072..196607` 共 `65536` 个 ID）。
- [ ] **宿主机非特权 UserNS 攻击面收敛**：核查节点 `sysctl`；判定阈值：无需 UserNS 的节点设 `kernel.unprivileged_userns_clone=0`；启用 UserNS 的 Ubuntu `24.04`+ 节点设 `kernel.apparmor_restrict_unprivileged_userns=1` 并配齐 `RuntimeDefault` Seccomp。
- [ ] **`runc` 版本与泄漏句柄巡检**：全节点执行 `runc --version`；判定阈值：`runc >= 1.1.12`（修复 `CVE-2019-5736` 与 `CVE-2024-21626`），抽检容器 `/proc/<pid>/fd` 零宿主机目录句柄残留。
- [ ] **宿主机 `systemd` 守护进程沙箱评分**：对节点 Agent 执行 `systemd-analyze security <unit>.service`；判定阈值：暴露分 `< 3.0`（systemd 评级为 `OK`，`SAFE` 需 `< 1.0`），配齐 `NoNewPrivileges=yes`、`RestrictNamespaces=yes` 且 `CapabilityBoundingSet <= 3` 项。

---

## 延伸阅读

- 完成 DAC、Capabilities 与 `NoNewPrivs` 收敛后，如何用 SELinux、AppArmor、Seccomp-BPF（将 `300+` 个系统调用压至数十个）与 Landlock 进一步锁死内核边界，紧接着读下一篇 [SEC-11｜强制访问控制与系统调用过滤](./11-lsm-selinux-seccomp.md)。
- 如何在内核态用 LSM-BPF 与 Tetragon 实时捕获进程 `struct cred` 异常提权与容器逃逸，见 [SEC-12｜eBPF 运行时入侵检测与阻断](./12-ebpf-runtime-detection.md)；宿主机运维如何以 SSH CA 短期证书与 JIT 临时提权替代静态 `sudo`，见 [SEC-13｜生产运维访问与不可篡改审计](./13-bastion-ssh-audit.md)；集群准入拦截见 [SEC-15｜准入控制护栏与防死锁设计](./15-admission-webhook-resilience.md)。
- 容器底层 cgroups v2 与 KVM/Firecracker 微虚机架构见 [`SRE-System`](https://zyaochen.github.io/sre-system/)（`SYS-10`、`SYS-18`）；AI Agent 代码沙箱隔离见本书 [SEC-20｜AI 推理网关与 Agent 执行护栏](./20-agent-sandbox-llm-guardrails.md)。

## 参考文献

[1] Linux Kernel Documentation. *Credentials in Linux (`Documentation/security/credentials.rst`)* (2024) [https://docs.kernel.org/security/credentials.html](https://docs.kernel.org/security/credentials.html)
[2] Michael Kerrisk (Ed.). *credentials(7) — Linux manual page* (2024) [https://man7.org/linux/man-pages/man7/credentials.7.html](https://man7.org/linux/man-pages/man7/credentials.7.html)
[3] Michael Kerrisk (Ed.). *path_resolution(7) — Linux manual page* (2024) [https://man7.org/linux/man-pages/man7/path_resolution.7.html](https://man7.org/linux/man-pages/man7/path_resolution.7.html)
[4] Qualys Research Team. *Baron Samedit: Heap-based buffer overflow in Sudo (CVE-2021-3156)* (2021) [https://www.openwall.com/lists/oss-security/2021/01/26/3](https://www.openwall.com/lists/oss-security/2021/01/26/3)
[5] Qualys Research Team. *PwnKit: Local Privilege Escalation in polkit's pkexec (CVE-2021-4034)* (2022) [https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt](https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt)
[6] Qualys Research Team. *Looney Tunables: Local Privilege Escalation in glibc's ld.so (CVE-2023-4911)* (2023) [https://www.openwall.com/lists/oss-security/2023/10/03/2](https://www.openwall.com/lists/oss-security/2023/10/03/2)
[7] Qualys Research Team. *glibc syslog Heap-Based Buffer Overflow Local Privilege Escalation (CVE-2023-6246)* (2024) [https://www.qualys.com/2024/01/30/cve-2023-6246/syslog.txt](https://www.qualys.com/2024/01/30/cve-2023-6246/syslog.txt)
[8] Michael Kerrisk (Ed.). *capabilities(7) — Linux manual page* (2024) [https://man7.org/linux/man-pages/man7/capabilities.7.html](https://man7.org/linux/man-pages/man7/capabilities.7.html)
[9] Andy Lutomirski. *[RFC] capabilities: Ambient capabilities* (2015) [https://lwn.net/Articles/636533/](https://lwn.net/Articles/636533/)
[10] Michael Kerrisk. *CAP_SYS_ADMIN: the new root* (2012) [https://lwn.net/Articles/486306/](https://lwn.net/Articles/486306/)
[11] Sebastian Krahmer. *Docker 0.11 Container Breakout via `open_by_handle_at` (`shocker.c`)* (2014) [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c)
[12] Alexei Starovoitov. *[PATCH v7 bpf-next 0/3] Introduce CAP_BPF* (2020) [https://lwn.net/Articles/820560/](https://lwn.net/Articles/820560/)
[13] Moby / Docker Documentation. *Runtime privilege and Linux capabilities* (2024) [https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)
[14] Andy Lutomirski. *No New Privileges Flag (`Documentation/userspace-api/no_new_privs.rst`)* (2012) [https://docs.kernel.org/userspace-api/no_new_privs.html](https://docs.kernel.org/userspace-api/no_new_privs.html)
[15] Kubernetes Authors. *Pod Security Standards (Privileged, Baseline, Restricted)* (2025) [https://kubernetes.io/docs/concepts/security/pod-security-standards/](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
[16] Kubernetes Authors. *Configure a Security Context for a Pod or Container* (2025) [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
[17] Michael Kerrisk (Ed.). *user_namespaces(7) — Linux manual page* (2024) [https://man7.org/linux/man-pages/man7/user_namespaces.7.html](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
[18] Kubernetes Authors. *Use a User Namespace With a Pod (`KEP-127` / `hostUsers: false`)* (2025) [https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)
[19] Rootless Containers. *How it works: User Namespaces* (last updated 2020-11-19) [https://rootlesscontaine.rs/how-it-works/userns/](https://rootlesscontaine.rs/how-it-works/userns/)
[20] Notselwyn. *Flipping Pages: An analysis of a new Linux vulnerability in nf_tables (CVE-2024-1086)* (2024) [https://pwning.tech/nftables/](https://pwning.tech/nftables/)
[21] Ijlal Loutfi. *Restricted unprivileged user namespaces are coming to Ubuntu 23.10* (2023) [https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces)
[22] Aleksa Sarai, Adam Iwaniuk, Borys Popławski. *CVE-2019-5736: runc container breakout via `/proc/self/exe` overwrite* (2019) [https://www.openwall.com/lists/oss-security/2019/02/11/2](https://www.openwall.com/lists/oss-security/2019/02/11/2)
[23] Rory McNamara, Aleksa Sarai. *Leaky Vessels: runc `WORKDIR` file descriptor leak breakout (CVE-2024-21626 / GHSA-xr7r-f8xq-vfvv)* (2024) [https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)
[24] Dominik Czarnota (Trail of Bits). *Understanding Docker container escapes* (2019) [https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/](https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/)
[25] Ubuntu. *Noble Numbat (24.04 LTS) Release Notes: Unprivileged user namespace restrictions* (2024) [https://discourse.ubuntu.com/t/noble-numbat-release-notes/39890](https://discourse.ubuntu.com/t/noble-numbat-release-notes/39890)
[26] Adam Iwaniuk, Borys Popławski. *CVE-2019-5736: Escape from Docker and Kubernetes containers to root on host* (2019) [https://blog.dragonsector.pl/2019/02/cve-2019-5736-escape-from-docker-and.html](https://blog.dragonsector.pl/2019/02/cve-2019-5736-escape-from-docker-and.html)

---

上一篇：[SEC-09｜身份与机密｜动态凭据与机密管理高可用：静态密钥清零、Vault Raft 封存解封、租约续期风暴与泄露秒级轮换](./09-secrets-vault-ha.md) · [目录](./README.md) · 下一篇：[SEC-11｜主机与内核｜强制访问控制与系统调用过滤：SELinux/AppArmor 标签隔离、Seccomp-BPF 白名单与 Landlock 沙箱](./11-lsm-selinux-seccomp.md)