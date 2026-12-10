# SEC-11｜主机与内核｜强制访问控制与系统调用过滤：SELinux/AppArmor 标签隔离、Seccomp-BPF 白名单与 Landlock 沙箱

> 🎯 **这篇文档解决什么问题**：即便按 `SEC-10` 收缴了多余 Linux Capabilities，一旦攻击者触发运行时漏洞（如 `CVE-2019-5736` 覆写宿主机 `runc`）或内核堆溢出漏洞（如 `CVE-2022-0185`），传统自主访问控制（DAC）根本拦不住夺取宿主机 `UID 0` 的逃逸进程洗劫兄弟容器卷与 `/etc/shadow`；反过来，盲目启用 SELinux 或手写 Seccomp 白名单，常因百万小文件持久卷递归打标（`:Z`）卡死 Pod 启动 `600 s`，或升级 `glibc 2.34` 时默认拦截码错配 `EPERM (-1)` 撞崩 Java 线程池，逼得值班人员敲下 `setenforce 0` 或 `--privileged`。本文拆解 Linux 安全模块（LSM）钩子链裁决机制、SELinux 类型强制（TE）与多范畴安全（MCS）`523,776` 组隔离算术、`seLinuxMount` 提速 `4,000` 倍原理、AppArmor 路径规则边界、Seccomp-BPF 封禁 `44+` 高危调用与 `ENOSYS (-38)` 兼容准则，以及 Linux `5.13–6.10` Landlock 无特权自沙箱，最后给出逃逸拦截复盘与 12 条量化 Runbook。
>
> 使用方式：负责容器底座选型与存储卷性能治理的工程师读第 1→2 章；推进 `RuntimeDefault` 或定制 Seccomp 白名单落地的团队精读第 3 章；开发高危解析器与多租户沙箱的架构师看第 4 章 Landlock 范式；线上处理容器 `Permission denied`（`EACCES` / `EPERM`）的值班 SRE 直奔第 5 章分流树与第 6 章清单。文中内核演进与漏洞数据核对于 2026 年 12 月。

## 导读 · 先给结论

把单容器失守后的爆炸半径封死在内核边界内，需沿“能访问哪些内核客体”与“能调用哪些内核函数”两条正交轴同时收口：

1. **LSM 钩子嵌在内核对象解引用前，对 `UID 0` 实施不可绕过的一票否决**：x86_64 Linux 暴露约 `350+` 个系统调用，内核在 VFS `inode`、套接字与任务控制块上布设 `220+` 个 `security_*` 钩子 [[1]](https://www.usenix.org/legacy/event/sec02/full_papers/wright/wright.pdf) [[2]](https://docs.kernel.org/security/lsm-development.html)。请求先过 DAC 预检，再串行遍历 `security_hook_heads` 挂载模块；依托访问向量缓存（AVC），SELinux 热路径命中耗时 `< 50 ns`，任一模块拒绝即返回 `-13`（`-EACCES`）。
2. **SELinux 靠 `inode` 标签与 MCS 双范畴隔离 `523,776` 个容器，百万文件卷卡死 `600 s` 靠 `seLinuxMount` 消除**：`container-selinux` 将普通容器锁在 `container_t`，并从 `1,024` 个范畴中抽取两个（如 `s0:c123,c456`）生成 $`\binom{1024}{2} = 523,776`$ 种唯一组合，阻断跨读隔壁容器卷（`s0:c789,c012`）与宿主机 `shadow_t` [[6]](https://github.com/containers/container-selinux) [[7]](https://www.redhat.com/en/blog/why-you-should-be-using-multi-category-security-your-linux-containers)。对含 `1,000,000` 个小文件的云盘卷启用 `ReadWriteOncePod` + `seLinuxMount`（`mount -o context=...`），按本文假设速率估算可将挂载耗时从 `600 s` 压至约 `0.15 s`（KEP 只说明省掉递归遍历，没有耗时数据）[[8]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-storage/1710-selinux-relabeling)。
3. **Seccomp-BPF 默认封禁 `44+` 个高危调用，未知新系统调用需返 `ENOSYS (-38)`**：`RuntimeDefault` 经 JIT BPF 字节码（`< 20 ns`）拦截 `kexec_load`、`bpf`、`userfaultfd`、`keyctl`、`unshare` 等 `44+` 个提权入口，仅放行约 `300+` 个稳态调用 [[14]](https://docs.docker.com/engine/security/seccomp/)。定制白名单对未知新调用须返回 `ENOSYS (-38)`，否则 `glibc 2.34` 探测 `clone3 (435)` 收到 `EPERM (-1)` 会放弃回退 `clone (56)`，线程创建直接失败 [[15]](https://github.com/moby/moby/pull/42681)。
4. **Landlock 让普通进程免特权自锁目录与 TCP 端口**：Linux `5.13` 至 `6.10`（ABI `v1`–`v5`，其中 Linux `6.7` ABI `v4` 补齐 TCP `bind`/`connect` 端口控制）的 Landlock LSM [[19]](https://docs.kernel.org/userspace-api/landlock.html) [[20]](https://landlock.io/)，允许进程置位 `PR_SET_NO_NEW_PRIVS` 后叠加最多 `16` 层单调递减规则集，在初始化完成后自断后路。

---

## 第 1 章 · 内核安全裁决底座：为什么 DAC 拦不住逃逸，以及 LSM 钩子链怎样一票否决

传统 UNIX 自主访问控制（DAC）将权限绑定在资源所有者身份上：一旦进程意外夺取初始名字空间的 `UID 0` 与关键 Capabilities（见 [`SEC-10`](./10-linux-dac-capabilities.md)），宿主机磁盘、其他容器快照与 `/etc/shadow` 对其全部敞开。强制访问控制（MAC）则将裁决权收归内核全局策略：无论 `UID` 是否为 `0`，只要策略未显式授权“主体标签对客体标签的特定操作”，内核一律拒绝 [[4]](https://www.usenix.org/legacy/events/usenix01/freenix01/full_papers/loscocco/loscocco.pdf)。

### 1.1 Linux Security Modules（LSM）钩子架构与无竞争挂载位置

Linux Security Modules（LSM） 框架 [[1]](https://www.usenix.org/legacy/event/sec02/full_papers/wright/wright.pdf) 在内核核心子系统操纵底层数据结构前一刻插入静态类型化钩子。现代 x86_64 内核暴露约 `350+` 个系统调用，LSM 在 VFS（`inode`、`file`、`super_block`）、网络栈（`socket`、`sk_buff`）与进程控制块（`task_struct`、`linux_binprm`）上共埋设 `220+` 个钩子挂载点 [[2]](https://docs.kernel.org/security/lsm-development.html)。

![LSM 钩子在 DAC 通过后执行不可绕过的内核裁决](assets/11-lsm-selinux-seccomp/fig-01.svg)

以 `openat()` 打开文件为例，内核 `path_openat()` 执行三步流水线：

1. **内核对象锁定防 TOCTOU**：VFS 先将路径拷入内核并解析出真实 `struct inode *` 指针。困扰用户态代理或 `kprobe` 参数嗅探的检查时与使用时竞态（TOCTOU）（见 [`SEC-12`](./12-ebpf-runtime-detection.md)）在 LSM 层天然失效，因为钩子直接查验即将被解引用的内核对象本尊 [[1]](https://www.usenix.org/legacy/event/sec02/full_papers/wright/wright.pdf)。
2. **传统 DAC 先行过滤**：先调 `inode_permission()` 检查 `UID/GID`、`rwx` 与 Capabilities；DAC 拒绝则直接短路返回 `-EACCES`，避免无效请求污染 MAC 审计日志。
3. **LSM 链表串行一票否决**：通过 DAC 后按 LSM 顺序依次执行各模块回调（下面是较早内核遍历只读保护的 `security_hook_heads` 链表的 `call_int_hook` 写法；现行主线已改为 `__ro_after_init` 的 `static_calls_table` 静态调用表，遇非默认返回值即中止的语义不变）——任一模块返回非 `0`（典型为 `-13`，即 `-EACCES`）立即中断拒绝：

```c
#define call_int_hook(FUNC, IRC, ...) ({                        \
    int RC = IRC;                                               \
    struct security_hook_list *P;                               \
    hlist_for_each_entry(P, &security_hook_heads.FUNC, list) {  \
        RC = P->hook.FUNC(__VA_ARGS__);                         \
        if (RC != 0) break; /* 任一模块返 -13 (-EACCES) 即刻否决 */ \
    }                                                           \
    RC;                                                         \
})
```

### 1.2 LSM Stacking（多模块堆叠）与 `< 50 ns` AVC 缓存核算

自 Linux `5.1` 引入安全上下文槽位按偏移分片（Blob-Sharing）至 `6.8+` 演进，内核原生支持多 LSM 堆叠运行 [[3]](https://docs.kernel.org/admin-guide/LSM/index.html)。可通过 `/sys/kernel/security/lsm` 核验当前节点的钩子执行序：

```bash
cat /sys/kernel/security/lsm
# Ubuntu 24.04: capability,landlock,lockdown,yama,apparmor,bpf
# RHEL 9 / FCOS: lockdown,capability,yama,selinux,bpf,landlock
```

受限于网络 `secid` 等历史接口，生产宿主机通常在 SELinux 与 AppArmor 中择一充当容器间主隔离层，再向上叠加 Seccomp-BPF、Landlock 与 `bpf`（LSM-BPF）[[3]](https://docs.kernel.org/admin-guide/LSM/index.html)。

针对性能顾虑，SELinux 仅在冷缺失时查询二进制策略库，算出源 SID $`s`$、目标 SID $`t`$ 与类别 $`c`$ 的 `32-bit` 权限位图后即写入 RCU 无锁保护的内核 访问向量缓存（AVC），热路径只做哈希查表 [[4]](https://www.usenix.org/legacy/events/usenix01/freenix01/full_papers/loscocco/loscocco.pdf) [[5]](https://github.com/SELinuxProject/selinux-notebook)；下文按单次 `50 ns` 估算（本文假设值，[4] 在 2001 年原型上实测 lmbench null I/O 从 1.45 µs 增至 1.93 µs，含每次读写的权限重验证）。按 `tools/arith.py ebpf_budget` 公式在 `64` 核节点每秒触发 $`R = 2,000,000`$ 次钩子事件复算：

$$\text{CPU}_{\text{cores}} = \frac{R \times t_{\text{hook}}}{10^9}, \qquad \text{Util}_{\text{node}} = \frac{\text{CPU}_{\text{cores}}}{N_{\text{cores}}} \times 100\%$$

相比 `350 ns` 动态探针消耗 `0.70` 核（占整机 `1.09%`），`50 ns` AVC 命中仅耗 `0.10` 核（占整机 `0.16%`）。线上可通过下式核查 AVC 命中率（常态 `> 99.9%`）：

```bash
awk 'NR>1 {l+=$1; h+=$2; m+=$3} END {printf "lookups=%d hit_rate=%.4f%%\n", l, h/l*100}' \
  /sys/fs/selinux/avc/cache_stats
```

---

## 第 2 章 · SELinux 与 AppArmor 容器隔离工程：TE/MCS 组合算术、`seLinuxMount` 提速与路径规则边界

### 2.1 SELinux 类型强制（TE）与多范畴安全（MCS）的 `523,776` 组隔离算术

SELinux 为进程和文件赋予 `user:role:type:level` 四段式标签（持久化在 `inode` 的 `security.selinux` 扩展属性中）[[5]](https://github.com/SELinuxProject/selinux-notebook)。[`container-selinux`](https://github.com/containers/container-selinux) [[6]](https://github.com/containers/container-selinux) 用两道正交防线隔离容器 [[7]](https://www.redhat.com/en/blog/why-you-should-be-using-multi-category-security-your-linux-containers)：

![SELinux MCS 双范畴标签将逃逸进程锁死在同容器卷](assets/11-lsm-selinux-seccomp/fig-02.svg)

1. **类型强制（TE 保卫宿主机，`spc_t` 特权豁免是红线）**：普通容器进程运行在 `container_t` 域，仅允许读写标为 `container_file_t` 的镜像层与容器卷；宿主机 `/etc/shadow`（`shadow_t`）、容器运行时套接字（`container_var_run_t`）及宿主机 `/usr/bin/runc`（`container_runtime_exec_t` / `bin_t`）均对 `container_t` 封死写权限乃至读权限。一旦 Pod 开启 `privileged: true`，进程域会切换为超级特权容器 `spc_t`，直接豁免全部 TE 隔离 [[6]](https://github.com/containers/container-selinux)。
2. **多范畴安全（MCS 隔离同机容器）**：为防止同属 `container_t` 的容器 A 偷读容器 B 的 `container_file_t` 卷，SELinux 在 `s0` 等级下定义 `c0..c1023` 共 $`1,024`$ 个范畴，通过 `mlsconstrain` 要求主体的范畴集合支配（包含）客体的范畴集合（`h1 dom h2`） [[5]](https://github.com/SELinuxProject/selinux-notebook) [[7]](https://www.redhat.com/en/blog/why-you-should-be-using-multi-category-security-your-linux-containers)。运行时为每个新 Pod 无放回随机抽取两个范畴（如容器 A 赋 `s0:c123,c456`，容器 B 赋 `s0:c789,c012`），单节点正交双范畴组合上限为：
   $$C_{\text{MCS}} = \binom{1024}{2} = \frac{1024 \times 1023}{2} = 523,776$$
   持 `s0:c123,c456` 的逃逸进程既过不了 `shadow_t:s0` 的 TE 检查，也在触碰隔壁卷 `s0:c789,c012` 时因范畴失配被拒以 `-13`（`-EACCES`）：

```bash
getenforce && ps -efZ | grep -E 'nginx|postgres' | head -n 2
# Enforcing
# system_u:system_r:container_t:s0:c123,c456  101 28410 ... nginx: worker process
# system_u:system_r:container_t:s0:c789,c012   70 29104 ... postgres -D /var/lib/postgresql/data
```

### 2.2 百万文件持久卷递归打标卡死 `600 s` 根因与 `seLinuxMount` 提速 `4,000` 倍优化

由于 Pod 重建后分配的 MCS 范畴动态变化，传统运行时挂载持久卷（对应 `:z` / `:Z`）默认递归遍历全盘文件逐一调用 `lsetxattr` 重写 `inode` 标签 [[8]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-storage/1710-selinux-relabeling)。当模型检查点或缓存卷包含 $`N_{\text{files}} = 1,000,000`$ 个小文件时，按 $`T_{\text{relabel}} = N_{\text{files}} / \text{IOPS}_{\text{xattr}}`$ 核算：

- **网络云盘递归 `relabel (:Z)`**：受限于约 `1,667 files/s` 的元数据刷盘速率，遍历耗时达 `600 s`（`10 min`），超出 kubelet 对容器运行时请求的默认超时 `runtime-request-timeout`（`2m0s`；递归打标由容器运行时在启动容器前执行），导致 Pod 反复卡在 `ContainerCreating`；
- **本地 NVMe 递归 `lsetxattr`**：按 `11,765 files/s` 仍需 `85 s`；注意 `fsGroupChangePolicy: OnRootMismatch` 仅跳过 DAC `chown`，不会跳过 SELinux 递归打标 [[8]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-storage/1710-selinux-relabeling) [[9]](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)。

![seLinuxMount 挂载直赋标签省掉百万文件 600 s 遍历](assets/11-lsm-selinux-seccomp/fig-03.svg)

Kubernetes `KEP-1710`（`SELinuxMountReadWriteOncePod` / `SELinuxMount`）[[8]](https://github.com/kubernetes/enhancements/tree/master/keps/sig-storage/1710-selinux-relabeling) 用内核级挂载参数 `mount -o context="system_u:object_r:container_file_t:s0:c123,c456"` 省掉磁盘遍历：内核直接在内存超级块上覆盖整棵树的 SID（`0` 次 `lsetxattr` 写盘），按上面的假设速率估算，`1,000,000` 个文件的打标耗时可从 `600 s` 降到约 `0.15 s`（本文估算值，KEP 只说明省掉递归遍历，没有给出耗时数据）。生效需同时满足：Pod 使用 PVC 且设置了 `seLinuxOptions`（至少 `level`）、`seLinuxChangePolicy` 为空或 `MountOption`、CSI 驱动在 CSIDriver 中声明 `seLinuxMount: true`；只开 `SELinuxMountReadWriteOncePod` 时仅 `ReadWriteOncePod` 卷适用，`SELinuxMount` 自 1.37 GA 后扩到所有符合条件的卷，同节点共用该卷的 Pod 标签必须一致。任一条件不满足即退回容器运行时递归打标 [[9]](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)：

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: checkpoint-store-rwop
spec:
  accessModes: [ReadWriteOncePod] # 独占超级块，避免重复 context= 挂载报 EBUSY
  storageClassName: gp3-csi
  resources:
    requests: { storage: 500Gi }
---
apiVersion: v1
kind: Pod
metadata:
  name: trainer-worker-0
spec:
  securityContext:
    runAsNonRoot: true
    fsGroup: 10001
    fsGroupChangePolicy: OnRootMismatch
    seLinuxOptions: { level: "s0:c123,c456" } # 生效前提：Pod 必须显式设置 SELinux level
    seLinuxChangePolicy: MountOption # 启用 mount -o context 内存直赋标签
  containers:
    - name: worker
      image: registry.example.com/ml/trainer:v2.4.1
      volumeMounts: [{ name: ckpt, mountPath: /mnt/checkpoints }]
  volumes:
    - name: ckpt
      persistentVolumeClaim: { claimName: checkpoint-store-rwop }
```

### 2.3 AppArmor 基于路径的强制隔离与硬链接绕过边界

Ubuntu、Debian 与 Google COS 默认采用基于路径字符串的 AppArmor [[10]](https://docs.kernel.org/admin-guide/LSM/apparmor.html)。运行时默认加载 `cri-containerd.apparmor.d`，禁止写 `/proc/sys`（`kernel/shm*` 除外，`core_pattern` 在禁止之列）、禁止访问 `/proc/sysrq-trigger` 并 `deny mount`，`ptrace` 只允许同一 profile 内的对端；Kubernetes `1.30+` 原生支持在 `securityContext.appArmorProfile` 引用宿主机 `/etc/apparmor.d/` 下的最小权限配置 [[11]](https://kubernetes.io/docs/tutorials/security/apparmor/)：

```text
#include <tunables/global>
profile k8s-nginx-hardened flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>
  network inet tcp,
  network inet6 tcp,
  deny network raw,
  capability net_bind_service,
  capability setgid,
  capability setuid,
  /usr/sbin/nginx mr,
  /etc/nginx/** r,
  /usr/share/nginx/html/** r,
  /var/cache/nginx/** rw,
  /var/log/nginx/*.log w,
  deny /etc/shadow r,
  deny /proc/sys/kernel/core_pattern w,
  deny mount,
}
```

头部 `attach_disconnected` 把脱离当前名字空间的对象挂到名字空间根下再按路径裁决，`mediate_deleted` 把已删除的文件当作仍存在来裁决；containerd 默认 profile 也带这两个标志，但 [`apparmor.d(5)`](https://manpages.ubuntu.com/manpages/noble/man5/apparmor.d.5.html) 注明 `attach_disconnected` 不安全、可能造成别名访问，本意是调试与策略开发工具。

![SELinux 绑 inode 防绕过而 AppArmor 按路径易维护](assets/11-lsm-selinux-seccomp/fig-04.svg)

对比三者边界：① 防链接绕过：SELinux 标签焊在 `inode` 上，创建硬链接或重命名目录存在 `0` 路径混淆绕过风险；AppArmor 按路径匹配，可写目录若漏配 `link` 约束可能被硬链接借道访问同盘 `inode`；② 容器间横向隔离：SELinux MCS 原生切出 `523,776` 个互斥域，而 AppArmor 下所有容器默认共享运行时的同一个 profile（containerd 为 `cri-containerd.apparmor.d`，Docker 为 `docker-default`）；③ 运维门槛：AppArmor 语法直观且支持 `aa-complain` 单配置灰度，适合快速定制应用边界。但二者均位于系统调用进入内核子系统之后——要防住内核入口自身的内存破坏漏洞，需在系统调用最前端直接裁剪接口。

---

## 第 3 章 · Seccomp-BPF 系统调用裁剪：封禁 `44+` 高危入口、`ENOSYS` 兼容故障复盘与 SPO 自动录制

x86_64 Linux 内核暴露约 `350+` 个系统调用，而常规 Go/Java/Rust 微服务终生仅用到 `60–90` 个；余下两百多个陈旧或管理接口潜伏着大量内核内存破坏漏洞。Seccomp-BPF [[12]](https://docs.kernel.org/userspace-api/seccomp_filter.html) [[13]](https://lwn.net/Articles/656307/) 的作用是在进入具体内核服务例程之前，直接把用不着的系统调用拦截在入口处。

### 3.1 `__secure_computing` 内核入口、`< 20 ns` 过滤开销与 `RuntimeDefault` 封禁拆解

线程执行 `syscall` 陷入内核后，最先进入 `__secure_computing()` [[12]](https://docs.kernel.org/userspace-api/seccomp_filter.html)。当进程处于 `Seccomp: 2`（`SECCOMP_MODE_FILTER`）时，内核构造 `64 B` 只读上下文 `struct seccomp_data` 交给经 JIT 编译的经典 BPF 过滤器求值：

```c
struct seccomp_data {
    int   nr;                   /* 系统调用号（x86_64 上 clone=56, clone3=435） */
    __u32 arch;                 /* 架构标识 AUDIT_ARCH_X86_64，防 int 0x80 32 位混淆绕过 */
    __u64 instruction_pointer;  /* 用户态 RIP 指令地址 */
    __u64 args[6];              /* 6 个寄存器数值（禁止解引用用户态内存指针，防 TOCTOU） */
};
```

两条安全边界缺一不可：① 过滤器首条指令须校验 `arch`（防止攻击者用 `int $0x80` 切 IA-32 调用号错位绕过）[[12]](https://docs.kernel.org/userspace-api/seccomp_filter.html)；② BPF 不能解引用用户态字符串指针（否则多线程改写内存即可完成 TOCTOU 绕过 [[13]](https://lwn.net/Articles/656307/)），路径级控制交由 LSM 或 Landlock。JIT 字节码单次判定耗时 `< 20 ns`（按 `ebpf_budget` 在 `64` 核节点 `2,000,000 events/s` 下仅占整机 CPU 的 `0.06%`）。

![RuntimeDefault 封禁 44+ 高危调用切掉内核提权主入口](assets/11-lsm-selinux-seccomp/fig-05.svg)

容器运行时 `RuntimeDefault` 白名单 [[14]](https://docs.docker.com/engine/security/seccomp/) [[18]](https://kubernetes.io/docs/tutorials/security/seccomp/) 放行约 `300+` 个稳态调用，按权能门控 `chroot`（`CAP_SYS_CHROOT`）、`mount`、带 `CLONE_NEW*` 的 `clone`（`CAP_SYS_ADMIN`）等管理调用（`chown`、`setuid`、`setgid` 在默认 Profile 中直接放行，由 Capabilities 自身检查），并将 `44+` 个高危调用封禁：

- **内核热替换与驱动注入**：封禁 `kexec_load`、`kexec_file_load`、`init_module`、`finit_module`、`delete_module`，阻断加载恶意内核模块。
- **内核竞态漏洞“时间暂停器”**：封禁 `userfaultfd`、`bpf`、`perf_event_open`。攻击者常借 `userfaultfd` 在 `copy_from_user()` 缺页时挂起内核线程数秒以稳定触发 UAF 堆喷 [[24]](https://www.willsroot.io/2022/01/cve-2022-0185.html)。
- **嵌套名字空间提权跳板**：封禁 `unshare`、带 `CLONE_NEW*` 的 `clone`、`mount`、`umount2`、`pivot_root`、`keyctl`、`add_key` [[14]](https://docs.docker.com/engine/security/seccomp/)，防止非特权容器自建 `CLONE_NEWUSER` 取得局部 `CAP_SYS_ADMIN` 触发内核子系统漏洞。
- **宿主状态篡改**：封禁 `settimeofday`、`clock_settime`、`swapon`、`swapoff`、`acct`、`quotactl`、`ioperm`、`iopl`。

注意 Kubernetes 在未开启 `seccompDefault` 时默认仍是 `Unconfined`；生产节点宜在 kubelet 配置开启 `seccompDefault: true`，或在 Pod Spec 显式声明 `seccompProfile.type: RuntimeDefault` [[18]](https://kubernetes.io/docs/tutorials/security/seccomp/)。

### 3.2 【公开事故】`EPERM (-1)` 与 `ENOSYS (-38)` 兼容事故复盘：为什么 `glibc 2.34` 调 `clone3` 会让线程创建失败（`2021`）

2021 年 7 月起，Fedora 35 rawhide、openSUSE Tumbleweed、Ubuntu `21.10` 等基础镜像换上新 glibc（`glibc 2.34` 于 2021-08 发布 [[16]](https://sourceware.org/pipermail/libc-alpha/2021-August/129718.html)）后，在 Docker `< 20.10.10` 节点上创建线程即失败：moby issue 里记录的现象有 Fedora rawhide 中 `clone3` 被拒以 `EPERM`、openSUSE 的 `zypper` 报 `Operation not permitted` 后崩溃、Ubuntu `21.10` 下 `qemu_thread_create` 失败 [[15]](https://github.com/moby/moby/pull/42681)：

![未知系统调用返 ENOSYS 才能触发 glibc 回退路径](assets/11-lsm-selinux-seccomp/fig-06.svg)

根因在于未知系统调用的错误码契约失配 [[15]](https://github.com/moby/moby/pull/42681)：`glibc 2.34` 的 `pthread_create()` 优先探测新接口 `clone3 (435)`，约定仅当收到 `ENOSYS (-38)`（内核未实现）时才自动回退旧接口 `clone (56)` [[15]](https://github.com/moby/moby/pull/42681)。旧版白名单顶层默认返回 `EPERM (-1)`（权限拒绝）且未收录 `clone3 (435)`，导致 `glibc 2.34` 放弃回退直接报错退出。Moby PR `#42681` [[15]](https://github.com/moby/moby/pull/42681) 的修法是在默认 Profile 里让 `clone3` 单独返回 `ENOSYS`（依赖 PR `#42005` 新增的 `errnoRet`，随 Docker `20.10.10` 于 2021-10-25 发布），默认 Profile 顶层至今仍是 `defaultErrnoRet: 1`（`EPERM`）。自写白名单时可以反过来做——顶层未知调用设 `defaultErrnoRet: 38`（`ENOSYS`），仅对已知高危调用显式设 `errnoRet: 1`（`EPERM`）：

```json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "defaultErrnoRet": 38,
  "archMap": [
    { "architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"] },
    { "architecture": "SCMP_ARCH_AARCH64", "subArchitectures": ["SCMP_ARCH_ARM"] }
  ],
  "syscalls": [
    {
      "names": [
        "accept4", "arch_prctl", "bind", "brk", "capget", "chdir", "clock_gettime", "clone",
        "close", "connect", "dup2", "epoll_create1", "epoll_ctl", "epoll_pwait", "epoll_wait",
        "execve", "exit", "exit_group", "fcntl", "fstat", "futex", "getcwd", "getdents64",
        "getegid", "geteuid", "getgid", "getpid", "getppid", "getrandom", "getsockname",
        "getsockopt", "gettid", "getuid", "ioctl", "listen", "lseek", "madvise", "mmap",
        "mprotect", "munmap", "nanosleep", "newfstatat", "openat", "pipe2", "poll", "prctl",
        "pread64", "prlimit64", "pwrite64", "read", "recvfrom", "recvmsg", "restart_syscall",
        "rseq", "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sched_getaffinity",
        "sched_yield", "sendmsg", "sendto", "set_robust_list", "set_tid_address",
        "setsockopt", "socket", "tgkill", "write"
      ],
      "action": "SCMP_ACT_ALLOW"
    },
    {
      "names": ["bpf", "finit_module", "init_module", "kexec_load", "keyctl", "mount", "perf_event_open", "ptrace", "umount2", "unshare", "userfaultfd"],
      "action": "SCMP_ACT_ERRNO",
      "errnoRet": 1
    }
  ]
}
```

### 3.3 基于 Security Profiles Operator（SPO）的零手写录制与 `7 d` 灰度闭环

对公网网关与高危解析器，可借助 Security Profiles Operator（SPO）[[17]](https://github.com/kubernetes-sigs/security-profiles-operator) 将允许调用从 `300+` 进一步收敛至约 `65` 个：

![SPO 录制灰度闭环将业务白名单收敛至 65 个调用](assets/11-lsm-selinux-seccomp/fig-07.svg)

1. **eBPF 旁路录制**：在压测环境部署 `ProfileRecording`（`recorder: bpf`），挂载 `sys_enter` 探针按容器 `mntns` 无损采集启动、压测与 `SIGTERM` 停机全路径调用：

```yaml
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: ProfileRecording
metadata:
  name: edge-envoy-recorder
spec:
  kind: SeccompProfile
  recorder: Bpf
  podSelector:
    matchLabels: { app.kubernetes.io/name: edge-envoy }
```

2. **聚合生成 CRD**：结束录制后自动去重生成约 `65` 个调用的 `SeccompProfile` 对象。
3. **`7 d` 仅记录灰度**：先设 `SCMP_ACT_LOG` 在生产观察 `7 d` 完整周期 [[12]](https://docs.kernel.org/userspace-api/seccomp_filter.html) [[17]](https://github.com/kubernetes-sigs/security-profiles-operator)，补齐低频定时任务调用。
4. **同步强拦截**：切换为 `SCMP_ACT_ERRNO`（`defaultErrnoRet: 38`）同步至节点 `/var/lib/kubelet/seccomp/operator/`，实现 `0` 误杀上线。

---

## 第 4 章 · Landlock 无特权进程自沙箱：从目录树锁定到 Linux 6.7+ TCP 端口白名单

外部 SELinux/AppArmor 配置无法感知“进程已完成启动加载”这一内部时刻：服务启动首 `200 ms` 需读 `/etc/ssl` 并绑定 `8080` 端口，进入稳态循环后本应只读 `/srv/www` 且仅连数据库 `5432` 端口。自 Linux `5.13` 合入主线的 Landlock LSM [[19]](https://docs.kernel.org/userspace-api/landlock.html) [[20]](https://landlock.io/) 赋予普通非特权进程在初始化完毕后“自断后路”的内核沙箱能力。

### 4.1 Landlock ABI `v1` 至 `v5` 演进与 `16` 层单调收敛规则集

普通线程只需置位 `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`，即可调用 `landlock_create_ruleset`、`landlock_add_rule` 与 `landlock_restrict_self` 自我设限，单任务最多嵌套叠加 `16` 层只减不增的规则集（超出时 `landlock_restrict_self` 返回 `E2BIG`）[[19]](https://docs.kernel.org/userspace-api/landlock.html)。文件授权直接绑定 `O_PATH` 打开的目录 `inode`（免 TOCTOU）：

![Landlock ABI v1 至 v5 把无特权自沙箱扩至文件与端口](assets/11-lsm-selinux-seccomp/fig-08.svg)

内核能力按 ABI 版本逐代扩展：Linux `5.13`（ABI `v1`）首发 `13` 项基础文件目录权限；Linux `5.19`（ABI `v2`）新增跨目录链接 `LANDLOCK_ACCESS_FS_REFER`；Linux `6.2`（ABI `v3`）补齐截断控制 `LANDLOCK_ACCESS_FS_TRUNCATE`；Linux `6.7`（ABI `v4`） 引入 `LANDLOCK_ACCESS_NET_BIND_TCP` 与 `LANDLOCK_ACCESS_NET_CONNECT_TCP` 端口级白名单 [[21]](https://kernelnewbies.org/Linux_6.7)；Linux `6.10`（ABI `v5`） 新增设备 `LANDLOCK_ACCESS_FS_IOCTL_DEV` 拦截 [[20]](https://landlock.io/)；此后 ABI 仍在扩展，现行内核文档已列到 ABI `v12` [[19]](https://docs.kernel.org/userspace-api/landlock.html)。

### 4.2 实战代码：查询内核 ABI 动态协商并自锁目录与 TCP 端口

生产代码先传 `LANDLOCK_CREATE_RULESET_VERSION` 探测宿主内核最高 ABI，裁剪 `handled_access_*` 掩码以兼容旧内核平滑降级 [[19]](https://docs.kernel.org/userspace-api/landlock.html)：

```c
int lock_down_worker(void) {
    int abi = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) return 0; /* 旧内核不支持时交由外层容器 MAC 兜底 */

    struct landlock_ruleset_attr attr = { .handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM };
    if (abi >= 2) attr.handled_access_fs |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) attr.handled_access_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 4) attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
    if (abi >= 5) attr.handled_access_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;

    int ruleset_fd = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
    int dir_fd = open("/srv/www", O_PATH | O_CLOEXEC);
    struct landlock_path_beneath_attr pr = {
        .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR, .parent_fd = dir_fd };
    syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &pr, 0);
    close(dir_fd);

    if (abi >= 4) { /* Linux 6.7+：仅放行本地 8080 监听与下游 5432 PostgreSQL 外连 */
        struct landlock_net_port_attr b8080 = { .allowed_access = LANDLOCK_ACCESS_NET_BIND_TCP, .port = 8080 };
        struct landlock_net_port_attr c5432 = { .allowed_access = LANDLOCK_ACCESS_NET_CONNECT_TCP, .port = 5432 };
        syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_NET_PORT, &b8080, 0);
        syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_NET_PORT, &c5432, 0);
    }
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    int ret = syscall(__NR_landlock_restrict_self, ruleset_fd, 0);
    close(ruleset_fd);
    return ret;
}
```

切记只有写入 `handled_access_*` 声明接管的权限位才会默认拒绝白名单外请求；漏填 `LANDLOCK_ACCESS_NET_CONNECT_TCP` 将导致所有外连端口照常放行。

---

## 第 5 章 · 纵深防御逃逸拦截复盘与线上拒绝报错五分钟归因

### 5.1 【公开事件·审计报告】+【示意】容器逃逸与业务入侵的纵深阻断复盘（`CVE-2019-5736` 与 `CVE-2022-0185`）

复盘两起公开容器逃逸漏洞与业务层入侵场景，可见多层内核防线如何在未打补丁前拦截未知利用：

1. **`CVE-2019-5736`（`runc` `/proc/self/exe` 宿主机二进制覆写）**[[22]](https://nvd.nist.gov/vuln/detail/cve-2019-5736)：恶意容器将入口指向 `#!/proc/self/exe`，趁宿主机 `runc` 进入容器名字空间时通过 `/proc/<runc-pid>/fd` 以写模式覆盖宿主机 `/usr/bin/runc`。在开启 SELinux Enforcing、容器确实以 `container_t` 运行的节点上，宿主机 `runc` 标为 `container_runtime_exec_t`，写 `runc` 会被拒并留下 `avc: denied { write }`，零补丁阻断逃逸；但默认不开 `--selinux-enabled` 的 Docker-ce 当时同样中招 [[25]](https://www.redhat.com/en/blog/latest-container-exploit-runc-can-be-blocked-selinux)。
2. **`CVE-2022-0185`（Linux `fsconfig` `4 KiB` 内核堆越界写）**[[23]](https://nvd.nist.gov/vuln/detail/cve-2022-0185) [[24]](https://www.willsroot.io/2022/01/cve-2022-0185.html)：`legacy_parse_param()` 无符号整数下溢造成 `kmalloc-4k` 堆越界写（Ubuntu 提权版借此改写 `modprobe_path`，kCTF 容器逃逸版改为劫持 `pipe_buffer` 函数表做 ROP），入口要求当前名字空间内的 `CAP_SYS_ADMIN`。公开 Exploit 需先调 `unshare(CLONE_NEWUSER | CLONE_NEWNS)` 自建用户名字空间获取局部权能，再借 FUSE 挂起 usercopy 稳住 `msg_msg` 堆布局（作者写明非特权 `userfaultfd` 自 5.11 起默认关闭，kCTF 环境里也被禁用）[[24]](https://www.willsroot.io/2022/01/cve-2022-0185.html)。开启 Seccomp `RuntimeDefault` 后，`unshare` 与 `userfaultfd` 在系统调用入口直接被拒以 `EPERM (-1)`，无法触达漏洞函数。
3. **【示意】业务层 RCE 横向渗透拦截**（按 Landlock 与 SELinux MCS 隔离机制构造，路径与端口为示意）：即便攻击者利用应用反序列化接管进程，Landlock ABI `v4` 封死除 `5432` 外的全部外连端口（阻断访问 `169.254.169.254:80` 元数据与 `4444` 反弹连接）及 `/srv/www` 外的 ServiceAccount Token 读取，配合 SELinux MCS 保护同机其他容器卷，将失陷半径限制在受限进程内。

### 5.2 线上容器报 `Permission denied`（`EACCES` / `EPERM`）五分钟归因分流树

线上突发权限拒绝报错时，避免盲目执行 `setenforce 0` 或添加 `privileged: true`；应按内核审计事件号在 `5 min` 内定位拦截层：

![线上权限拒绝报错按审计码在 5 min 内精准归因](assets/11-lsm-selinux-seccomp/fig-09.svg)

在宿主机执行四条只读诊断命令锁定根因：

```bash
# 1. 核查容器进程 Seccomp 模式（Seccomp: 2 表过滤生效）及当前 SELinux/AppArmor 上下文
TARGET_PID=$(crictl inspect --output go-template --template '{{.info.pid}}' <container-id>)
grep -E '^(Name|NoNewPrivs|Seccomp):' "/proc/${TARGET_PID}/status" && cat "/proc/${TARGET_PID}/attr/current"

# 2. 查 Seccomp 拦截（audit type=1326）并反解系统调用号
ausearch -m SECCOMP -ts recent -i 2>/dev/null || dmesg -T | grep 'type=1326' | tail -n 5
scmp_sys_resolver -a x86_64 435   # clone3

# 3. 查 SELinux 拦截（audit type=1400 AVC）并由 audit2why 给出修复建议
ausearch -m AVC,USER_AVC -ts recent | tail -n 15 | audit2why

# 4. 查 AppArmor 路径拒绝或进程内 Landlock 拦截日志
aa-status 2>/dev/null | head -n 12 && dmesg -T | grep -E 'apparmor="DENIED"|landlock' | tail -n 5
```

- **命中 `audit type=1326`（`SECCOMP`）**：若为 `clone3`、`rseq` 等新版运行库调用，将自定义 Profile 顶层改为 `defaultErrnoRet: 38`（`ENOSYS`）并补入白名单；若为未知的 `unshare`、`ptrace`、`bpf`，立即按入侵事件隔离取证。
- **命中 `audit type=1400`（SELinux `AVC`）**：属持久卷标签失配则切 `ReadWriteOncePod` + `seLinuxMount`；属特殊挂载布尔值（如 `virt_use_nfs`）则按 `audit2why` 开启对应布尔开关或用 `udica` 派生最小 `.cil` 策略。
- **命中 `apparmor="DENIED"` 或 Landlock**：预发切 `aa-complain` 补齐缺失路径，或检查应用内 Landlock 规则集（最多 `16` 层）是否漏放行下游端口。

---

## 第 6 章 · Runbook：主机 MAC 标签隔离与系统调用沙箱加固清单

以下 12 条量化检查项可直接嵌入节点镜像构建、准入控制与值班巡检脚本：

- [ ] **宿主机 LSM 强制态巡检**：核查 `/sys/kernel/security/lsm`，确认生产节点启用 `selinux`（`getenforce == Enforcing`）或 `apparmor`（`aa-enabled == Yes`）其一，并同时激活 `landlock` 与 `yama`（`ptrace_scope >= 1`）。
- [ ] **SELinux AVC 缓存命中率监控**：采集 `/sys/fs/selinux/avc/cache_stats`，确认命中率 `> 99.9%`（单次 `< 50 ns`，`2,000,000 events/s` 整机 CPU `< 0.2%`），异常缺失时排查高频 `chcon` 抖动。
- [ ] **封堵 `spc_t` 与 `Unconfined` 豁免**：通过 PSA 或 CEL 准入策略拦截非系统组件声明 `privileged: true`、`spc_t` 或 `Unconfined`，确保业务容器 `100%` 受 `container_t` + MCS（`523,776` 组合池）约束。
- [ ] **大文件数持久卷 `seLinuxMount` 门禁**：文件数 `> 100,000` 的单 Pod 独占卷统一采用 `ReadWriteOncePod` + `seLinuxChangePolicy: MountOption`，将打标耗时从 `85–600 s` 压至 `0.15 s`，避免 `120 s` 挂载超时。
- [ ] **kubelet 默认开启 `SeccompDefault`**：确认全节点 `/var/lib/kubelet/config.yaml` 设 `seccompDefault: true`，默认挂载 `RuntimeDefault` 封禁 `kexec_load`、`bpf`、`userfaultfd`、`keyctl`、`unshare` 等 `44+` 个高危调用。
- [ ] **定制 Seccomp 架构锁与 `ENOSYS (-38)` 门禁**：CI 静态校验自定义 JSON 含架构映射且顶层设 `"defaultErrnoRet": 38`（`ENOSYS`），仅显式黑名单设 `"errnoRet": 1`（`EPERM`），防止升级 `glibc 2.34+` 调 `clone3 (435)` 崩溃。
- [ ] **高危负载 SPO 录制与 `7 d` 灰度**：边缘网关与解析服务经 SPO `ProfileRecording` 收敛至约 `65` 个调用，上线前跑满 `7 d` `SCMP_ACT_LOG` 零新增告警观察期。
- [ ] **AppArmor Profile 双标志与防硬链接核查**：确认 `/etc/apparmor.d/` 容器配置均含 `flags=(attach_disconnected,mediate_deleted)`，显式 `deny network raw`、`deny mount`、`deny /proc/sys/kernel/core_pattern w` 并约束可写目录链接规则。
- [ ] **解析器进程接入 Landlock 自沙箱**：推动高危服务升级至 Linux `6.7+`（ABI `v4`） 节点，初始化后通过 `LANDLOCK_CREATE_RULESET_VERSION` 动态协商并调 `landlock_restrict_self` 锁死最小目录树与外连 TCP 端口。
- [ ] **内核审计防丢包与高危调用告警**：确认 `auditctl -s` 中 `backlog_limit >= 8192` 且 `lost == 0`，对 `type=1326`（`SECCOMP`）与 `type=1400`（`AVC`）中命中 `unshare`、`userfaultfd`、`core_pattern` 的拒绝事件分钟级告警。
- [ ] **`Permission denied` 五分钟无损排障**：避免全局 `setenforce 0`；按 `/proc/<pid>/status`（查 `Seccomp: 2`）→ `ausearch -m SECCOMP` → `ausearch -m AVC | audit2why` → `aa-status` 在 `5 min` 内定界，临时放行仅限单域 `aa-complain` 并绑 24h 回滚单。
- [ ] **季度容器逃逸拦截回归演练**：每季度在演练节点实测跨卷读 `s0:c789,c012`、写 `container_runtime_exec_t`、调 `unshare`/`userfaultfd` 及未授权端口外连，验证阻断率与审计留痕率均为 `100%`。

---

## 延伸阅读

- 本文所有强制访问控制与无特权沙箱均叠加在 Linux 基础权限模型之上：关于 User Namespace UID/GID 映射、SUID 提权面清理、Capabilities 四集合演进公式以及 `PR_SET_NO_NEW_PRIVS` 的底层语义，回看上一篇 [`SEC-10｜Linux 权限模型与最小特权`](./10-linux-dac-capabilities.md)。
- 静态 SELinux/AppArmor 与 Seccomp-BPF 只能按固定标签或纯数值寄存器过滤；若需在运行时结合进程祖先链、二进制哈希与动态上下文做毫微秒级行为检测与同步拦截（LSM-BPF），接续阅读下一篇 [`SEC-12｜eBPF 运行时入侵检测与阻断`](./12-ebpf-runtime-detection.md)。
- 如何在集群入口处用 Pod Security Admission（PSA）与 CEL 原生准入策略拦截漏配 `RuntimeDefault` 或申请 `spc_t` 特权容器的变更单，同时避免 Webhook 超时锁死集群，详见 [`SEC-14｜Kubernetes 控制面安全加固`](./14-k8s-controlplane-security.md) 与 [`SEC-15｜准入控制护栏与防死锁设计`](./15-admission-webhook-resilience.md)。
- 当业务需要隔离多租户任意不可信代码或 AI Agent 生成的工具脚本，仅共享同一宿主机内核的容器级 LSM/Seccomp 仍存在残余内核攻击面，何时需要升级到 KVM 微虚机（Firecracker / Kata）与硬件 TEE，参阅 [`SEC-20｜AI 推理网关与 Agent 执行护栏`](./20-agent-sandbox-llm-guardrails.md) 以及兄弟系列 [`SRE-System`](https://zyaochen.github.io/sre-system/)；本文引用的 `ebpf_budget` 开销核算公式汇总见 [`SEC-22｜安全工程算术速查`](./22-security-arithmetic.md)。

## 参考文献

[1] Wright, C., Cowan, C., Smalley, S., Morris, J., & Kroah-Hartman, G. *Linux Security Modules: General Security Support for the Linux Kernel* (USENIX Security 2002) [https://www.usenix.org/legacy/event/sec02/full_papers/wright/wright.pdf](https://www.usenix.org/legacy/event/sec02/full_papers/wright/wright.pdf)
[2] Linux Kernel Documentation. *Linux Security Modules (LSM) Development* (2024) [https://docs.kernel.org/security/lsm-development.html](https://docs.kernel.org/security/lsm-development.html)
[3] Linux Kernel Documentation. *Linux Security Module Usage* [https://docs.kernel.org/admin-guide/LSM/index.html](https://docs.kernel.org/admin-guide/LSM/index.html)
[4] Loscocco, P., & Smalley, S. *Integrating Flexible Support for Security Policies into the Linux Operating System* (USENIX ATC FREENIX Track, 2001) [https://www.usenix.org/legacy/events/usenix01/freenix01/full_papers/loscocco/loscocco.pdf](https://www.usenix.org/legacy/events/usenix01/freenix01/full_papers/loscocco/loscocco.pdf)
[5] Haines, R., & SELinux Project. *The SELinux Notebook (Open Edition)* (2023) [https://github.com/SELinuxProject/selinux-notebook](https://github.com/SELinuxProject/selinux-notebook)
[6] Containers Organization. *container-selinux: SELinux policy for container runtimes* (2024) [https://github.com/containers/container-selinux](https://github.com/containers/container-selinux)
[7] Walsh, D., Vrabec, L., Sekidde, S., & Bennett, B. *Why you should be using Multi-Category Security for your Linux containers* (Red Hat Blog, 2020-05-19) [https://www.redhat.com/en/blog/why-you-should-be-using-multi-category-security-your-linux-containers](https://www.redhat.com/en/blog/why-you-should-be-using-multi-category-security-your-linux-containers)
[8] Kubernetes Enhancement Proposals. *KEP-1710: Speed up recursive SELinux label change (SELinuxMountReadWriteOncePod)* (2024) [https://github.com/kubernetes/enhancements/tree/master/keps/sig-storage/1710-selinux-relabeling](https://github.com/kubernetes/enhancements/tree/master/keps/sig-storage/1710-selinux-relabeling)
[9] Kubernetes Documentation. *Configure a Security Context for a Pod or Container* (2024) [https://kubernetes.io/docs/tasks/configure-pod-container/security-context/](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
[10] Linux Kernel Documentation. *AppArmor — Application Armor LSM* (2024) [https://docs.kernel.org/admin-guide/LSM/apparmor.html](https://docs.kernel.org/admin-guide/LSM/apparmor.html)
[11] Kubernetes Documentation. *Restrict a Container's Access to Resources with AppArmor* (2024) [https://kubernetes.io/docs/tutorials/security/apparmor/](https://kubernetes.io/docs/tutorials/security/apparmor/)
[12] Linux Kernel Documentation. *Seccomp BPF (SECure COMPuting with filters)* (2024) [https://docs.kernel.org/userspace-api/seccomp_filter.html](https://docs.kernel.org/userspace-api/seccomp_filter.html)
[13] Edge, J. *A seccomp overview* (LWN.net, 2015) [https://lwn.net/Articles/656307/](https://lwn.net/Articles/656307/)
[14] Docker / Moby Documentation. *Seccomp security profiles for Docker* (2024) [https://docs.docker.com/engine/security/seccomp/](https://docs.docker.com/engine/security/seccomp/)
[15] Moby Project. *PR #42681: seccomp: add support for "clone3" syscall in default policy* (2021) [https://github.com/moby/moby/pull/42681](https://github.com/moby/moby/pull/42681)
[16] O'Donell, C. *The GNU C Library version 2.34 is now available* (libc-alpha, 2021-08-02) [https://sourceware.org/pipermail/libc-alpha/2021-August/129718.html](https://sourceware.org/pipermail/libc-alpha/2021-August/129718.html)
[17] Kubernetes SIG-Security. *Security Profiles Operator (SPO)* (2024) [https://github.com/kubernetes-sigs/security-profiles-operator](https://github.com/kubernetes-sigs/security-profiles-operator)
[18] Kubernetes Documentation. *Restrict a Container's Syscalls with seccomp* (2024) [https://kubernetes.io/docs/tutorials/security/seccomp/](https://kubernetes.io/docs/tutorials/security/seccomp/)
[19] Salaün, M., & Linux Kernel Documentation. *Landlock: unprivileged access control* (2024) [https://docs.kernel.org/userspace-api/landlock.html](https://docs.kernel.org/userspace-api/landlock.html)
[20] Landlock Project. *Landlock: Unprivileged Sandboxing* [https://landlock.io/](https://landlock.io/)
[21] KernelNewbies. *Linux 6.7*（Security 一节：Network support for Landlock, Support network rules with TCP bind and connect） [https://kernelnewbies.org/Linux_6.7](https://kernelnewbies.org/Linux_6.7)
[22] NIST National Vulnerability Database. *CVE-2019-5736: runc container breakout via /proc/self/exe overwrite* (2019) [https://nvd.nist.gov/vuln/detail/cve-2019-5736](https://nvd.nist.gov/vuln/detail/cve-2019-5736)
[23] NIST National Vulnerability Database. *CVE-2022-0185: Linux kernel legacy_parse_param heap overflow in File System Context* (2022) [https://nvd.nist.gov/vuln/detail/cve-2022-0185](https://nvd.nist.gov/vuln/detail/cve-2022-0185)
[24] willsroot (Crusaders of Rust). *CVE-2022-0185 - Winning a $31337 Bounty after Pwning Ubuntu and Escaping Google's KCTF Containers* (2022-01-25) [https://www.willsroot.io/2022/01/cve-2022-0185.html](https://www.willsroot.io/2022/01/cve-2022-0185.html)
[25] Walsh, D. *Latest container exploit (runc) can be blocked by SELinux* (Red Hat Blog, 2019-02-28) [https://www.redhat.com/en/blog/latest-container-exploit-runc-can-be-blocked-selinux](https://www.redhat.com/en/blog/latest-container-exploit-runc-can-be-blocked-selinux)

---

上一篇：[SEC-10｜主机与内核｜Linux 权限模型与最小特权：User Namespace 映射、SUID 提权面、Capabilities 拆解与 no_new_privs](./10-linux-dac-capabilities.md) · [目录](./README.md) · 下一篇：[SEC-12｜主机与内核｜eBPF 运行时入侵检测与阻断：kprobe TOCTOU 绕过、LSM-BPF 同步拦截、Tetragon/Falco 性能预算与降噪](./12-ebpf-runtime-detection.md)
