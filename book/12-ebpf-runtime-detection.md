# SEC-12｜主机与内核｜eBPF 运行时入侵检测与阻断：kprobe TOCTOU 绕过、LSM-BPF 同步拦截、Tetragon/Falco 性能预算与降噪

> 🎯 **这篇文档解决什么问题**：即便配齐了 Linux Capabilities 裁剪（[SEC-10](./10-linux-dac-capabilities.md)）与 SELinux / Seccomp 静态白名单（[SEC-11](./11-lsm-selinux-seccomp.md)），一旦容器内业务进程遭遇远程代码执行（RCE）、内存无文件载荷注入或合法解释器被劫持，静态准入与启动期沙箱便不再感知运行期行为；而反过来，若在宿主机盲目部署传统内核模块（LKM）安全驱动，一次越界读就能引发全网宿主机 Kernel Panic，无差别挂载高频系统调用会瞬间烧穿 `18.05%` 节点 CPU，基于系统调用入口指针的探针会被并发线程 TOCTOU 掉包静默绕过，且一条「准确率 `99.9%`」的检测规则在百万分之一攻击基率下会产生高达 `99.90%` 的假阳性噪音淹没值班团队。本文拆解 eBPF 校验器安全边界、`tracepoint`/`kprobe` 指针竞态绕过机理、LSM-BPF 内联同步阻断、宿主机 CPU 与环形缓冲算术，以及贝叶斯基率降噪与策略灰度防自锁闭环。
>
> 使用方式：评估主机入侵检测（HIDS）选型与防绕过底座先读「导读」与第 1–2 章；核算节点性能开销、排查 RingBuf 丢事件或治理告警风暴看第 3–4 章；上线内核级 `SIGKILL` 阻断策略前严格执行第 5 章灰度规程与第 6 章的 12 条量化 Runbook。

## 导读 · 先给结论

现代 Linux 生产集群的运行时安全防线，成败取决于能否同时守住**宿主内核不崩、检查对象不漂移、算力损耗可控、告警信噪比可用**四条硬工程边界：

1. **淘汰 Ring 0 裸内核模块（LKM），全面转向静态验证有界执行的 eBPF**：`2024.07` CrowdStrike Falcon 内核驱动因单次越界内存读取直接造成全球 `850 万台`主机崩溃重启 [[1]](https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf) [[2]](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/)。eBPF 在加载期由内核 Verifier 验证控制流有界（上限 `1,000,000` 步、栈 `≤ 512 B`、尾调用 `≤ 33 层`）、禁裸指针解引用，并配合 BTF 与 CO-RE 一次编译跨内核运行 [[3]](https://datatracker.ietf.org/doc/html/rfc9669) [[4]](https://docs.kernel.org/bpf/verifier.html) [[5]](https://docs.kernel.org/bpf/btf.html)。
2. **`tracepoint:raw_syscalls` 与入口 `kprobe` 存在用户态内存 TOCTOU 竞态绕过，强对抗阻断必须下沉至 LSM-BPF**：入口参数指针仍驻留于用户态可写虚拟内存，攻击进程可借双线程并发（Phantom / Rexoit 类绕过）在 `bpf_probe_read_user_str()` 读完良性路径 `/usr/bin/id` 后将其覆写为 `/tmp/evil`，诱使内核 `getname_flags()` 二次拷贝执行恶意载荷 [[8]](https://www.usenix.org/legacy/event/woot07/tech/full_papers/watson/watson.pdf) [[9]](https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/Rex%20Guo%20Junyuan%20Lim%20-%20Phantom%20Attack%20-%20Evading%20System%20Call%20Monitoring.pdf)。Linux 5.7+ 的 LSM-BPF（`security_bprm_check`、`security_file_open`）在参数锁入内核对象 `linux_binprm` / `struct file` 后触发，内联返回 `-EPERM` 或同步 `SIGKILL`，实现 `0` 指令逃逸 [[12]](https://docs.kernel.org/bpf/prog_lsm.html) [[15]](https://tetragon.io/docs/concepts/enforcement/)。
3. **严禁挂载高频数据面系统调用，必须在内核 BPF Map 内前置过滤**：按 `tools/arith.py ebpf_budget` 复算，`64` 核节点单次钩子 `350 ns` 下，全量挂载 `read`/`write`（`33,000,000 events/s`）会烧掉 `11.55` 核（`18.05%` CPU），击穿 `2.00%` 预算红线（`3,657,143 events/s`）；仅挂控制面钩子并在内核态按敏感 Inode 预过滤（`180,000 events/s`），可将损耗压至 `0.06` 核（`0.10%` CPU）并保障 `BPF RingBuf` 零丢包 [[14]](https://tetragon.io/docs/concepts/ebpf/) [[17]](https://docs.kernel.org/bpf/ringbuf.html)。
4. **受制于贝叶斯基率谬误，脱离进程祖先树的单点规则必致告警雪崩**：按 Axelsson 模型与 `tools/arith.py base_rate` 复算，日均 $`10^8`$ 事件、攻击基率 $`p = 10^{-6}`$ 下，即便规则 `TPR = 99.9%`、`FPR = 0.1%`（$`10^{-3}`$），每日仍涌出 `99,999.9` 条误报淹没 `99.9` 条真告警，`PPV` 仅 `0.10%`（`999` 条误报兑 `1` 条真攻击）[[20]](https://dl.acm.org/doi/10.1145/357830.357849)。唯有叠加进程谱系树与正交约束把 `FPR` 压进 $`10^{-6}`$～$`10^{-7}`$，`PPV` 才能升至 `49.75%`～`90.83%`。

---

## 第 1 章 · 从内核模块崩溃到 eBPF 静态安全边界：为什么安全Agent不能裸跑在 Ring 0

在宿主机部署运行时入侵检测（HIDS）与端点检测响应（EDR）代理时，SRE 面临的首要矛盾是**内核态全量可见性与宿主机存活性之间的冲突**。纯用户态轮询 `/proc/<pid>/` 目录既无法观测生命周期仅数毫秒的瞬时短进程（如 `sh -c "curl ..."`），也会被内核级 Rootkit 轻易抹除痕迹；但一旦为了捕获全量执行与网络行为而将第三方安全代码塞进 `Ring 0` 内核态，任何一处内存越界、空指针解引用或自旋锁死锁，都会瞬间升级为整台物理机或云主机的灾难性停机。

### 1.1 2024.07 CrowdStrike 内核驱动全球宕机复盘与 LKM 的结构性死穴

2024 年 7 月 19 日（`2024.07`），CrowdStrike 向全球线上终端推送了 `Channel File 291`（`C-00000291*.sys`）运行时策略更新 [[1]](https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf)。运行于 `Ring 0` 内核态的 Falcon Sensor 驱动在解析命名管道规则时，解释器代码预期 `20` 个输入字段，而新模板携带了 `21` 个字段；缺失数组边界检查的驱动在读取第 `21` 个槽位时触发越界内存读取（`0x9c` 附近非法页错误）[[1]](https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf)。若该逻辑跑在用户态，后果仅是守护进程 `SIGSEGV` 自愈重启；但因共享内核地址空间且在引导早期加载，单次越界读直接造成全球约 `850 万台`主机蓝屏陷入重启死锁 [[2]](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/)。

在 Linux 生产集群中，传统可加载内核模块（LKM，如早期 `falco-kmod` 或 `sys_call_table` 劫持驱动）同样存在三项结构性死穴：

1. **零故障隔离边界**：LKM 享有与调度器、VFS 完全对等的 `Ring 0` 裸指针读写特权，空指针解引用、栈溢出或不可睡眠上下文阻塞分配会直接触发整机 Kernel Panic。
2. **内核 ABI 强绑定易断链**：Linux 不承诺稳定的内部模块 ABI；每次修补内核 CVE 升级小版本，`task_struct` / `file` 字段偏移变化都会导致未重编 `.ko` 加载失败使主机失明。
3. **覆写 `sys_call_table` 并发隐患**：清零 `CR0.WP` 劫持系统调用表的多模块共存时，一旦卸载顺序交错就会跳向已释放代码页引爆宕机。

![内核模块崩溃宿主而系统调用钩子存在指针竞态窗口](assets/12-ebpf-runtime-detection/fig-01.svg)

现代云原生基础设施因此确立硬铁律：**严禁向生产宿主机加载第三方安全 LKM 驱动**，全面转向受静态校验器约束的 eBPF（RFC 9669）与 Linux 5.7+ LSM-BPF 钩子 [[3]](https://datatracker.ietf.org/doc/html/rfc9669) [[12]](https://docs.kernel.org/bpf/prog_lsm.html)。

### 1.2 eBPF Verifier 如何在加载期静态证伪崩溃风险

eBPF 根除 Kernel Panic 的核心，在于内核**静态校验器（Verifier）**在 `bpf(BPF_PROG_LOAD)` 加载阶段实施两道形式化门禁 [[4]](https://docs.kernel.org/bpf/verifier.html)：

- **控制流有界性证明**：DFS 遍历拒绝一切无界回边与死代码；模拟全部分支路径要求验证总步数严格 `≤ 1,000,000` 条，单程序栈严格 `≤ 512 B`，尾调用链 `≤ 33 层`（`MAX_TAIL_CALL_CNT`），从数学上封死内核死循环与爆栈 [[4]](https://docs.kernel.org/bpf/verifier.html)。
- **寄存器区间追踪与异常表兜底**：校验器追踪 `R0`–`R10` 的指针类型与判空状态（如 `PTR_TO_MAP_VALUE_OR_NULL` 未判空直接解引用在加载期即报错拒止）。跨空间内存读取强制经由 `bpf_probe_read_kernel()` / `bpf_probe_read_user()` 等受控辅助函数；即便遇到未映射坏地址，内核异常表（`ex_table`）也会捕获缺页将缓冲区清零安全返回 `0`（错误码 `-EFAULT`），绝不触发内核 `Oops`！

![校验器静态证明有界执行从根源杜绝内核态崩溃](assets/12-ebpf-runtime-detection/fig-02.svg)

校验通过后，JIT 编译器将字节码直译为 `x86_64` / `arm64` 原生机器码，单次简单钩子仅耗 `200–500 ns` [[3]](https://datatracker.ietf.org/doc/html/rfc9669) [[14]](https://tetragon.io/docs/concepts/ebpf/)；配合内核 **BTF** 类型元数据（`/sys/kernel/btf/vmlinux`）与 `libbpf` **CO-RE** 加载期字段偏移重定位，无需在生产节点安装编译器与内核头文件即可跨内核版本稳定运行 [[5]](https://docs.kernel.org/bpf/btf.html) [[6]](https://nakryiko.com/posts/bpf-core-reference-guide/)。可用以下命令现场核验节点就绪度：

```bash
# 1. 验证内核是否暴露 vmlinux BTF 类型信息（CO-RE 免编译运行的前提）
ls -lh /sys/kernel/btf/vmlinux

# 2. 检查内核编译配置是否启用 BPF JIT 与 LSM-BPF（CONFIG_BPF_LSM=y）
grep -E 'CONFIG_(BPF_JIT|BPF_LSM|DEBUG_INFO_BTF)=' "/boot/config-$(uname -r)" 2>/dev/null || \
  zgrep -E 'CONFIG_(BPF_JIT|BPF_LSM|DEBUG_INFO_BTF)=' /proc/config.gz

# 3. 核验启动参数是否已将 bpf 加入活跃 LSM 链条（必须包含 bpf 才能激活 LSM-BPF 钩子！）
cat /sys/kernel/security/lsm
# 期望输出示例：lockdown,capability,yama,apparmor,bpf （或 capability,selinux,bpf）

# 4. 列出当前宿主机已加载的 lsm / tracepoint / kprobe 类型 BPF 程序及占用内存
sudo bpftool prog show | grep -E '^( *[0-9]+:|.*type (lsm|tracepoint|kprobe|raw_tracepoint))'
```

这里有一个极易踩坑的生产细节：即便发行版内核（如 Ubuntu 22.04/24.04、RHEL 9、Debian 12，内核 `≥ 5.15`）默认编译了 `CONFIG_BPF_LSM=y`，许多云镜像的 `/sys/kernel/security/lsm` 默认并未激活 `bpf` 模块 [[12]](https://docs.kernel.org/bpf/prog_lsm.html)。若输出中缺失 `bpf`，任何挂载到 `SEC("lsm/...")` 的阻断程序都会加载或附加失败，必须在 GRUB 启动参数 `GRUB_CMDLINE_LINUX` 的 `lsm=` 列表末尾追加 `,bpf`（切勿覆盖原有的 `selinux` 或 `apparmor`，见 [SEC-11](./11-lsm-selinux-seccomp.md)）并在灰度节点滚动重启生效。

---

## 第 2 章 · `kprobe` TOCTOU 指针竞态绕过与 LSM-BPF 同步内联阻断

把探针从 LKM 迁移到 eBPF 仅仅解决了「宿主机不被安全软件搞崩」的问题，远未解决「攻击者能否欺骗 eBPF 探针」以及「检出恶意行为时来不来得及拦住」。当前大量开源与自研 eBPF 监控工具为了实现简单，直接挂载在 `tracepoint:syscalls:sys_enter_execve`、`tracepoint:raw_syscalls:sys_enter` 或 `__x64_sys_execve` 入口 `kprobe` 上——在真实红蓝对抗与学术界安全审视下，这类**系统调用入口级探针存在无法修补的用户态内存竞态漏洞（TOCTOU）与异步阻断逃逸窗口** [[7]](https://www.ndss-symposium.org/ndss2003/traps-and-pitfalls-practical-problems-system-call-interposition-based-security-tools/) [[9]](https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/Rex%20Guo%20Junyuan%20Lim%20-%20Phantom%20Attack%20-%20Evading%20System%20Call%20Monitoring.pdf)。

### 2.1 Phantom / Rexoit 类绕过拆解：用户态虚拟内存的「双重读取（Double-Fetch）」竞态

早在 NDSS 2003 *Traps and Pitfalls* 与 USENIX WOOT 2007 系统调用包装器并发漏洞研究中，Garfinkel 与 Watson 就指出：任何在系统调用边界截获用户空间指针的监控器，只要与内核发生两次独立的跨空间内存拷贝，就必然暴露于并发线程掉包之下 [[7]](https://www.ndss-symposium.org/ndss2003/traps-and-pitfalls-practical-problems-system-call-interposition-based-security-tools/) [[8]](https://www.usenix.org/legacy/event/woot07/tech/full_papers/watson/watson.pdf)。IEEE S&P 2018 的内核 Double-Fetch 研究与 2021–2023 年公开的 **Phantom Attack** 及 Rexoit 类系统调用竞态研究，将此机制直接武器化到了系统调用级 eBPF 探针上 [[9]](https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/Rex%20Guo%20Junyuan%20Lim%20-%20Phantom%20Attack%20-%20Evading%20System%20Call%20Monitoring.pdf) [[10]](https://ieeexplore.ieee.org/document/8418614)。

顺着内核 `execve(const char __user *filename, ...)` 代码路径（`fs/exec.c` 与 `fs/namei.c`），逐纳秒还原绕过链条 [[11]](https://docs.kernel.org/filesystems/path-lookup.html)：

1. **陷入瞬间**：攻击进程包含共享同一虚拟内存（`CLONE_VM`）的主调用线程 `T1` 与并发篡改线程 `T2`，分绑两颗物理 CPU 核。`T1` 在可写内存 `ptr` 填入白名单路径 `"/usr/bin/id"` 后发起 `execve` 陷入内核。
2. **首读（Time-of-Check）**：`sys_enter_execve` 探针率先触发；此时参数尚未拷入内核，探针调用 `bpf_probe_read_user_str()` 读取用户页表拿到良性 `"/usr/bin/id"`，命中白名单静默放行。
3. **纳秒级并发掉包**：探针返回至内核调用 `getname_flags()` 之前的数百纳秒窗口内，另一核上的 `T2` 在死循环中原子覆写 `ptr` 内存为恶意载荷 `"/tmp/evil"`。
4. **二次读取（Time-of-Use）**：内核 VFS 调用 `strncpy_from_user()` 执行第二次拷贝，将掉包后的 `"/tmp/evil"` 锁入内核 `struct filename` 并装载执行——全程零安全告警 [[9]](https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/Rex%20Guo%20Junyuan%20Lim%20-%20Phantom%20Attack%20-%20Evading%20System%20Call%20Monitoring.pdf) [[11]](https://docs.kernel.org/filesystems/path-lookup.html)。

![系统调用入口读用户态指针会被并发线程掉包绕过](assets/12-ebpf-runtime-detection/fig-03.svg)

同类竞态同样击穿 `openat`（先传 `"/tmp/cache.log"` 再改 `"/etc/shadow"`）、`connect`（先填内部 DNS `10.96.0.10:53` 骗过 `sys_enter_connect`，`move_addr_to_kernel()` 前改为外部 C2 地址）以及 `renameat2(RENAME_EXCHANGE)` 原子目录软链接调包 [[8]](https://www.usenix.org/legacy/event/woot07/tech/full_papers/watson/watson.pdf) [[11]](https://docs.kernel.org/filesystems/path-lookup.html)。而若改在出口 `sys_exit_*` 采集，系统调用早已执行完毕（连接已发出、文件已打开），彻底丧失事前阻断能力。

### 2.2 LSM-BPF（KRSI）原理：在不可变内核对象上实施零竞态审计

根除指针竞态的唯一解法，是将检查点移至**内核完成用户态拷贝与 VFS 路径解析之后、危险操作真正生效之前**。Linux 5.7 合入主线的 **LSM-BPF**（KRSI，`BPF_PROG_TYPE_LSM`）将 eBPF 动态字节码直接挂载到内核安全模块 `security_*` 钩子上 [[12]](https://docs.kernel.org/bpf/prog_lsm.html) [[13]](https://lwn.net/Articles/808048/)：

- **`lsm/bprm_check_security`（`security_bprm_check(struct linux_binprm *bprm)`）**：内核 `getname_flags()` 与 `do_open_execat()` 已解析完软链接并锁定底层 `struct file *bprm->file` 与 `inode`，新程序指令尚未上 CPU，用户态线程 `T2` 改写原内存页完全无效 [[11]](https://docs.kernel.org/filesystems/path-lookup.html) [[12]](https://docs.kernel.org/bpf/prog_lsm.html)。
- **`lsm/file_open`（`security_file_open(struct file *file)`）**：触发于 `dentry` 查找完成后、`fd` 交付读写前，探针直读 `file->f_inode` 或经 `bpf_d_path()` 提取规范绝对路径，彻底免疫路径穿越与软链接欺骗 [[12]](https://docs.kernel.org/bpf/prog_lsm.html)。
- **`lsm/socket_connect`（`security_socket_connect`）**：`move_addr_to_kernel()` 已将目标 `sockaddr` 拷入内核栈，校验地址与外发 `SYN` 包 `100%` 一致。

![LSM-BPF 在内核拷贝完成后同步阻断恶意执行](assets/12-ebpf-runtime-detection/fig-04.svg)

以下最小 CO-RE `BPF_PROG_TYPE_LSM` 探针在 `bprm_check_security` 内直读内核态 `linux_binprm`，单次耗时约 `350 ns`，内联返回 `-EPERM`（`-1`）同步阻断 `memfd_create` 匿名内存无文件执行：

```c
// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1
#define S_ISREG(m) (((m) & 0170000) == 0100000)

char LICENSE[] SEC("license") = "GPL";

// 挂载至睡眠安全（sleepable）或常规 LSM bprm_check_security 钩子
SEC("lsm/bprm_check_security")
int BPF_PROG(block_memfd_exec, struct linux_binprm *bprm, int ret)
{
    // 若前置 LSM（如 SELinux/AppArmor）已拒绝，直接透传既有拒绝码
    if (ret != 0)
        return ret;

    // 直接读取内核态已解析锁定的 struct file 与底层 inode 链接计数
    struct file *file = BPF_CORE_READ(bprm, file);
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    unsigned int nlink = BPF_CORE_READ(inode, i_nlink);

    // memfd_create() 匿名内存文件或已 unlink 的落地后自删木马，i_nlink == 0
    if (nlink == 0) {
        u64 pid_tgid = bpf_get_current_pid_tgid();
        bpf_printk("LSM-BPF blocked fileless exec (nlink=0) tgid=%u\n", pid_tgid >> 32);
        return -EPERM; // 内联同步拒止：新载荷 0 指令上 CPU！
    }
    return 0;
}
```

审视上述探针：`BPF_CORE_READ(bprm, file)` 全程追踪内核页表，且返回值 `-EPERM` 直接中止 VFS 映射，无需经 `RingBuf` 唤醒用户态进程 [[12]](https://docs.kernel.org/bpf/prog_lsm.html) [[13]](https://lwn.net/Articles/808048/)。

### 2.3 异步响应的逃逸窗口 vs 内核同步内联拦截（`-EPERM` 与 `SIGKILL`）

传统「内核写 `RingBuf` → 用户态 Agent 评估规则 → 调 `kill(pid, SIGKILL)`」异步链路的端到端延迟在 `0.5–15 ms`（节点高负载或 GC 时达 `50–200 ms`）。在 `3.0 GHz` CPU 上，`5 ms` 足以跑完 $`1.5 \times 10^7`$ 条指令：读取 `/proc/1/environ` 经 UDP 外发凭据仅需 `< 300 μs`，利用容器逃逸覆写宿主机 `/etc/cron.d/` 仅需 `< 50 μs`，等到用户态信号抵达时窃密与持久化早已完成。

以 CNCF **Cilium Tetragon** 为代表的同步执行引擎在内核钩子内直接提供两级零窗口阻断 [[14]](https://tetragon.io/docs/concepts/ebpf/) [[15]](https://tetragon.io/docs/concepts/enforcement/)：

- **调用级软拒止（`Override` / LSM 返回 `-EPERM`）**：仅令当前违规系统调用失败返回 `-EPERM`，承载并发流量的主业务进程继续存活。
- **进程级硬终结（内核内联 `Sigkill`）**：对高置信度攻击子进程（如 Web Worker 派生 `/bin/bash` 外连）直接调用 `send_signal(SIGKILL)`，内核在返回用户态恢复指令指针前当场销毁任务结构，达成 **`0` 指令逃逸** [[15]](https://tetragon.io/docs/concepts/enforcement/)。

## 第 3 章 · Falco 与 Tetragon 引擎分野、CPU 算力预算与 RingBuf 防丢包工程

落地阶段随即面临两个工程问题：**同属 CNCF 生态的 `Falco` 与 `Cilium Tetragon` 如何分工？在每秒数千万次调用的 `64` 核宿主机上，如何守住 `2.00%` CPU 预算并杜绝缓冲区溢出漏报？**

### 3.1 `Falco`（`modern_ebpf`）与 `Cilium Tetragon` 的架构边界与选型准则

两款引擎的内核数据通路与定位截然不同 [[14]](https://tetragon.io/docs/concepts/ebpf/) [[16]](https://falco.org/docs/event-sources/kernel/)：

- **Falco（`modern_ebpf`）定位于异步多源合规审计总线**：基于 CO-RE 与 `BPF_MAP_TYPE_RINGBUF` 挂载 `sys_enter` / `sys_exit` 追踪点，将事件送入用户态规则引擎匹配 YAML 规则库，并支持插件消费 K8s Audit 与云审计日志 [[16]](https://falco.org/docs/event-sources/kernel/)；优势在合规规则生态，局限在内核预过滤较薄且用户态响应存毫秒级异步逃逸窗。
- **Cilium Tetragon 定位于内核预过滤、进程树与同步内联阻断**：围绕 `LSM-BPF` 与 BTF `kprobe` 构建，将 `TracingPolicy` CRD 中的命名空间、二进制与 CIDR 选择器下推至**内核态 `BPF Map`** 就地丢弃无关流量，命中策略时内联触发 `Override` 或 `SIGKILL` [[14]](https://tetragon.io/docs/concepts/ebpf/) [[15]](https://tetragon.io/docs/concepts/enforcement/)。

![Falco 擅长异步规则审计而 Tetragon 原生内联阻断](assets/12-ebpf-runtime-detection/fig-05.svg)

生产推荐正交协同：**跨云控制面日志与合规审计交由 Falco；承载公网入口、多租户容器与核心机密的宿主机防逃逸内联阻断统一交由 Tetragon 兜底**。

### 3.2 宿主机 eBPF 性能预算算术：为什么严禁挂载 `read` / `write`

「eBPF 单次执行只需几百纳秒，所以性能损耗可以忽略不计」是线上最危险的性能误判。纳秒级耗时一旦乘以数据面系统调用的千万级每秒触发频率，就会演变为吞噬数十百分比物理核的算力灾难。

设单台宿主机物理/逻辑核心数为 $`N_{\text{cores}}`$，目标挂载点在全机工作负载下的每秒触发率为 $`R_{\text{ev}}`$（单位：`events/s`），单个 eBPF 钩子包含上下文保存、BTF 指针链读取、BPF Map 哈希查找及可选 `RingBuf` 提交在内的平均驻留耗时为 $`t_{\text{hook}}`$（单位：`ns`）。则安全探针消耗的等效物理核数 $`C_{\text{ebpf}}`$、整机 CPU 占比 $`U_{\text{node}}`$，以及在严守宿主机 **`2.00%`（`2%`）安全算力预算红线**下允许的最大事件吞吐上限 $`R_{\max(2\%)}`$ 满足：

$$
C_{\text{ebpf}} = \frac{R_{\text{ev}} \times t_{\text{hook}}}{10^9}, \qquad U_{\text{node}} = \frac{C_{\text{ebpf}}}{N_{\text{cores}}} \times 100\%, \qquad R_{\max(2\%)} = \frac{0.02 \times N_{\text{cores}} \times 10^9}{t_{\text{hook}}}
$$

我们直接调用仓库内的复算脚本 `tools/arith.py ebpf_budget`，针对一台标准生产 `64` 核容器宿主机（混部高并发网关、Redis 缓存与微服务，典型 LSM/BTF 钩子均值 $`t_{\text{hook}} = 350\text{ ns}`$），对比四档挂载策略的真实算力开销：

```bash
# 档位 1：错误地全量挂载数据面 read/write/sendto/recvfrom（全机 33M/s = 33,000,000 events/s）
python3 tools/arith.py ebpf_budget 33000000 350 64
# 输出：eBPF 11.55 cores (18.05% node CPU), 2% cap = 3,657,143 events/s

# 档位 2：全量无过滤挂载高频文件探测 openat/newfstatat（全机 12M/s = 12,000,000 events/s）
python3 tools/arith.py ebpf_budget 12000000 350 64
# 输出：eBPF 4.20 cores (6.56% node CPU), 2% cap = 3,657,143 events/s

# 档位 3：仅挂载进程/网络/敏感文件控制面钩子但未做命名空间预过滤（2M/s = 2,000,000 events/s）
python3 tools/arith.py ebpf_budget 2000000 350 64
# 输出：eBPF 0.70 cores (1.09% node CPU), 2% cap = 3,657,143 events/s

# 档位 4：仅挂载控制面 LSM 钩子 + 内核态 BPF Map 选择器预过滤（180k/s = 180,000 events/s）
python3 tools/arith.py ebpf_budget 180000 350 64
# 输出：eBPF 0.06 cores (0.10% node CPU), 2% cap = 3,657,143 events/s
```

![无差别挂钩读写系统调用会烧穿 18.05% 节点算力](assets/12-ebpf-runtime-detection/fig-06.svg)

1. **`64` 核、`350 ns` 下 `2.00%` 预算的绝对频率天花板为 `3,657,143 events/s`**：全量挂载 `read`/`write`（`33M/s` = `33,000,000 events/s`）会烧掉 `11.55` 核（`18.05%` CPU）；全量 `openat`/`stat`（`12M/s` = `12,000,000 events/s`）亦吃掉 `4.20` 核（`6.56%` CPU），直接拉爆在线服务尾延迟。
2. **只挂控制面状态变迁，并在内核 BPF Map 预过滤**：仅挂载 `execve`、`connect`、`file_open` 控制面事件（`2M/s` = `2,000,000 events/s`，`0.70` 核 / `1.09%` CPU），再用内核哈希表按 Inode / CIDR 忽略 `90%+` 良性访问（入队压至 `≤ 180,000/s` 即 `180k/s`），内核开销仅 `0.06` 核（`0.10%` CPU），连同守护进程总损耗稳定在 `0.10%–1.09%` CPU [[14]](https://tetragon.io/docs/concepts/ebpf/)。

### 3.3 `BPF RingBuf` 环形缓冲容量规划与内核指令级实测剖析

高并发突发下的缓冲区溢出丢包（Buffer Drops）会被攻击者通过前置系统调用洪泛用来掩护提权。Linux 5.8 **`BPF_MAP_TYPE_RINGBUF`** 以跨核共享无锁环形队列取代旧式 per-CPU `perf_event_array`，消除单核突发溢出与乱序问题，并支持 `bpf_ringbuf_reserve()` 零拷贝原地写入 [[17]](https://docs.kernel.org/bpf/ringbuf.html) [[18]](https://nakryiko.com/posts/bpf-ringbuf/)。

![内核态提前过滤把环形缓冲吞吐压降两个数量级](assets/12-ebpf-runtime-detection/fig-07.svg)

生产环境应将共享 `BPF RingBuf` 设为 `16–64 MiB`，并将 `ringbuf_lost == 0`（`falco_kernel_n_drops_buffer_total == 0` 与 `tetragon_ringbuf_perf_event_lost_total == 0`）设为硬告警 [[17]](https://docs.kernel.org/bpf/ringbuf.html) [[19]](https://falco.org/docs/metrics/)。排查探针耗时可短暂开启 `bpf_stats_enabled` 采样 `10 s` 后立即归 `0` [[22]](https://docs.kernel.org/bpf/bpftool.html)：

```bash
# 1. 临时开启内核级 BPF 运行耗时与触发次数统计，静默采样 10 s 后立即复位关闭
sudo sysctl -w kernel.bpf_stats_enabled=1
sleep 10
sudo bpftool prog show --json | jq -r '
  .[] | select(.run_cnt != null and .run_cnt > 0) |
  "\(.id)\t\(.type)\t\(.name)\truns=\(.run_cnt)\tavg_ns=\((.run_time_ns / .run_cnt) | floor)"
' | sort -k5 -t'=' -nr | head -n 10
sudo sysctl -w kernel.bpf_stats_enabled=0

# 2. 对耗时排名第一的可疑 BPF 程序（例如 ID=412）做 5 秒硬件 PMU 周期与缓存未命中剖析
sudo bpftool prog profile id 412 duration 5 cycles instructions llc_misses
```

若 `avg_ns` 明显超过 `800 ns` 或单程序每秒 `runs` 突破百万级，即可当场定位到未做前置过滤的罪魁探针并针对性裁剪选择器。

---

## 第 4 章 · 安全告警的贝叶斯基率谬误与进程祖先树降噪

解决了「抓得准、拦得住、不耗 CPU」之后，几乎所有初次全量铺开 eBPF 运行时检测的团队都会撞上一堵令值班室崩溃的墙：**漏报似乎变少了，但每天涌入安全运营中心（SOC）与 SRE On-call 群的高优告警高达数万条——持续两周后，所有人开始习惯性批量点「已忽略」，直到真正的入侵混在噪音中畅通无阻**。

这并非规则编写者不够努力，背后是一条冷酷的概率论铁律：**入侵检测中的贝叶斯基率谬误（The Base-Rate Fallacy）**。

### 4.1 Axelsson 基率定律复算：为什么「准确率 `99.9%`」的规则只有 `0.10%` 精确率

1999 年，Stefan Axelsson 在 RAID 研讨会（后发表于 ACM TISSEC）发表了奠定现代入侵检测度量体系的经典论文，首次用条件概率证明：**在超大规模正常系统行为与极低频真实攻击的极端不对称分布下，决定告警系统生死的主导变量根本不是检出率（`TPR`），而是假阳性误报率（`FPR`）的数量级** [[20]](https://dl.acm.org/doi/10.1145/357830.357849)。2010 年 Robin Sommer 与 Vern Paxson 在 IEEE S&P 进一步指出，这也是脱离确定性上下文的黑盒机器学习异常检测在生产安全运营中屡屡受挫的根本原因 [[21]](https://ieeexplore.ieee.org/document/5504793)。

设生产集群每日经内核预过滤后进入规则评估的事件总数为 $`N`$（中等规模集群典型值 $`N = 10^8`$，即 `1 亿次/天`），其中真正属于恶意攻击行为的先验基率（Base Rate）为 $`p = P(\text{Attack})`$（典型值 $`p = 10^{-6}`$，即每百万次敏感调用中含 `1` 次真实攻击步骤）。设检测规则的真阳性率（灵敏度）为 $`\text{TPR} = P(\text{Alert} \mid \text{Attack})`$，单事件假阳性率（误报率）为 $`\text{FPR} = P(\text{Alert} \mid \text{Benign})`$。则每日真阳性告警数 $`\text{TP}`$、每日假阳性误报数 $`\text{FP}`$，以及值班工程师最关心的**阳性预测值 / 告警精确率（Positive Predictive Value，`PPV`，即收到一条告警时它真是攻击的概率）**严格服从贝叶斯公式：

$$
\text{TP} = N \cdot p \cdot \text{TPR}, \qquad \text{FP} = N \cdot (1 - p) \cdot \text{FPR}, \qquad \text{PPV} = \frac{\text{TP}}{\text{TP} + \text{FP}} = \frac{p \cdot \text{TPR}}{p \cdot \text{TPR} + (1 - p) \cdot \text{FPR}}
$$

我们运行 `tools/arith.py base_rate` 脚本，固定日事件量 $`N = 10^8`$ 与真实攻击基率 $`p = 10^{-6}`$，逐级压低误报率 `FPR`，观察 `PPV` 精确率的跃迁轨迹：

```bash
# 场景 A：号称「准确率 99.9%」的对称检测器（TPR = 99.9%, FPR = 0.1% = 10^-3）
python3 tools/arith.py base_rate 1e-6 0.999 0.001 1e8
# 输出：PPV precision 0.10% (TP 99.9/day vs FP 99,999.9/day)

# 场景 B：常规调优规则（TPR = 99%, FPR = 0.01% = 10^-4，脚本默认基准算例）
python3 tools/arith.py base_rate 1e-6 0.99 0.0001 1e8
# 输出：PPV precision 0.98% (TP 99.0/day vs FP 10,000.0/day)

# 场景 C：增加容器命名空间排除（TPR = 99%, FPR = 10^-5）
python3 tools/arith.py base_rate 1e-6 0.99 1e-5 1e8
# 输出：PPV precision 9.01% (TP 99.0/day vs FP 1,000.0/day)

# 场景 D：叠加进程祖先树与二进制路径约束（TPR = 99%, FPR = 10^-6）
python3 tools/arith.py base_rate 1e-6 0.99 1e-6 1e8
# 输出：PPV precision 49.75% (TP 99.0/day vs FP 100.0/day)

# 场景 E：叠加祖先树 + 镜像签名 + 出口非私网 CIDR 多维交集（TPR = 99%, FPR = 10^-7）
python3 tools/arith.py base_rate 1e-6 0.99 1e-7 1e8
# 输出：PPV precision 90.83% (TP 99.0/day vs FP 10.0/day)
```

![低基率下千分之一误报使告警精确率跌至 0.10%](assets/12-ebpf-runtime-detection/fig-08.svg)

直视场景 A 的数字：一条在实验室测试集上取得 **`TPR = 99.9%`、`FPR = 0.1%`（即俗称「准确率高达 `99.9%`」）** 的优秀规则，一旦放到日均 $`10^8`$ 事件、基率 $`10^{-6}`$ 的生产集群中，每天抓获 `99.9` 条真实攻击动作的同时，会轰出整整 **`99,999.9` 条假阳性误报**——告警精确率 **`PPV` 仅有 `0.10%`（精确值为 `0.0998% < 0.1%`）**！换算到值班体感上，SRE 每点开 `1,000` 条告警工单，里面有 **`999` 条是误报**，只有 **`1` 条是真攻击**；哪怕把 `FPR` 压低十倍到 `0.01%`（$`10^{-4}`$），每天仍有 `10,000.0` 条误报，`PPV = 0.98%` 依然不足百分之一。

贝叶斯分母中的 $`(1 - p) \cdot \text{FPR} \approx \text{FPR}`$ 揭示了唯一的破局路径：**只要单事件 `FPR` 大于攻击先验基率 $`p`$（$`10^{-6}`$），假阳性就必然在数量上压倒真阳性；只有将规则的综合 `FPR` 压进 $`10^{-6}`$ 甚至 $`10^{-7}`$ 量级，`PPV` 才会跨越 `49.75%` 直抵 `90.83%`（每天仅 `10.0` 条误报），真正具备页面寻呼（Page）甚至自动同步阻断的工程资格**！

### 4.2 用进程祖先谱系树（Process Ancestry Tree）与正交特征交集把 `FPR` 压降四个数量级

扁平单点规则（如「容器内运行 `curl` 或 `/bin/sh` 即告警」）因全天命中 K8s 健康探针与 CI Runner 构建任务，`FPR` 长期卡在 $`10^{-3}`$～$`10^{-4}`$。将 `FPR` 压至 $`10^{-7}`$ 依靠**进程祖先谱系树与多维正交条件交集** [[14]](https://tetragon.io/docs/concepts/ebpf/)：

1. **工作负载不可变边界**：关联 `cgroup_id` 隔离 `ci-runners` 与在线交易命名空间；在线容器 PID 1 启动稳态后不应再派生交互式 Shell。
2. **内核完整父子进程树（`exec_id` / `parent_exec_id`）**：Tetragon 在内核 Map 中维护完整家谱 [[14]](https://tetragon.io/docs/concepts/ebpf/)——`containerd-shim → /usr/bin/curl 127.0.0.1:8080/ready` 属良性探针豁免；而 `containerd-shim → /usr/bin/java → /bin/sh → /usr/bin/curl 198.51.100.42` 则是业务进程异常派生 Shell 子树的高置信度 RCE 信号。
3. **敏感对象正交叠加**：组合「业务进程派生 Shell」$`\land`$「读 SA Token 或外连非私网 CIDR」；单条件偶发率 $`10^{-3}`$、$`10^{-2}`$、$`10^{-2}`$ 正交相乘即可将综合 `FPR` 压入 $`10^{-7}`$。

---

## 第 5 章 · `TracingPolicy` 四阶段金丝雀灰度与防业务误杀熔断闭环

当安全规则从「异步发告警日志」升级为「内核 LSM-BPF 内联返回 `-EPERM` 或同步 `SIGKILL`」时，安全策略本身就变成了与生产核心代码同等级的高危变更——**一条漏掉某款监控 Sidecar 或热更新脚本的 `Sigkill` 策略，如果直接全集群一键下发，会在 `1 s` 内把全网数千个在线业务 Pod 的主进程全部杀光，酿成不亚于内核崩溃的人为自我拒绝服务（Self-DoS）事故**。

因此，任何带有阻断动作（`Override` / `Sigkill`）的运行时策略，必须严格遵循与软件发布同构的**进程树基线收敛与四阶段灰度防自锁闭环** [[15]](https://tetragon.io/docs/concepts/enforcement/) [[23]](https://csrc.nist.gov/pubs/sp/800/61/r3/final)。

![进程树基线收敛与四阶段灰度防止阻断策略误杀业务](assets/12-ebpf-runtime-detection/fig-09.svg)

### 5.1 命名空间作用域 `TracingPolicyNamespaced` 实战配置剖析

在 Kubernetes 多租户集群中，首要防自锁原则是**尽量使用命名空间级 `TracingPolicyNamespaced` 配合精确 `podSelector`，严禁未经限定直接在全局 `TracingPolicy` 上对全主机（含 `kubelet`、`containerd`、`sshd` 宿主机守护进程，见 [SEC-13](./13-bastion-ssh-audit.md)）下发 `Sigkill`** [[15]](https://tetragon.io/docs/concepts/enforcement/)。

下面给出生产环境经过实战打磨的 `TracingPolicyNamespaced` 清单，在 `prod-checkout` 命名空间内挂载 LSM `security_bprm_check` 与 `security_file_open` 钩子：既同步阻断容器内任何落入 `/tmp`、`/dev/shm`、`/var/tmp` 可写目录的未授权落地木马执行，又保护 Kubernetes ServiceAccount Token 免受非授权二进制（如被注入的 `curl`/`cat`/`python3`）窃取：

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: checkout-lsm-anti-rce
  namespace: prod-checkout
spec:
  # 阶段控制：仅绑定当前灰度批次标签的业务 Pod，绝不波及同命名空间其他组件
  podSelector:
    matchLabels:
      app: checkout-api
      security.sre.io/ebpf-tier: canary-1pct
  lsmHooks:
    # 钩子 1：挂载 LSM bprm_check_security，拦截从临时可写目录启动任何新可执行文件
    - hook: "bprm_check_security"
      args:
        - index: 0
          type: "linux_binprm"
      selectors:
        - matchArgs:
            - index: 0
              operator: "Prefix"
              values:
                - "/tmp/"
                - "/dev/shm/"
                - "/var/tmp/"
          matchActions:
            # 灰度期先仅保留 Post（只发审计事件），验收 PPV 达标后再启用 Override / Sigkill
            - action: Post
            - action: Override
              argError: -1   # 内联返回 -EPERM (-1)，新木马 0 指令上 CPU，父进程收到拒绝码
    # 钩子 2：挂载 LSM file_open，禁止 Shell 与网络工具窃取容器内 K8s SA 凭据
    - hook: "file_open"
      args:
        - index: 0
          type: "file"
      selectors:
        - matchBinaries:
            - operator: "In"
              values:
                - "/bin/sh"
                - "/bin/bash"
                - "/usr/bin/curl"
                - "/usr/bin/wget"
                - "/usr/bin/cat"
          matchArgs:
            - index: 0
              operator: "Prefix"
              values:
                - "/var/run/secrets/kubernetes.io/serviceaccount/"
                - "/run/secrets/kubernetes.io/serviceaccount/"
          matchActions:
            - action: Post
            - action: Sigkill # 确认已进入凭据窃取阶段，内核态零窗口同步终结攻击子进程
```

注意上述策略对 `Override`（`argError: -1`）与 `Sigkill` 的分级：在 `bprm_check_security` 返回 `-EPERM` 仅拒绝该次违规子调用，确保主交易进程存活；仅在确认 `/bin/bash` 或 `/usr/bin/curl` 正窃取 `/var/run/secrets/kubernetes.io/serviceaccount/` 凭据时，才精准对攻击子进程下发 `Sigkill` [[15]](https://tetragon.io/docs/concepts/enforcement/)。

### 5.2 五步零误杀上线规程与异常秒级熔断开关

将上图闭环落地为不可跳步的变更流水线：

1. **纯审计采集 `7 d` 基线**：首次下发仅保留 `action: Post`，覆盖至少 `7 d` 完整业务周期，自动收敛合法二进制与父子进程谱系树。
2. **剥离良性运维流**：推动健康检查改用静态 HTTP/gRPC 探针；确需保留的运维工具（见 [SEC-13](./13-bastion-ssh-audit.md)）按绝对路径与镜像摘要显式豁免。
3. **影子告警验 `PPV`**：试跑 `48 h` 核算单事件误报率 `FPR ≤ 10^-6`、精确率 `PPV ≥ 49.75%`，且目标服务预期误杀数 `== 0`。
4. **按标签 `1%→10%→100%` 放量**：通过 `podSelector` 按 `1%→10%→100%` 递增开启阻断，每档观察 `24 h`，核对 HTTP `5xx` 与容器重启率零偏离。
5. **异常秒级熔断摘除**：一旦 eBPF `CPU > 2.00%`、`ringbuf_lost > 0` 或发生 **`1 次`** 业务误阻断，在 `< 10 s` 内删除对应 `TracingPolicyNamespaced`（钩子原子卸载无需重启 Pod）退回纯审计态 [[15]](https://tetragon.io/docs/concepts/enforcement/) [[23]](https://csrc.nist.gov/pubs/sp/800/61/r3/final)。

---

## 第 6 章 · Runbook：eBPF 运行时入侵检测、LSM-BPF 阻断与降噪加固排障清单

部署主机 eBPF 安全底座、评审高危内联阻断策略或排查宿主机软中断/CPU 突增与漏报时，逐项核对以下 12 条量化门禁：

- [ ] **清零第三方裸内核模块（LKM）安全驱动**：在全集群宿主机执行 `lsmod | grep -E 'falco|sysdig|datto|edr_kmod'`；判定阈值：非内核上游主线的第三方安全 `.ko` 模块数量 `= 0`；存量 LKM 探针限期迁移至 CO-RE eBPF 模式，彻底消除升级断链与 `Ring 0` 越界 Panic 隐患。
- [ ] **宿主机 BTF 元数据与 LSM-BPF 启动链激活核验**：巡检节点 `test -s /sys/kernel/btf/vmlinux && grep -qw bpf /sys/kernel/security/lsm && echo OK`；判定阈值：生产节点 `100%` 输出 `OK` 且内核版本 `≥ 5.15` LTS；缺失 `bpf` 的镜像在 `GRUB_CMDLINE_LINUX` 的 `lsm=` 列表末尾追加 `,bpf` 并滚动重建节点池。
- [ ] **高对抗策略挂载面防 TOCTOU 审计**：导出全部开启阻断或高危告警的策略定义，核查钩子类型 `kubectl get tracingpolicies,tracingpoliciesnamespaced -A -o yaml | grep -E 'hook:|tracepoint'`；判定阈值：用于防逃逸与内联阻断的策略 `100%` 挂载于 `lsmHooks`（如 `bprm_check_security`、`file_open`、`socket_connect`）或内核对象拷贝完成后的内部函数，严禁仅依赖 `sys_enter_*` 原始用户态指针做放行白名单。
- [ ] **高频数据面系统调用挂载禁令检查**：用 `sudo bpftool link show` 与 `sudo bpftool prog show` 审计已挂载函数名；判定阈值：挂载在 `sys_read`、`sys_write`、`vfs_read`、`vfs_write`、`epoll_wait`、`futex` 上的常驻安全探针数量 `= 0`；发现违规高频钩子立即摘除，改挂打开/建连控制面事件。
- [ ] **宿主机 eBPF 算力预算复算与 `bpftool` 实测门禁**：按节点峰值事件率运行 `python3 tools/arith.py ebpf_budget <events_s> <avg_ns> <cores>`，并在业务高峰期抽样开启 `sudo sysctl -w kernel.bpf_stats_enabled=1` 采样 `10 s` 后关闭；判定阈值：全机安全 BPF 程序总开销 `< 2.00%` 节点 CPU（目标 `< 1.09%`），单次钩子均值 `< 800 ns`；采样结束后确认 `kernel.bpf_stats_enabled == 0`。
- [ ] **共享内存 `BPF RingBuf` 零溢出丢包监控**：采集 Prometheus 指标 `rate(tetragon_ringbuf_perf_event_lost_total[5m])` 与 `rate(falco_kernel_n_drops_buffer_total[5m])`；判定阈值：稳态与发版高峰期丢包速率严格 `== 0`；若大于 `0`，先下推内核 BPF Map 过滤条件削减入队量（目标 `≤ 180,000 events/s`），再将 RingBuf 容量上调至 `32–64 MiB`。
- [ ] **守护进程用户态资源硬限额（cgroup 隔离）配置**：检查 Kubernetes DaemonSet `tetragon` 与 `falco` 的容器 `resources.limits` 及宿主机进程优先级；判定阈值：必须配置明确的 CPU/Memory `limits`（如单机 `CPU ≤ 2 cores`、`Memory ≤ 1.5 GiB`）且禁止赋予 `system-node-critical` 抢占核心 kubelet 资源，确保用户态 Agent 异常绝不拖垮宿主机控制面。
- [ ] **实时攻击验证与无文件执行（`memfd`）红队演练**：在隔离预发命名空间运行无害模拟测试（用双线程并发修改 `execve` 参数路径，以及通过 `memfd_create` 执行内存测试程序 `/bin/echo`），同时用 `tetra getevents -o compact --namespace staging-test` 观测；判定阈值：LSM-BPF `100%` 捕获真实内核路径并以 `-EPERM` 原地阻断内存匿名 ELF 执行，响应逃逸指令数 `= 0`。
- [ ] **告警规则贝叶斯精确率（`PPV`）上线准入核算**：新告警接入值班寻呼（Pager）前运行 `python3 tools/arith.py base_rate <先验基率> <TPR> <实测FPR> <日事件数>`；判定阈值：实测单事件假阳性率 `FPR ≤ 10^-6`、告警精确率 `PPV ≥ 49.75%`（自动阻断规则要求 `FPR ≤ 10^-7`、`PPV ≥ 90.83%`）；未达标规则一律降级为仅入湖供事后威胁狩猎，严禁直推值班手机。
- [ ] **阻断策略命名空间作用域与宿主守护进程豁免核查**：扫描集群级 `TracingPolicy`（非 Namespaced）内包含 `Sigkill` 或 `Override` 的条目；判定阈值：无 `podSelector`/`namespaceSelector` 限制的全局 `Sigkill` 策略数 `= 0`，且宿主机 `systemd`（PID 1）、`kubelet`、`containerd`、`sshd` 具备明确防误杀保护。
- [ ] **四阶段金丝雀灰度烘烤周期审计**：核查 CI/CD 安全策略仓库变更记录；判定阈值：每条新增阻断策略必须具备 `≥ 7 d` 纯 `Post` 审计基线记录，并按 `1%→10%→100%` 分至少三批灰度推进（每批间隔 `≥ 24 h`），零跳步直推全量记录。
- [ ] **`10 s` 紧急熔断摘除开关（Kill-Switch）季度实战演练**：每季度在预发集群模拟一次 `TracingPolicy` 误阻断业务调用故障，执行一键摘除命令 `kubectl delete tracingpolicynamespaced <name> -n <ns>` 并通过 `tetra status` 核验内核钩子卸载延迟；判定阈值：从发出摘除指令到业务接口 `100%` 恢复正常耗时 `< 10 s`，且无需重启任何业务 Pod。

---

## 延伸阅读

- 若需梳理容器启动前如何通过 User Namespace、Capabilities 最小化与 `no_new_privs` 收缩内核攻击面，以及 SELinux 标签与 Seccomp-BPF 静态系统调用白名单如何与本文的动态 LSM-BPF 构成纵深互补，回看 [SEC-10｜Linux 权限模型与最小特权](./10-linux-dac-capabilities.md) 与上一篇 [SEC-11｜强制访问控制与系统调用过滤](./11-lsm-selinux-seccomp.md)。
- 宿主机运维人员的合法 SSH 登录、JIT 临时提权如何与恶意横向移动区分，以及 Tetragon/Falco 产出的高价值入侵取证事件如何写入防篡改 WORM 存储以防攻击者擦除痕迹，紧接着读下一篇 [SEC-13｜生产运维访问与不可篡改审计](./13-bastion-ssh-audit.md)；集群准入层对 `TracingPolicy` 与特权 DaemonSet 的门禁校验见 [SEC-14｜Kubernetes 控制面安全加固](./14-k8s-controlplane-security.md) 与 [SEC-15｜准入控制护栏与防死锁设计](./15-admission-webhook-resilience.md)。
- 关于 Linux CFS/EEVDF 调度器、内核页表与虚拟化底座的通用性能剖析方法，可交叉参阅兄弟卷 [`SRE-System`](https://zyaochen.github.io/sre-system/)；本篇 `ebpf_budget` 与 `base_rate` 两组核心算术公式的参数表与脚本源码详见 [SEC-22｜安全工程算术速查](./22-security-arithmetic.md) 第 4 章，主机失陷应急止血流程汇总于 [SEC-21｜安全与韧性 Runbook 总表](./21-security-runbook-index.md)。

## 参考文献

[1] CrowdStrike. *External Technical Root Cause Analysis — Channel File 291* (2024) [https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf](https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf)
[2] Microsoft Official Blog. *Helping our customers through the CrowdStrike outage* (2024) [https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/)
[3] D. Thaler (Ed.). *RFC 9669: BPF Instruction Set Architecture (ISA)* (2024) [https://datatracker.ietf.org/doc/html/rfc9669](https://datatracker.ietf.org/doc/html/rfc9669)
[4] Linux Kernel Organization. *eBPF Verifier (Documentation/bpf/verifier.rst)* (2025) [https://docs.kernel.org/bpf/verifier.html](https://docs.kernel.org/bpf/verifier.html)
[5] Linux Kernel Organization. *BPF Type Format (BTF) Specification (Documentation/bpf/btf.rst)* (2025) [https://docs.kernel.org/bpf/btf.html](https://docs.kernel.org/bpf/btf.html)
[6] A. Nakryiko. *BPF CO-RE (Compile Once – Run Everywhere) Reference Guide* (2020) [https://nakryiko.com/posts/bpf-core-reference-guide/](https://nakryiko.com/posts/bpf-core-reference-guide/)
[7] T. Garfinkel. *Traps and Pitfalls: Practical Problems in System Call Interposition Based Security Tools* (NDSS 2003) [https://www.ndss-symposium.org/ndss2003/traps-and-pitfalls-practical-problems-system-call-interposition-based-security-tools/](https://www.ndss-symposium.org/ndss2003/traps-and-pitfalls-practical-problems-system-call-interposition-based-security-tools/)
[8] R. N. M. Watson. *Exploiting Concurrency Vulnerabilities in System Call Wrappers* (USENIX WOOT 2007) [https://www.usenix.org/legacy/event/woot07/tech/full_papers/watson/watson.pdf](https://www.usenix.org/legacy/event/woot07/tech/full_papers/watson/watson.pdf)
[9] R. Guo, J. Lim. *Phantom Attack: Evading System Call Monitoring via Userspace Concurrency* (DEF CON 29, 2021) [https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/Rex%20Guo%20Junyuan%20Lim%20-%20Phantom%20Attack%20-%20Evading%20System%20Call%20Monitoring.pdf](https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/Rex%20Guo%20Junyuan%20Lim%20-%20Phantom%20Attack%20-%20Evading%20System%20Call%20Monitoring.pdf)
[10] M. Xu, C. Qian, K. Lu, M. Backes, T. Kim. *Precise and Scalable Detection of Double-Fetch Bugs in OS Kernels* (IEEE S&P 2018) [https://ieeexplore.ieee.org/document/8418614](https://ieeexplore.ieee.org/document/8418614)
[11] Linux Kernel Organization. *Pathname Lookup in the Linux VFS (Documentation/filesystems/path-lookup.rst)* (2025) [https://docs.kernel.org/filesystems/path-lookup.html](https://docs.kernel.org/filesystems/path-lookup.html)
[12] Linux Kernel Organization. *LSM BPF Programs (Documentation/bpf/prog_lsm.rst)* (2025) [https://docs.kernel.org/bpf/prog_lsm.html](https://docs.kernel.org/bpf/prog_lsm.html)
[13] J. Corbet. *KRSI — the other BPF security module* (LWN.net, 2019) [https://lwn.net/Articles/808048/](https://lwn.net/Articles/808048/)
[14] CNCF Cilium Project. *Tetragon Documentation — eBPF Runtime Security Concepts* (2025) [https://tetragon.io/docs/concepts/ebpf/](https://tetragon.io/docs/concepts/ebpf/)
[15] CNCF Cilium Project. *Tetragon In-Kernel Enforcement and TracingPolicy Specification* (2025) [https://tetragon.io/docs/concepts/enforcement/](https://tetragon.io/docs/concepts/enforcement/)
[16] CNCF Falco Project. *Falco Kernel Event Sources — Modern eBPF Probe* (2025) [https://falco.org/docs/event-sources/kernel/](https://falco.org/docs/event-sources/kernel/)
[17] Linux Kernel Organization. *BPF Ring Buffer (Documentation/bpf/ringbuf.rst)* (2025) [https://docs.kernel.org/bpf/ringbuf.html](https://docs.kernel.org/bpf/ringbuf.html)
[18] A. Nakryiko. *BPF Ring Buffer — Usage, Design, and Benchmarks* (2020) [https://nakryiko.com/posts/bpf-ringbuf/](https://nakryiko.com/posts/bpf-ringbuf/)
[19] CNCF Falco Project. *Falco Performance Metrics and Syscall Buffer Drops* (2025) [https://falco.org/docs/metrics/](https://falco.org/docs/metrics/)
[20] S. Axelsson. *The Base-Rate Fallacy and the Difficulty of Intrusion Detection* (RAID 1999 / ACM TISSEC 2000) [https://dl.acm.org/doi/10.1145/357830.357849](https://dl.acm.org/doi/10.1145/357830.357849)
[21] R. Sommer, V. Paxson. *Outside the Closed World: On Using Machine Learning for Network Intrusion Detection* (IEEE S&P 2010) [https://ieeexplore.ieee.org/document/5504793](https://ieeexplore.ieee.org/document/5504793)
[22] Linux Kernel Organization. *bpftool Manual & BPF Runtime Statistics* (2025) [https://docs.kernel.org/bpf/bpftool.html](https://docs.kernel.org/bpf/bpftool.html)
[23] NIST. *Special Publication 800-61r3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management* (2025) [https://csrc.nist.gov/pubs/sp/800/61/r3/final](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

---

上一篇：[SEC-11｜主机与内核｜强制访问控制与系统调用过滤：SELinux/AppArmor 标签隔离、Seccomp-BPF 白名单与 Landlock 沙箱](./11-lsm-selinux-seccomp.md) · [目录](./README.md) · 下一篇：[SEC-13｜主机与内核｜生产运维访问与不可篡改审计：SSH CA 短期证书、JIT 临时提权、会话录屏与 WORM 审计防擦除](./13-bastion-ssh-audit.md)
