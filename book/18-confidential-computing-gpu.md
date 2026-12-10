# SEC-18｜AI 安全与韧性｜机密计算与可信执行环境：Intel TDX / AMD SEV-SNP 内存加密、远程证明与 NVIDIA GPU TEE 性能边界

> 🎯 **这篇文档解决什么问题**：静态落盘有 KMS 信封加密（`SEC-05`），网络传输有双向 mTLS 1.3（`SEC-02`），但大模型权重、医疗金融隐私语料与推理 KV Cache 一旦载入内存与显存计算，在传统云主机与 Kubernetes 节点上便处于明文裸奔状态——宿主机 `root`、失陷的 Hypervisor、恶意云运维甚至拔走内存条的机房人员，都能通过 `/dev/mem`、DMA 或虚拟页重映射直接窃取 `140 GB` 明文权重与用户 Prompt。机密计算（Confidential Computing）借助 CPU 与 GPU 硅片硬件隔离将宿主机内核与虚拟化层彻底踢出可信计算基（TCB），但也引入了 PCIe 弹跳缓冲（Bounce Buffer）带宽折损、固件微码升级导致远程证明（Remote Attestation）拒发密钥自锁，以及内存崩溃转储（`kdump`）全密文不可读等工程难题。本文沿着信任根与身份、最小权限与隔离、供应链与变更可信、检测响应与防自锁四个安全与韧性维度，拆解 Intel TDX / AMD SEV-SNP 硬件防线、IETF RATS 远程证明协议、NVIDIA Hopper H100 与 Blackwell B200 GPU TEE 吞吐算术，以及 Confidential Containers（CoCo）落地护栏。
>
> 使用方式：评估多租户 AI 算力池或公有云机密推理选型的架构师按第 1→2→3 章精读，并用 `python3 tools/arith.py tee_io` 复算不同载荷下的 PCIe 加密吞吐边界；落地 Kubernetes 机密容器的平台工程师重点读第 2.3 节与第 4 章；处理线上证明 `403` 拒签、GPU 吞吐骤降或加密虚机崩溃的值班 SRE 直接跳至第 5 章排障决策树与第 6 章 Runbook。文中硬件特性与规范核对于 2026 年 12 月。

## 导读 · 先给结论

把大模型推理与高敏计算搬进可信执行环境（TEE），核心工程挑战在于杜绝绕过硬件证明的明文后门，同时防止 PCIe I/O 软加密与微码升级拖垮吞吐与可用性。生产落地必须守住四条硬边界：

1. **只加密内存不防页表重映射等于虚设防线，机密虚机必须强制开启完整性保护（SEV-SNP RMP / TDX SEAM）**：初代 AMD SEV 仅加密内存却缺页归属校验，恶意 Hypervisor 篡改嵌套页表（NPT）即可诱使虚机解密敏感页并外发（SEVered 攻击）；生产机密虚机（CVM）必须选用 AMD SEV-SNP（全局反向映射表 RMP 强绑客体物理地址 GPA）或 Intel TDX（SEAM 仲裁模块独占 Secure EPT，`AES-128-XTS` 加 `28-bit` 完整性 MAC）。
2. **无远程证明（Remote Attestation）绑定的机密虚机失去信任锚点，KMS 需凭硬件签名证据条件发钥**：攻击者可在普通虚机中伪装拉起业务镜像；须遵循 IETF RATS（RFC 9334） 架构，由验证服务（如 CNCF Trustee）核验芯片熔丝签名的 `TD Quote` / `SNP Report`、微码安全版本（TCB SVN）与 `SHA-384` 度量启动链（`MRTD` / `RTMR` / `PCR0..PCR9`），验证通过并绑定瞬态公钥后 KMS 才释放解密密钥。
3. **LLM 推理在 H100 TEE 上的开销多数低于 `7%`、大模型接近 `0`，但长 Prefill、多模态大图与多卡并行必须警惕 PCIe 弹跳墙**：Hopper H100 须经 CVM 内核 `SWIOTLB` 共享弹跳缓冲由 CPU 执行 `AES-256-GCM` 软加密拷贝（NVIDIA 白皮书称 CPU–GPU 带宽受 CPU 加密限制、约 `4 GB/s`；按示意参数 `14 GB/s` 估算，传 `64 MiB` 耗时从原生 `1.198 ms` 涨至 `6.027 ms`，慢 `5.03x`，有效带宽 `11.13 GB/s`）；解码单步仅传 `4 KiB–64 KiB` Token ID，公开实测里 4-bit 量化 Llama-3.1-70B 在 H100 上的 TEE 开销接近 `0`，8B 小模型约 `7%`，而多卡张量并行与高帧率视觉流须升级支持 PCIe IDE 硬件直通（`52.51 GB/s`）与 `1.8 TB/s` NVLink 线速加密的 Blackwell B200 TEE-I/O。
4. **云原生机密容器（CoCo）须封死宿主机 `exec`/日志通道，并为微码升级与加密崩溃预置防自锁回路**：镜像拉取与解封须下沉至 CVM 加密内存，用 `kata-agent` Rego 策略阻断宿主机 `kubectl exec` 注入；宿主机升级微码前须在 Trustee 并行信任新旧双黄金基准值防止重启后集体 `403` 自锁，并用虚机内受证明公钥加密 `kdump` 替代失效的宿主内存转储。

---

## 第 1 章 · 把宿主机与云超管移出信任基（TCB）：从 SGX 飞地容量墙到 SEV-SNP 反向映射与 TDX SEAM 内存加密

在 `SEC-10`～`SEC-12` 的传统主机与容器模型中，容器安全寄托于宿主机 Linux 内核、KVM/QEMU 与云运维人员的清白。一旦攻击者提权拿到宿主机 `root`，或机房人员执行 `virsh dump`、读取 `/proc/kcore` 乃至挂载物理内存探针，虚机内的明文权重与语料便瞬间失守。

### 1.1 威胁模型翻转：将 Host OS、Hypervisor 与物理 DRAM 总线划入不可信域

机密计算专攻使用中数据（Data-in-Use）的硬件级机密性与完整性保护 [[1]](https://confidentialcomputing.io/resources/white-papers-reports/)，核心在于重构可信计算基（TCB）：把宿主机 OS、Hypervisor（KVM）、设备驱动、BIOS/BMC 固件与云超管全部移出 TCB 划归不可信域。

![机密虚拟机把宿主机内核与虚拟化层移出 TCB](assets/18-confidential-computing-gpu/fig-01.svg)

开启机密虚拟机（CVM）后，物理服务器被硬件切分为三层边界：

1. **CPU/GPU 硅片硬件信任根（TCB 锚点）**：信任仅锚定在 CPU 封装内的 AMD ASP 安全协处理器或 Intel TDX Module（SEAM 模式），以及内存控制器全内存加密引擎（MKTME / SME）。每创建一台 CVM，芯片硬件随机数发生器在内部生成宿主机软件不可读的瞬态内存加密密钥（`AES-128/256-XTS`）；缓存行离开末级缓存（LLC）写入 DRAM 时线速加密，读回时自动解密。
2. **不可信宿主层（TCB 之外）**：宿主机内核与 KVM/QEMU 仅负责页帧分配与密文 I/O 调度。宿主机 `root` 越权读私有页仅得 `AES-XTS` 密文；若篡改客体到宿主物理地址（`GPA → HPA`）映射，硬件访存瞬间抛出 `#PF`（Page Fault）异常中止执行。
3. **CVM 机密负载层（TCB 之内）**：Guest OS 与模型权重在私有加密页明文运行。仅在与不支持直通的网卡、磁盘交互时，Guest 内核才显式清除少量页加密位，划出 SWIOTLB 共享弹跳缓冲区（TDX / SEV 虚机内核默认按虚机内存的 `6%` 取值，夹在 `64 MiB` 与 `1 GiB` 之间）[[8]](https://github.com/torvalds/linux/blob/master/arch/x86/mm/mem_encrypt.c)，将已做 TLS/AEAD 封装的密文拷出供宿主机 DMA。

### 1.2 进程飞地（Intel SGX）与虚拟机级 TEE（CVM）的工程代际演进

第一代商用 TEE 以 Intel SGX 进程级飞地（Enclave）为代表 [[2]](https://eprint.iacr.org/2016/086.pdf)，连 Guest OS 都踢出 TCB，仅在用户态 `Ring 3` 圈出加密飞地。但在承载 PyTorch 与百亿大模型时，进程飞地受制于三道工程瓶颈：

![CVM 突破 SGX 容量墙并以反向映射防重排攻击](assets/18-confidential-computing-gpu/fig-02.svg)

- **早期 EPC 容量墙与默克尔树访存放大**：初代 SGX 因片上内存加密引擎（MEE）维护防重放默克尔树的开销，飞地页缓存（EPC）仅 `128 MiB`，溢出换页损耗达 `5x–20x`；虽第三代至强 Scalable SGX 扩至 `512 GiB`，进程模型仍难直接协同大容量外部 GPU。
- **高昂拆分改造与 LibOS 开销**：飞地禁调宿主 `syscall`，要么手工拆 `ECALL` / `OCALL` 重写代码，要么套 Gramine 等 LibOS 模拟 POSIX 接口，排障成本极高。
- **同核瞬态执行侧信道**：2018 年 Foreshadow（L1TF）漏洞 [[3]](https://www.usenix.org/conference/usenixsecurity18/presentation/bulck) 证实同核恶意进程可借乱序执行读穿 L1 缓存中的 SGX 明文与证明私钥，迫使生产关闭超线程（SMT）。

因此，AI 算力底座全面转向 AMD SEV-SNP 与 Intel TDX 机密虚拟机（CVM）：隔离边界扩至整台 VM，CUDA 与容器镜像零源码改造运行，由硬件接管寄存器擦除与中断防护。

### 1.3 为什么“只加密内存”防不住恶意宿主机？SEV-SNP RMP 与 Intel TDX SEAM 机制深潜

理解 CVM 安全机制的关键，在于看清没有完整性校验的内存加密如何被宿主机轻易击穿。内存控制器普遍采用符合 NIST SP 800-38E 标准的 `AES-128-XTS` 或 `AES-256-XTS` 可调分组加密模式 [[7]](https://doi.org/10.6028/NIST.SP.800-38E)：为支持按 `64 B` 缓存行（Cache Line）随机读写且不产生额外密文膨胀，XTS 将物理地址（或调优值 Tweak $`T`$）混入块加密：

$$C = E_{K_1}(P \oplus \Delta) \oplus \Delta, \qquad \Delta = E_{K_2}(T) \otimes \alpha^j$$

其中 $`K_1, K_2`$ 为硬件瞬态密钥，$`j`$ 为数据块序号。注意 `AES-XTS` 仅提供机密性，本身不具备消息认证码（MAC）完整性保护。在 2018 年公开的 SEVered 攻击 [[5]](https://dl.acm.org/doi/10.1145/3193111.3193112) 中，研究者展示了针对初代 AMD SEV（无 SNP）的致命绕过：由于嵌套页表（NPT，负责把虚机物理地址 $`\text{GPA}`$ 翻译成宿主机物理地址 $`\text{HPA}`$）完全由不可信的宿主机 Hypervisor 掌控，攻击者只需抓准虚机内存中的敏感页 $`\text{GPA}_{\text{secret}}`$ 与虚机网卡发送缓冲区 $`\text{GPA}_{\text{nic}}`$，在宿主机 NPT 中偷偷把两者的 $`\text{HPA}`$ 指向互换，随后向虚机发一个普通的 HTTP/Ping 请求，不知情的虚机内核就会亲自用硬件密钥把 $`\text{GPA}_{\text{secret}}`$ 里的敏感明文解密出来，当作响应包明文发给攻击者。此外，2021 年披露的 Cipherleaks（`CVE-2020-12966`）[[23]](https://www.usenix.org/conference/usenixsecurity21/presentation/li-mengyuan) 与 AMD SEV 电压毛刺故障注入研究 [[9]](https://dl.acm.org/doi/10.1145/3460120.3484779) 也先后证明：前者在 SEV、SEV-ES 乃至 SEV-SNP 上都能让宿主机借密文跳变反推虚机内恒定时间 OpenSSL 的 RSA / ECDSA 私钥（AMD 于 2021 年 8 月为 SEV-SNP 提供硬件补丁），后者借物理故障注入绕过安全协处理器验签。

为根除页重映射、重放与别名攻击，AMD SEV-SNP 与 Intel TDX 分别在芯片层引入了两套正交的硬件强制完整性架构：

1. **AMD SEV-SNP（Secure Nested Paging）与全局反向映射表（RMP）** [[4]](https://docs.amd.com/v/u/en-US/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more)：
   - **页表级 C-bit 加密标志**：Guest 页表项（PTE）第 `51` 位（或 `47` 位，依芯片型号由 CPUID `0x8000001F` 指定）定义为加密位 `C-bit`。`C=1` 为私有加密页，`C=0` 为显式共享明文页。
   - **全局 RMP（Reverse Map Table）一对一反查**：CPU 在物理内存中划出一块全局反向映射表（软件不能直接写，宿主机通过 `RMPUPDATE` 等新指令把页分配给虚机或收回，处于 Immutable 状态的页只有 AMD-SP 固件能改），为每一个 `4 KiB` 宿主物理页（`HPA`）记录其唯一归属：`[Assigned, ASID（虚机密钥槽 ID）, Guest_PA, Validated]`。每当虚机访存经不可信 NPT 把 `GPA` 译为 `HPA` 后，CPU 内存管理单元（MMU）会在硬件微码内查 RMP 校验：

     $$\text{RMP}[\text{HPA}].\text{ASID} == \text{Current\_ASID} \;\wedge\; \text{RMP}[\text{HPA}].\text{GPA} == \text{GPA} \;\wedge\; \text{RMP}[\text{HPA}].\text{Validated} == 1$$

   - **拦截效果**：若恶意 Hypervisor 把两个 `GPA` 指到同一个 `HPA`（别名攻击），或把 `GPA` 偷梁换柱改到另一页 `HPA`（SEVered 重映射），RMP 检查失败、访问被拒并产生异常（重映射时新页的 `Validated` 位为 `0`，Guest 收到 `#VC` 异常，可自行终止）；同时新分配的私有页必须由 Guest 显式执行 `PVALIDATE` 指令将 `Validated` 置 `1`，阻断宿主机重复注入未验证页面的空间混洗攻击。
2. **Intel TDX（Trust Domain Extensions）与 SEAM 安全仲裁模块** [[6]](https://cdrdv2-public.intel.com/856790/Intel%20Trust%20Domain%20Extensions%20Overview%20-%20June%202025.pdf)：
   - **CPU 新特权模式 SEAM（Secure Arbitration Mode）**：Intel 在 VMX 根模式之上开辟了一块连宿主机 Ring `-1` Hypervisor 都无法读写的隔离内存区（SEAM Range），运行 Intel 签名（未加密）、由 SEAMLDR 验签加载的 TDX Module。所有宿主机对机密虚机（Trust Domain，TD）的调度、页分配与中断请求，都必须通过 `SEAMCALL` 陷入 TDX Module 严格审查；TD 退出时寄存器上下文由 TDX Module 存入 TD 专属状态区并擦除后再交还宿主机，防止 TD 状态泄露；CPUID 等枚举信息宿主机改不了，IN/OUT、HLT、RDMSR/WRMSR 等指令则向 TD 内核抛 `#VE`，由 Guest 自行安全模拟。
   - **双套 EPT 与 `28-bit` 密码学完整性 MAC**：TDX 彻底剥夺了宿主机直接改写私有页映射的权力——私有页（`Shared bit = 0`）由 TDX Module 内部独占维护的 Secure EPT（S-EPT） 翻译，不可信 Hypervisor 仅能管理 `Shared bit = 1` 的共享 I/O 页表；内存控制器 TME-MK 用每虚机独立的临时 `AES-XTS 128-bit` 密钥加密，并在默认的密码学完整性模式下为每个缓存行附加 `28-bit` SHA-3 截断 MAC（也可配置成只保留 TD 归属位的逻辑完整性模式）。软件篡改（如 Rowhammer）和部分硬件篡改会在 TD 读回时触发 MAC 校验失败，这对该 TD 是致命错误、TD 被终止，其他 TD 和宿主不受影响；白皮书同时写明，借物理访问的内存重放攻击当前这一代 TDX 检测不到。

在 CVM 内部，SRE 可在 `5 s` 内用 `dmesg`、`cpuid` 与内核接口核实硬件内存加密与完整性保护是否真实生效（警惕云镜像退回普通明文 VM）：

```bash
# 1. 在 Guest CVM 内核日志核验 Intel TDX 或 AMD SEV-SNP 激活状态与 SWIOTLB 共享缓冲大小
dmesg | grep -Ei "Memory Encryption|TDX|SEV-SNP|swiotlb"
# 预期输出（Intel TDX 示例）：
# tdx: Guest initialized
# SWIOTLB bounce buffer size adjusted to 1024MB   <-- CVM 内核按虚机内存 6% 调整（64 MiB–1 GiB），示例为内存超过约 17 GiB 的虚机
# 预期输出（AMD SEV-SNP 示例）：
# Memory Encryption Features active: AMD SEV SEV-ES SEV-SNP

# 2. 检查设备节点，确认硬件证明通道已暴露（严禁仅凭环境变量判断机密环境）
ls -l /dev/tdx_guest /dev/sev-guest 2>/dev/null
```

---

## 第 2 章 · 度量启动链与 RATS 远程证明：PCR/RTMR 哈希累积、硬件签名校验与条件密钥释放

把虚机跑在 TDX 或 SEV-SNP 里只挡住了宿主机偷窥，远端 KMS 仍须确认：索要 `140 GB` 模型解密密钥的对端，究竟是运行正版镜像的真实硬件 TEE，还是攻击者在普通 QEMU 里拉起的仿冒虚机？ 这一环依靠度量启动（Measured Boot）与远程证明（Remote Attestation）严密咬合。

### 2.1 从芯片硅片根到只读根文件系统：`SHA-384` 单向扩展与 PCR/RTMR 度量链

度量启动遵循“先算哈希记入硬件防篡改寄存器，再移交控制权”原则 [[10]](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)。无论是 TPM/vTPM 平台配置寄存器（PCR）、Intel TDX 启动/运行时度量寄存器（MRTD / RTMR[0..3]），还是 AMD SEV-SNP 启动摘要（Launch Measurement），底层均只开放单向哈希扩展（Extend）原语：

$$\text{RTMR}_{\text{new}} \leftarrow \text{SHA-384}\!\left(\text{RTMR}_{\text{old}} \;\|\; \text{SHA-384}(\text{Artifact})\right)$$

硬件禁止直接覆盖写入寄存器：即便恶意镜像在启动后期夺取 Guest `root`，也因 `SHA-384`（输出 `48 B` 摘要）单向不可逆而无法伪造干净镜像哈希；启动链任一字节（哪怕 `cmdline` 篡改 `1 bit`）变动都会触发雪崩失配。

![度量启动链任一字节篡改都会令 PCR 摘要雪崩失配](assets/18-confidential-computing-gpu/fig-03.svg)

沿着 CVM 启动时间轴，度量链依次锁定四层制品：

1. **硬件硅片根与虚拟固件（`MRTD` / `PCR0`）**：TDX Module 或 AMD ASP 逐页计算精简 UEFI 虚拟固件（TDVF / OVMF）的 `SHA-384` 摘要记入 `MRTD`（对应 `PCR0`，配置记入 `RTMR0` / `PCR1,7`）。
2. **引导加载器、内核与启动参数（`RTMR1` / `PCR4`，`cmdline` 在 `RTMR2` / `PCR8`）**：固件加载 `shim`、`GRUB2` 及内核前，将其哈希扩展进 `RTMR1`（UEFI 规范把 `PCR2`–`PCR6` 映射到 `RTMR1`），`cmdline` 记入 `PCR8`，按映射落在 `RTMR2`。生产环境须将内核、命令行与 `initramfs` 打包签名成统一内核镜像（UKI），防止宿主机通过 QEMU `-append` 注入 `rd.break` 或 `console=ttyS0`。
3. **初始内存盘与只读根文件系统（`RTMR2` / `PCR9`）**：度量 `initramfs` 内的证明代理，并通过 `dm-verity` 默克尔树锁定 Guest RootFS 根哈希，拦截运行期二进制篡改。
4. **应用容器策略清单（Init-Data）**：CoCo 把 `agent-policy.rego` 放进 Pod 的 Init-Data，Init-Data 摘要在 Pod 启动时写入 TDX 的 `MR_CONFIG_ID` 或 SEV-SNP 的 `HOSTDATA`（vTPM 平台由证明代理扩展进 `PCR8`），把业务准入边界一并纳入硬件签名。

### 2.2 IETF RATS（RFC 9334）远程证明架构：硬件签名 Quote、TCB SVN 与防重放绑定

IETF RFC 9334（RATS） [[11]](https://datatracker.ietf.org/doc/html/rfc9334) 统一了三大角色：证明方（Attester，CVM + GPU TEE）、验证方（Verifier，如 CNCF Trustee）与依赖方（Relying Party，按策略放行密钥的 KMS）。

![RATS 远程证明确保仅合规 TEE 获得 KMS 解密密钥](assets/18-confidential-computing-gpu/fig-04.svg)

一次防重放、防宿主机截胡的密钥释放握手包含六步密码学闭环：

1. **挑战随机数防重放**：验证方下发高熵 `64 B` 随机挑战 `Nonce`（会话有效期 `TTL <= 60 s`），阻断历史旧报告重放。
2. **瞬态公钥生成与 `REPORTDATA` 绑定**：CVM 在加密内存内生成永不落盘的瞬态密钥对 $`(\text{pk}_{\text{eph}}, \text{sk}_{\text{eph}})`$，计算绑定摘要写入硬件报告：

   $$\text{ReportData}_{64\text{B}} = \text{SHA-512}\!\left(\text{Nonce} \;\|\; \text{JWK}(\text{pk}_{\text{eph}})\right)$$

3. **芯片熔丝私钥签名**：AMD SEV-SNP 由片上 ASP 用芯片唯一熔丝与当前 TCB SVN 派生的 VCEK（ECDSA P-384）签发 `1,184 B` 证明报告 [[13]](https://www.amd.com/en/developer/sev.html)；Intel TDX 由本机 TD 引用飞地（TD Quoting Enclave）用自己的认证密钥签发 `TD Quote`，该认证密钥再由平台与 TCB 相关的 PCK 经 PCE 认证，证书链回溯到 Intel CA（DCAP） [[12]](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html)。
4. **证书链与微码 SVN 强校验**：验证方核对芯片证书未吊销、调试位必为 `0`（`DEBUG == 0`）、微码安全版本号（`TCB SVN`）达标，且 `MRTD` / `RTMR` 精确命中黄金基准值。
5. **签发短周期证明令牌（EAR）**：验证通过后签发 EAR JWT 令牌（`TTL = 300 s`），内嵌验证结论与经硬件背书的临时公钥 $`\text{pk}_{\text{eph}}`$。
6. **绑定瞬态公钥封装发钥**：KMS 验签 EAR 后直接用 $`\text{pk}_{\text{eph}}`$ 执行 `RSA-OAEP` / `HPKE` 封装主密钥回传；私钥 $`\text{sk}_{\text{eph}}`$ 锁在 CVM 加密内存中，宿主机抓包亦无法解密。

### 2.3 实战排障：采集校验硬件证明报告与防背书源（PCS/KDS）公网限流雪崩

排查证明 `403` 拒签时，可在 CVM 内用 Linux `6.7+` 统一 `configfs-tsm` 接口或 `snpguest` 直接提取并核验硬件报告：

```bash
# 1. 经 Linux 6.7+ configfs-tsm 接口采集硬件 Quote（兼容 TDX 与 SEV-SNP）
mkdir -p /sys/kernel/config/tsm/report/check01
head -c 64 /dev/urandom > /sys/kernel/config/tsm/report/check01/inblob
cat /sys/kernel/config/tsm/report/check01/provider       # 输出 tdx_guest 或 sev_guest
wc -c < /sys/kernel/config/tsm/report/check01/outblob    # 输出约 4,900 B (TDX) 或 1,184 B+ (SNP)

# 2. 解析 SEV-SNP 报告字段，严查 DEBUG=0 与 TCB 微码版本
snpguest report ./report.bin ./nonce.bin --random
snpguest display report ./report.bin | grep -E "Policy|Debug|Measurement|Current TCB"
```

切忌让验证器每次验签同步跨公网请求 Intel PCS 或 AMD KDS——当 `500` 台 GPU CVM 突发扩容时会瞬间撞上公网 HTTP `429` 限流导致全量 Pod 卡死在 `Init:Error`。必须在集群内部署高可用本地缓存池（如 Intel PCCS 或 Trustee 缓存层），每 `12 h` 异步预同步芯片证书链与 CRL，使线上实时证明 `100%` 走集群本地内存校验（延迟 `< 5 ms`，外部实时依赖为 `0`）。

---

## 第 3 章 · NVIDIA Hopper H100 与 Blackwell B200 GPU TEE：SPDM 会话、PCIe 弹跳缓冲开销与 `tee_io` 吞吐算术

仅把 CPU 内存放进 TDX 或 SEV-SNP 保护不了大模型推理——`140 GB` 权重与用户 Prompt 一旦明文穿过 PCIe 总线发往普通 GPU，宿主机恶意驱动或 PCIe 探针即可原样截获。自 NVIDIA Hopper H100 引入硬件级 GPU TEE 后，Blackwell B200 进一步落地了消除软件拷贝墙的 TEE-I/O 与多卡 NVLink 线速加密。

### 3.1 GPU 怎么接入 CVM 信任域？DMTF SPDM 隧道、硬件防火墙与 H100/B200 架构代差

开启机密模式（CC-On）后，GPU 片上安全微控制器（GSP / SEC2）校验签名固件并锁定计算保护寄存器（CPR），将 HBM3 / HBM3e 显存划入硬件防火墙隔离区，宿主机读取 PCIe BAR 直接返回全 `0` 或总线错误 [[14]](https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf)。随后 CVM 驱动与 GPU 遵循 DMTF SPDM（DSP0274 v1.2+）标准 [[15]](https://www.dmtf.org/standards/spdm) 穿过宿主机 VFIO 建立加密信道：

1. **设备身份与复合远程证明**：CVM 内 `nvtrust` 客户端 [[18]](https://docs.nvidia.com/confidential-computing/index.html) 经 SPDM 采集 GPU 硬件证书链与固件 `SHA-384` 度量值，连同 CPU Quote 一并交由验证器复合核验，确认物理卡未被仿冒且 CC 模式已硬件锁死。
2. **跨 PCIe 加密搬运代差（H100 弹跳缓冲对比 B200 TEE-I/O）**：

![H100 经明文弹跳缓冲加密搬运而 B200 实现线速直通](assets/18-confidential-computing-gpu/fig-05.svg)

- **Hopper H100（软件弹跳缓冲 + Copy Engine 解密）**：因 PCIe 未开启链路层内联加密，GPU 无法直接 DMA 读 CVM 私有页。每次 H2D 传输须经三跳：① CVM 驱动由 CPU 执行 `AES-256-GCM` 软加密（NVIDIA 白皮书写明 CPU–GPU 互连带宽受 CPU 加密性能限制，约 `4 GB/s`；下文 `tee_io` 算例用的 `14 GB/s` 是示意参数），把密文与 `16 B` 认证标签拷入非加密共享弹跳缓冲区；② 宿主机 DMA 将密文经 PCIe 搬至显存暂存区；③ GPU 硬件拷贝引擎（CE / SEC2）验签解密写入受保护 HBM3。H100 的 CC 模式按单卡直通 CVM；多卡要用 Protected PCIe（PPCIe）模式，NVIDIA 威胁模型写明这种模式的加密不覆盖 NVLink 流量（2023 年白皮书描述的多卡 NVLink 传输走 GPU 非保护显存里的加密弹跳缓冲，不经 CPU）。
- **Blackwell B200（PCIe TDISP + IDE 线速直通 + NVLink 加密）**[[16]](https://pcisig.com/specifications) [[17]](https://www.nvidia.com/en-us/data-center/technologies/blackwell-architecture/)：NVIDIA 称 Blackwell 是首款支持 TEE-I/O 的 GPU：配合同样支持 TEE-I/O（PCI-SIG TDISP 与 IDE 链路层内联加解密）的宿主 CPU，GPU 可经授权直访 CVM 私有内存，省掉 CPU 软加密与共享弹跳拷贝；宿主 CPU 不支持 TEE-I/O 时仍走弹跳缓冲。NVLink 有内联保护，NVIDIA 称 Blackwell 机密计算吞吐与非加密模式几乎相同；NVLink 5.0 每卡 `1.8 TB/s`，B200 支持单个 CVM 内多卡 CC 模式。

### 3.2 `tee_io` 带宽折损模型：定量复算 `64 KiB` 到 `256 MiB` 的延迟与吞吐鸿沟

为什么同一台 H100 机密虚机跑某些 AI 任务几乎无感，换另一类任务吞吐却腰斩？我们可以建立一个简化的跨 PCIe 传输耗时模型（对应 `tools/arith.py` 中的 `tee_io` 算子；模型是本书的估算，[[19]](https://arxiv.org/abs/2409.03992) 的实测只说明开销主要来自 CPU–GPU 经 PCIe 的数据传输）。设单次跨 PCIe 搬运载荷为 $`M`$（单位 `MiB`，字节数 $`N = M \times 1024^2`$），原生 PCIe 有效载荷带宽为 $`B_{\text{pcie}}`$（PCIe 5.0 x16 扣除编码与 TLP 帧头开销后估算约 `56 GB/s`，示意参数），TEE 弹跳缓冲拷贝加 AEAD 加解密吞吐为 $`B_{\text{bounce}}`$，SPDM/DMA 描述符建立与同步中断固定开销为 $`t_{\text{setup}}`$（单位 `μs`）。原生传输耗时 $`T_{\text{native}}`$ 与 TEE 传输总耗时 $`T_{\text{tee}}`$ 满足：

$$T_{\text{native}} = \frac{N}{B_{\text{pcie}}}, \qquad T_{\text{tee}} = t_{\text{setup}} + \frac{N}{B_{\text{bounce}}} + \frac{N}{B_{\text{pcie}}}$$

由此导出单次传输的有效带宽 $`B_{\text{eff}} = N / T_{\text{tee}}`$ 与相对慢速倍数 $`S = T_{\text{tee}} / T_{\text{native}}`$：

$$B_{\text{eff}} = \frac{N}{t_{\text{setup}} + N \cdot \left(B_{\text{bounce}}^{-1} + B_{\text{pcie}}^{-1}\right)}$$

代入两代硬件的典型工程参数，直接用 `tools/arith.py` 复算：
- **Hopper H100 弹跳缓冲模式**（示意参数）：单流 CPU `AES-256-GCM` 软加密叠加共享页拷贝吞吐 $`B_{\text{bounce}} = 14\text{ GB/s}`$，软件锁与弹跳描述符开销 $`t_{\text{setup}} = 35\text{ }\mu\text{s}`$（代码块记 `35 us`）。NVIDIA H100 机密计算白皮书给的 CPU–GPU 带宽受 CPU 加密限制、约 `4 GB/s`；按 `4 GB/s` 代入，`64 MiB` 耗时约 `18.0 ms`（慢 `15.0x`，有效带宽 `3.73 GB/s`），因此下面按 `14 GB/s` 得出的结果偏乐观；
- **Blackwell B200 TEE-I/O 硬件直通模式**（示意对比）：省去软件弹跳拷贝，芯片内联 IDE 引擎等效处理速率达 `900 GB/s`，硬件门铃固定开销压至 `5 us`（`5 μs`）。

```bash
# 1. 复算 H100 弹跳缓冲模式：传输 64 MiB 大载荷（如 Prefill 上下文或图像批）与 64 KiB (0.0625 MiB) 小载荷
$ python3 tools/arith.py tee_io 64 56 14 35
native 1.198 ms vs TEE 6.027 ms (5.03x), effective 11.13 GB/s

$ python3 tools/arith.py tee_io 0.0625 56 14 35
native 0.001 ms vs TEE 0.041 ms (34.91x), effective 1.60 GB/s

# 2. 对比 Blackwell B200 TEE-I/O 硬件直通（示意参数：56 GB/s PCIe, 900 GB/s 硬件引擎, 5 us 门铃）
$ python3 tools/arith.py tee_io 64 56 900 5
native 1.198 ms vs TEE 1.278 ms (1.07x), effective 52.51 GB/s
```

将单次传输载荷从 `64 KiB`、`1 MiB`、`4 MiB`、`16 MiB`、`64 MiB` 扫描至 `256 MiB`，可清晰看到两条截然不同的渐近天花板：

![H100 弹跳加密把 64 MiB 传输有效带宽压至 11.13 GB/s](assets/18-confidential-computing-gpu/fig-06.svg)

1. **大载荷受限于调和带宽天花板（`11.13 GB/s` 对比 `52.51 GB/s`）**：在 H100 上，随着单次载荷从 `1 MiB`（`8.15 GB/s`）、`4 MiB`（`10.24 GB/s`）、`16 MiB`（`10.94 GB/s`）增大到 `64 MiB`（`11.13 GB/s`）与 `256 MiB`（`11.18 GB/s`），$`35\text{ }\mu\text{s}`$ 固定开销被摊薄，但有效吞吐永远卡死在 $`(1/14 + 1/56)^{-1} = 11.20\text{ GB/s}`$ 的调和上限之下。搬运 `64 MiB` 数据从原生 `1.198 ms` 暴涨至 `6.027 ms`（慢 `5.03x`）。反观 B200 TEE-I/O，在 `1 MiB`、`4 MiB`、`16 MiB`、`64 MiB`、`256 MiB` 下有效带宽分别达 `42.13 GB/s`、`49.60 GB/s`（图注 `49.6`）、`51.90 GB/s`（图注 `51.9`）、`52.51 GB/s` 与 `52.67 GB/s`，`64 MiB` 耗时仅 `1.278 ms`（仅慢 `1.07x`）。
2. **微载荷受限于 `35 μs` 固定启动延迟（但绝对耗时仅 `0.041 ms`）**：当单次传输只有 `64 KiB`（`0.0625 MiB`）时，H100 有效带宽表面看跌至 `1.60 GB/s`（图注 `1.6`，相对原生 `0.001 ms` 慢 `34.91x`；B200 为 `10.50 GB/s` / 图注 `10.5`），但注意其绝对耗时仅有 `0.041 ms`（`41 μs`）。正是这 `41 μs` 与大模型单步计算耗时的数量级反差，解释了 LLM 机密推理的核心性能规律。

### 3.3 为什么 LLM 解码损耗 `<5%`，而多模态大图、长 Prefill 与多卡并行会撞墙？

把上述算例代入真实 AI 生产工作负载（GPU HBM 屋顶线与 KV Cache 调度详见兄弟书稿 [`从 0 开始 GPU 优化`](https://zyaochen.github.io/zero-to-gpu/) 与 [`从 0 开始 vLLM`](https://zyaochen.github.io/zero-to-vllm/)），五类典型场景的吞吐保留率分野立判：

![LLM 解码因小载荷计算密集把 TEE 损耗压在 5% 内](assets/18-confidential-computing-gpu/fig-07.svg)

1. **`70B` LLM 自回归解码（Decode）：公开实测 H100 开销接近 `0`**（[[19]](https://arxiv.org/abs/2409.03992)：4-bit 量化 Llama-3.1-70B 跑单卡 H100 NVL，TPS 开销 `-0.13%`；8B 为 `6.85%`、14B 为 `4.58%`；B200 没有公开实测）：权重常驻 HBM3 显存后，每步解码跨 PCIe 仅传 `4 KiB–64 KiB` Token ID（H100 弹跳仅 `0.035 ms–0.041 ms`），而 FP16 的 `140 GB` 权重放不进单张 H100（[[19]](https://arxiv.org/abs/2409.03992) 所用 H100 NVL 为 `94 GB`、`3.9 TB/s`），至少要 `2` 卡分摊；按此估算遍历一步约 `18 ms`（受限于 HBM 显存带宽），`0.041 ms` 的弹跳耗时占比约 `0.2%`。
2. **长上下文 Prefill 流（`16 MiB–64 MiB`）与跨级 KV Cache 卸载：H100 保留率约 `72%–85%`，B200 约 `96%–98%`（示意估计，无公开实测）**：当 CPU DRAM 二级 KV Cache 向显存回传 `64 MiB` 历史张量时，H100 的 `6.027 ms`（放大 `5.03x`）会推高首字延迟；B200 凭 `52.51 GB/s` 直通把损耗收窄至 `2%–4%`。
3. **高帧率图像/视频推理（`64 MiB–256 MiB` 帧批）：H100 约 `45%–65%`，B200 约 `95%–97%`（示意估计，无公开实测）**：视觉算子仅几毫秒却每批灌入上百兆像素帧，高频大图直接触碰 H100 `11.13 GB/s` 软加密上限。
4. **`8` 卡张量并行大模型（高频 AllReduce）**：H100 多卡机密推理走 PPCIe 模式，跨卡规约仍走 NVLink、不绕道 CPU 弹跳缓冲，但 NVIDIA 威胁模型写明 PPCIe 的加密不覆盖 NVLink 流量；要求跨卡流量也受保护的多卡机密推理，选支持多卡 CC 模式、NVLink 内联保护（`1.8 TB/s`）的 B200。两代在这类负载上的吞吐保留率没有公开实测。
5. **`140 GB` 权重冷加载：H100 约 `12.6 s`（`11.13 GB/s`），B200 约 `2.7 s`（`52.51 GB/s`）**：将 `140 GB` 密文分块流灌入显存时，H100 卡在单流 CPU AES-GCM 解密拷贝（`12.58 s`），B200 缩短至 `2.67 s`（模型防泄漏见 `SEC-19`）。

线上值班可通过 `nvidia-smi conf-compute` 秒级核验 GPU 机密计算状态：

```bash
# 1. 核查 GPU 硬件机密计算开启状态（生产环境禁止出现 DevTools / Debug 模式）
nvidia-smi conf-compute -f
# 预期输出：CC status: ON   （若输出 OFF 或 DEVTOOLS，证明器必须立即拒发密钥）

# 2. 检查 GPU 就绪位（Ready State）：证明通过后须由 CVM 内用户执行 nvidia-smi conf-compute -srs 1 才会变为 ready，就绪位本身不代表证明已通过
nvidia-smi conf-compute -grs
# 预期输出：Confidential Compute GPUs Ready state: ready
```

---

## 第 4 章 · 云原生机密容器（CoCo）：Kata 微虚机隔离、镜像虚机内解封与 Rego 运维入口封锁

在 Kubernetes 集群中直接维护巨型长生命周期机密虚机，不仅弹性差，还会让同一节点上多个业务 Pod 共享同一个 TCB。CNCF Confidential Containers（CoCo）项目 [[20]](https://confidentialcontainers.org/docs/architecture/) 将硬件 TEE 无缝下沉至标准 `RuntimeClass`（如 `kata-qemu-tdx`、`kata-qemu-snp` 或公有云 Peer Pods）：每一个机密 Pod 独占一台独立的轻量级 TDX / SEV-SNP 微虚机，而宿主机上的 `kubelet`、`containerd` 与 CNI 插件全部留在不可信域。

### 4.1 为什么不应在宿主机 `containerd` 拉取镜像？CoCo 虚机内拉取与 Trustee 闭环

传统 Kubernetes 节点启动容器时，由宿主机 `containerd` 拉取镜像并解压成 OverlayFS 明文目录挂载给容器。在机密计算威胁模型下，只要镜像层在宿主机磁盘或内存里解压过哪怕一毫秒，失陷的宿主机 `root` 就能直接拷走专有推理代码与内置配置。CoCo 依托 Kata Containers v3 与 Trustee（Key Broker Service，KBS）[[21]](https://github.com/confidential-containers/trustee) 将整条镜像与机密交付链彻底搬进虚机加密内存：

![CoCo 把镜像解密与运维入口锁进虚机内部策略环](assets/18-confidential-computing-gpu/fig-08.svg)

1. **按 Pod 创设独立 CVM**：Pod 声明 `runtimeClassName: kata-qemu-tdx` 后，宿主机 `containerd-shim-kata-v2` 仅引导签名只读 Guest 内核与 `initramfs`（含 `kata-agent`、证明代理 `attestation-agent` 与 `confidential-data-hub`）。
2. **Guest 硬件证明与 KBS 换钥**：CVM 内 `attestation-agent` 生成硬件 Quote 呈交独立安全域的 Trustee KBS，验证通过后将镜像解密私钥拉回 CVM 加密内存（宿主机 `etcd` 仅见 `kbs:///default/model-key/v1` 占位引用）。
3. **虚机内拉取与流式解密**：CVM 内 `image-rs` 直接拉取 `ocicrypt` 加密镜像层，在 `AES-256-XTS` 加密内存中完成流式解封与验签（联动 `SEC-16`），宿主机全程 `0` 明文可见。

### 4.2 封死 `kubectl exec` 与日志侧信道：`kata-agent` Rego 策略硬化

若不封锁运维注入通道，攻击者攻陷工作节点后只需伪造 CRI `ExecProcessRequest` 发往 CVM 内 `kata-agent` 执行 `cat /run/confidential/model.key`，即可经 `vsock` 骗出明文。生产 CoCo Pod 须在构建期用 `genpolicy` 生成 `agent-policy.rego` [[22]](https://github.com/kata-containers/kata-containers/tree/main/src/agent/policy)，随 Init-Data 下发，其摘要写入 TDX `MR_CONFIG_ID` / SEV-SNP `HOSTDATA` 进入硬件证据，篡改策略即令证明拒签：

```rego
# agent-policy.rego 核心硬化片段：封死宿主机交互式注入与标准输出偷窥
package agent_policy

default ExecProcessRequest := false          # 硬性阻断一切 kubectl exec / debug 注入
default ReadStreamRequest := false           # 阻断宿主机 kubelet 读取容器 stdout/stderr 明文流
default CopyFileRequest := false             # 阻断 kubectl cp 拷出虚机内解密模型文件

# 仅放行启动期已固化容器镜像 SHA-256 摘要与受控启动参数
CreateContainerRequest if {
    input.storages[_].driver == "image_guest_pull"
    input.OCI.Process.Args == ["python3", "-m", "vllm.entrypoints.openai.api_server"]
}
```

---

## 第 5 章 · 机密计算运维盲区与防自锁治理：加密崩溃转储、SWIOTLB 耗尽与微码升级灰度

把宿主机移出 TCB 是一把锋利的双刃剑：它挡住了攻击者，也同时废掉了 SRE 依赖十余年的宿主机侧观测与排障工具链。不在上线前补齐替代回路，一次普通的内核崩溃或宿主机微码升级就会演变成长时间生产故障。

### 5.1 当宿主机 `virsh dump` 只剩乱码：虚机内受证明加密 `kdump` 与串口侧信道清零

在传统虚拟化环境中，Guest 内核发生 Panic 死机时，运维习惯在宿主机执行 `virsh dump --memory-only` 抓取内存镜像用 `crash` 工具分析调用栈。但在 TDX / SEV-SNP 虚机上，宿主机导出的物理内存 `100%` 是无法还原的 `AES-XTS` 密文（且随虚机销毁，硬件瞬态密钥永久湮灭）；反之，若为了排障打开虚机 `DEBUG=1` 属性或开启未脱敏的 `console=ttyS0` 串口输出，又会令远程证明拒签或将崩溃寄存器中的密钥片段直接泄露给宿主机 `qemu.log`。

一种兼顾安全边界与可排障性的做法是在虚机内配置 `kdump` [[24]](https://docs.kernel.org/admin-guide/kdump/kdump.html)，并让转储加密后才离开虚机（内核文档提供的是 `CONFIG_CRASH_DM_CRYPT`，把转储写入加密磁盘卷；下面用受证明公钥封装 `vmcore` 是本书给的方案）：
1. **预留私有崩溃内核内存**：在 CVM Guest 启动参数中配置 `crashkernel=512M`（位于同一 CVM 硬件加密内存域内），崩溃瞬间由 `kexec` 切换至捕集内核。
2. **离线公钥信封加密转储**：捕集内核中的 `makedumpfile` 先剥离用户态进程页（`-d 31` 过滤零页、缓存页与用户数据页，严防模型权重与用户 Prompt 混入转储），随后立即用打包在只读签名 `initramfs` 中的安全团队离线托管 RSA/HPKE 公钥在内存内生成一次性对称密钥加密 `vmcore`，仅把密文写入远端对象存储，宿主机依然零明文落盘。
3. **清零早期串口日志**：生产 UKI 内核参数彻底移除 `console=ttyS0` 与 `earlyprintk`，业务遥测仅经由 CVM 内部建立双向 mTLS 的 OpenTelemetry 通道向外推送脱敏计数指标（绝对禁止打印输入 Prompt 文本）。

### 5.2 `SWIOTLB buffer is full` 弹跳池耗尽与微码升级集体 `403` 防自锁

线上运行 GPU 机密推理最常遭遇两类可用性暗礁，收到告警时按以下分级决策树在分钟级定位处置：

![证明拒签、带宽骤降与加密崩溃的分级排障决策树](assets/18-confidential-computing-gpu/fig-09.svg)

1. **高并发 I/O 撞穿默认 `64 MiB` SWIOTLB 引发吞吐断崖**：当 H100 CVM 并发执行网卡收包、NVMe 读取与 GPU 弹跳搬运时，弹跳池可能耗尽并抛出 `swiotlb buffer is full`。TDX / SEV 虚机内核默认已按虚机内存 `6%` 调整弹跳池（下限 `64 MiB` 即 `32,768` 个 `2 KiB` 槽位，上限 `1 GiB`），而启动参数里一旦写了 `swiotlb=`，这一自动调整就不再生效：内存超过约 `8.3 GiB` 的虚机写 `swiotlb=262144`（`512 MiB`）反而比默认值小。扩容前先用 `dmesg | grep -i swiotlb` 看实际大小，确需改动再写进 UKI 启动参数并同步纳入黄金度量基准值签名发布。
2. **宿主机微码升级触发全集群证明 `403` 自锁风暴**：滚动升级宿主机 CPU 微码或 OVMF 固件会改变芯片签发的 `TCB SVN` 或 `MRTD`。若 Trustee 写死单一旧值，重启拉起的 Pod 会 `100%` 遭遇 `403` 拒发密钥断流；若切回明文跳过校验则防线崩塌。防自锁准则：变更前先在 Trustee 并行配置 `[旧基线, 新基线]` 双黄金白名单，金丝雀验证 `1%` 节点通过率 `100%` 后全量滚动，稳定 `72 h` 后再淘汰旧漏洞 `TCB SVN` 下限。

---

## 第 6 章 · Runbook：机密虚拟机、GPU TEE 与 CoCo 生产加固清单

- [ ] **CPU 硬件完整性模式强校验**：确认生产 CVM `100%` 运行于 Intel TDX 或 AMD SEV-SNP（禁用无完整性保护的初代 SEV）；Guest `dmesg` 与 `/dev/tdx_guest`（或 `/dev/sev-guest`）设备就绪率 `100%`。
- [ ] **调试开关与 SMT 侧信道锁死**：验证服务硬性拦截 `DEBUG != 0` 的一切硬件 Quote（通过率必为 `0%`）；对高敏多租户飞地或未打齐微码的节点按芯片安全公告禁用超线程或开启 Core Scheduling。
- [ ] **UKI 统一签名镜像与 `dm-verity` 根保护**：确认虚拟固件、内核、`cmdline`（彻底剔除 `console=ttyS0` 与 `init=`）及 `initramfs` 打包为单一签名 UKI 镜像，根分区开启 `dm-verity`，篡改 `1 bit` 即阻断密钥释放。
- [ ] **RATS 挑战随机数与瞬态公钥信道绑定**：确认远程证明 `Nonce` 长度 `>= 64 B` 且有效期 `<= 60 s`，EAR 结果令牌 `TTL <= 300 s`；KMS 密钥释放 `100%` 强绑 `ReportData` 内嵌的瞬态内存公钥封装。
- [ ] **本地背书缓存池（PCCS / KDS Cache）防限流**：确认集群内部署高可用证书与 TCB 缓存服务（每 `12 h` 后台同步 Intel PCS / AMD KDS / NVIDIA NRAS），实时证明请求对公网外部接口同步依赖为 `0`，p99 验签耗时 `< 50 ms`。
- [ ] **微码与固件升级双基准值灰度门禁**：宿主机 BIOS、CPU 微码或 OVMF 升级前，必须先在 Trustee 注册新旧双黄金哈希并完成 `1%` 节点金丝雀验真，严禁在未同步参考值前批量重启节点引发 `403` 自锁。
- [ ] **GPU CC-On 硬件状态与复合证明门禁**：执行 `nvidia-smi conf-compute -f` 确认 `CC status: ON`（严禁 `DEVTOOLS`）且 `-grs` 为 `ready`；KMS 放行模型密钥前必须同时校验 CPU Quote + GPU SPDM 证明报告双通过。
- [ ] **SWIOTLB 弹跳缓冲容量预置**：针对搭载 H100 或高速网卡的 CVM，用 `dmesg | grep -i swiotlb` 确认实际弹跳池大小（TDX / SEV 虚机默认按内存 `6%` 取值、`64 MiB`–`1 GiB`；显式写 `swiotlb=` 会关掉自动调整，需要时再按实测扩容），监控 `dmesg` 中 `swiotlb buffer is full` 告警计数为 `0`。
- [ ] **GPU 工作负载与硬件代际匹配核算**：上线前用 `python3 tools/arith.py tee_io` 核算跨 PCIe 载荷开销；确认多卡张量并行（`8` 卡 AllReduce）或单批 `>= 64 MiB` 高帧率视觉流优先调度至 Blackwell B200（TEE-I/O + `1.8 TB/s` NVLink 加密）节点池。
- [ ] **CoCo 虚机内拉取镜像与宿主机零明文检查**：确认机密 Pod 启用 `image_guest_pull` 在 CVM 加密内存内解封 `ocicrypt` 镜像层；抽检宿主机 `/var/lib/containerd` 确认业务解密层文件残留数为 `0`。
- [ ] **`kata-agent` Rego 策略封死 `exec` 与标准输出**：确认所有生产 CoCo Pod 注入摘要已随 Init-Data 写入硬件证据（TDX `MR_CONFIG_ID` / SNP `HOSTDATA`）的 `agent-policy.rego`，实测 `kubectl exec`、`kubectl cp` 与 `kubectl logs`（未脱敏流）`100%` 被 `kata-agent` 拒绝。
- [ ] **加密 `kdump` 替代宿主机内存转储**：禁用宿主机侧明文崩溃抓包预期；需要内核排障的 CVM 在内部配置 `makedumpfile -d 31` 剥离用户页并用离线托管公钥加密 `vmcore`，确保崩溃文件零明文泄露。

---

## 延伸阅读

- 关于内存控制器与 PCIe 加密底层依赖的 `AES-XTS` / `AES-256-GCM` 密码学边界、Nonce 碰撞红线，以及 KMS 信封加密（DEK/KEK）冷启动配额算术，回看 [`SEC-01｜工程密码学底座`](./01-crypto-primitives-pitfalls.md) 与 [`SEC-05｜硬件安全模块与信封加密`](./05-kms-hsm-envelope.md)；背书缓存防公网吊销风暴的设计同源见 [`SEC-03｜内部 PKI 与吊销雪崩`](./03-pki-ca-revocation.md)。
- 传统容器在共享宿主机内核下的隔离机制（Linux Capabilities、SELinux、Seccomp-BPF 与 LSM-BPF 逃逸阻断）为何防不住恶意宿主机 `root`，对比阅读 [`SEC-10｜Linux 权限模型与最小特权`](./10-linux-dac-capabilities.md)、[`SEC-11｜强制访问控制与系统调用过滤`](./11-lsm-selinux-seccomp.md) 与 [`SEC-12｜eBPF 运行时入侵检测与阻断`](./12-ebpf-runtime-detection.md)；通用 KVM/Firecracker 微虚机底座见兄弟书稿 [`SRE-System`](https://zyaochen.github.io/sre-system/)。
- 容器镜像在进入 CoCo 虚机前的 SLSA 构建溯源与 Sigstore 无密钥签名验真，参阅 [`SEC-16｜软件供应链安全`](./16-supply-chain-slsa-sigstore.md)；GPU Tensor Core 屋顶线与推理 KV Cache 调度优化详见 [`从 0 开始 GPU 优化`](https://zyaochen.github.io/zero-to-gpu/) 与 [`从 0 开始 vLLM`](https://zyaochen.github.io/zero-to-vllm/)。
- 模型权重在训练网与推理网流转时的 `Pickle` 反序列化远程代码执行拦截、`safetensors` 零拷贝校验与出口带宽防窃取算术，紧接下一篇 [`SEC-19｜模型供应链与权重防泄漏`](./19-model-supply-weight-security.md)；AI Agent 提示词注入与微虚机沙箱见 [`SEC-20｜AI 推理网关与 Agent 执行护栏`](./20-agent-sandbox-llm-guardrails.md)。

## 参考文献

[1] Confidential Computing Consortium (CCC). *Confidential Computing: Hardware-Based Trusted Execution for Applications and Data* (2022) [https://confidentialcomputing.io/resources/white-papers-reports/](https://confidentialcomputing.io/resources/white-papers-reports/)
[2] Costan, V., & Devadas, S. *Intel SGX Explained* (2016) [https://eprint.iacr.org/2016/086.pdf](https://eprint.iacr.org/2016/086.pdf)
[3] Van Bulck, J., et al. *Foreshadow: Extracting the Keys to the Intel SGX Kingdom with Transient Out-of-Order Execution (USENIX Security)* (2018) [https://www.usenix.org/conference/usenixsecurity18/presentation/bulck](https://www.usenix.org/conference/usenixsecurity18/presentation/bulck)
[4] AMD. *AMD SEV-SNP: Strengthening VM Isolation with Integrity Protection and More* (2020) [https://docs.amd.com/v/u/en-US/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more](https://docs.amd.com/v/u/en-US/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more)
[5] Morbitzer, M., Huber, M., Horsch, J., & Wessel, S. *SEVered: Subverting AMD's Virtual Machine Encryption (EuroSec)* (2018) [https://dl.acm.org/doi/10.1145/3193111.3193112](https://dl.acm.org/doi/10.1145/3193111.3193112)
[6] Intel Corporation. *Intel Trust Domain Extensions (Intel TDX) White Paper* (June 2025 revision) (2025) [https://cdrdv2-public.intel.com/856790/Intel%20Trust%20Domain%20Extensions%20Overview%20-%20June%202025.pdf](https://cdrdv2-public.intel.com/856790/Intel%20Trust%20Domain%20Extensions%20Overview%20-%20June%202025.pdf)
[7] NIST. *SP 800-38E: Recommendation for Block Cipher Modes of Operation: The XTS-AES Mode for Confidentiality on Storage Devices* (2010) [https://doi.org/10.6028/NIST.SP.800-38E](https://doi.org/10.6028/NIST.SP.800-38E)
[8] Linux kernel source. *arch/x86/mm/mem_encrypt.c: mem_encrypt_setup_arch()（SEV / TDX 虚机 SWIOTLB 大小调整）* [https://github.com/torvalds/linux/blob/master/arch/x86/mm/mem_encrypt.c](https://github.com/torvalds/linux/blob/master/arch/x86/mm/mem_encrypt.c)
[9] Buhren, R., Jacob, H.-N., Krachenfels, T., & Seifert, J.-P. *One Glitch to Rule Them All: Fault Injection Attacks Against AMD's Secure Encrypted Virtualization (ACM CCS)* (2021) [https://dl.acm.org/doi/10.1145/3460120.3484779](https://dl.acm.org/doi/10.1145/3460120.3484779)
[10] Trusted Computing Group (TCG). *TPM 2.0 Library* (2023) [https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)
[11] IETF. *RFC 9334: Remote ATtestation procedureS (RATS) Architecture* (2023) [https://datatracker.ietf.org/doc/html/rfc9334](https://datatracker.ietf.org/doc/html/rfc9334)
[12] Intel Corporation. *Intel TDX Enabling Guide & DCAP Quote Verification Architecture* (2024) [https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html)
[13] AMD. *SEV Secure Nested Paging Firmware ABI Specification & KDS Attestation* (2024) [https://www.amd.com/en/developer/sev.html](https://www.amd.com/en/developer/sev.html)
[14] NVIDIA Corporation (Rob Nertney). *Confidential Compute on NVIDIA Hopper H100* (Whitepaper WP-11459-001) (2023) [https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf](https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf)
[15] DMTF. *DSP0274: Security Protocol and Data Model (SPDM) Specification v1.2/v1.3* (2023) [https://www.dmtf.org/standards/spdm](https://www.dmtf.org/standards/spdm)
[16] PCI-SIG. *PCI Express Integrity and Data Encryption (IDE) & TEE Device Interface Security Protocol (TDISP)* (2022) [https://pcisig.com/specifications](https://pcisig.com/specifications)
[17] NVIDIA Corporation. *NVIDIA Blackwell Architecture* (2024) [https://www.nvidia.com/en-us/data-center/technologies/blackwell-architecture/](https://www.nvidia.com/en-us/data-center/technologies/blackwell-architecture/)
[18] NVIDIA Developer Documentation. *NVIDIA Confidential Computing Deployment Guide & nvtrust SDK* (2024) [https://docs.nvidia.com/confidential-computing/index.html](https://docs.nvidia.com/confidential-computing/index.html)
[19] Zhu, J., Yin, H., Deng, P., Almeida, A., & Zhou, S. *Confidential Computing on NVIDIA Hopper GPUs: A Performance Benchmark Study* (arXiv:2409.03992, 2024) [https://arxiv.org/abs/2409.03992](https://arxiv.org/abs/2409.03992)
[20] CNCF Confidential Containers. *Confidential Containers (CoCo) Architecture & Guest Image Pull* (2024) [https://confidentialcontainers.org/docs/architecture/](https://confidentialcontainers.org/docs/architecture/)
[21] CNCF Trustee Project. *Trustee: Key Broker Service (KBS) & Attestation Service Architecture* (2024) [https://github.com/confidential-containers/trustee](https://github.com/confidential-containers/trustee)
[22] Kata Containers Community. *Kata Containers 3.x Agent Policy (Rego) & Confidential Guest Hardening* (2024) [https://github.com/kata-containers/kata-containers/tree/main/src/agent/policy](https://github.com/kata-containers/kata-containers/tree/main/src/agent/policy)
[23] Li, M., Zhang, Y., Wang, H., Li, K., & Cheng, Y. *Cipherleaks: Breaking Constant-time Cryptography on AMD SEV via the Ciphertext Side Channel (USENIX Security, CVE-2020-12966)* (2021) [https://www.usenix.org/conference/usenixsecurity21/presentation/li-mengyuan](https://www.usenix.org/conference/usenixsecurity21/presentation/li-mengyuan)
[24] Linux Kernel Documentation. *Documentation for Kdump - The kexec-based Crash Dumping Solution* [https://docs.kernel.org/admin-guide/kdump/kdump.html](https://docs.kernel.org/admin-guide/kdump/kdump.html)

---

上一篇：[SEC-17｜云原生与供应链｜应用边界防护与规则安全变更：WAF 正则回溯（ReDoS）打满 CPU、令牌桶限流、机器人对抗与规则灰度熔断](./17-waf-bot-edge-guardrails.md) · [目录](./README.md) · 下一篇：[SEC-19｜AI 安全与韧性｜模型供应链与权重防泄漏：Pickle 反序列化远程执行、safetensors 校验、训练网隔离与权重加密加载](./19-model-supply-weight-security.md)
