# SEC-19｜AI 安全与韧性｜模型供应链与权重防泄漏：Pickle 反序列化远程执行、safetensors 校验、训练网隔离与权重加密加载

> 🎯 **这篇文档解决什么问题**：传统软件的配置文件不会直接指令 CPU 派生子进程；但在 AI 生态里，加载一份 `.pt`、`.bin` 或 `.pkl` 权重等价于在宿主机上裸跑未经签名的栈式虚拟机字节码。同时，前沿大模型权重体量高达 `140.0 GB–2,000.0 GB`，一旦训练专网残留公网旁路、Ray 编排端口（`8265`）免密暴露或推理宿主机 NVMe 留存明文分片，单台跳板失守就会导致核心资产整包外流。本文沿着信任根与身份、最小权限与隔离、供应链与变更可信、检测响应与防自锁四个维度，拆解模型反序列化远程代码执行（RCE）、`safetensors` 零拷贝边界校验、Sigstore 无密钥模型签名、训练专网出口限速拖库算术，以及 KMS 直灌 GPU 显存的无盘加载闭环。
>
> 使用方式：负责模型仓库与 MLOps 流水线的工程师按第 1→2 章清退 `pickle` 制品并落地 `safetensors` 与 `model-signing` 准入验签；负责 GPU 训练与推理集群的工程师精读第 3→4 章并用 `python3 tools/arith.py weight_exfil` 核算出口限速与 DLP 水线；正处置投毒、Ray 沦陷或权重外传的值班 SRE 直接跳至第 5.2 节止血树与第 6 章 Runbook。文中特性核对于 2026 年 12 月。

## 导读 · 先给结论

大模型物料已从几十兆容器二进制转向百吉字节级浮点张量。模型文件既是外部不可信输入，又是单价最高的机密资产，守住防线须立下四条硬边界：

1. **废止对外部模型调用 `weights_only=False` 的 Pickle 反序列化，全量切入 `safetensors`**：Python `pickle` 内置含 `GLOBAL`（`0x63`）与 `REDUCE`（`0x52`）操作码的栈式虚拟机 [[1]](https://docs.python.org/3/library/pickle.html)，`torch.load` 未读完张量即可通过 `__reduce__` 执行 `os.system` [[2]](https://blog.trailofbits.com/2021/03/15/never-a-dill-moment-exploiting-machine-learning-pickle-files/)，且 Picklescan 黑名单扫描已被 `7z` 压缩加断裂 Pickle 流的样本（nullifAI）绕过 [[4]](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face)。生产须强制 `safetensors`（`8 B` 长度前缀 + 上限 `100 MB` 纯 JSON 头 + `0` 可执行指令 + 禁区间重叠）[[11]](https://huggingface.co/docs/safetensors/index)，并锁死 `trust_remote_code=False`。
2. **用 OpenSSF `model-signing`（Sigstore）绑定模型分片哈希树与训练短时身份**：仅靠仓库令牌无法防御令牌泄露后的静默覆写 [[10]](https://www.lasso.security/blog/1500-huggingface-api-tokens-were-exposed-leaving-millions-of-meta-llama-bloom-and-pythia-users-for-supply-chain-attacks)。训练导出流水线须凭 OIDC 身份向 Fulcio 换取 `600 s` 短期证书，对分片 `SHA-256` 清单签名并写入 Rekor 透明日志 [[13]](https://github.com/sigstore/model-transparency)；推理挂载前离线验签，单字节篡改当场阻断。
3. **训练专网拔除 `0.0.0.0/0` 公网出口，审批摆渡硬限速 `10 Mbps` 配合 `5 GiB` DLP 熔断**：RAND 报告称前沿模型权重存储已达 TB 级 [[15]](https://www.rand.org/pubs/research_reports/RRA2849-1.html)；按 `BF16` 估算，`70B`–`1,000B` 参数对应 `140.0 GB–2,000.0 GB`。万兆（`10,000 Mbps`）未限速出口下，`70B`（`BF16` 占 `140.0 GB`）模型 `0.03 h`（`1.87 min`）即被拖空；收口至 `10 Mbps` 审批网关后，全量外传拉长至 `31.11 h`，单流满 `5 GiB`（`71.6 min` / `1.19 h`）自动断网，此时已外传约 `3.83%`。
4. **封死 Ray `8265` 免密端口，推理侧用 KMS 锁页内存流式解密直灌显存**：ShadowRay 攻击证明，暴露免密 Ray Dashboard（`CVE-2023-48022`）会让整座 GPU 集群沦为任意执行肉鸡 [[19]](https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild)。核心模型分发须采用 `AES-256-GCM` 分块加密，推理容器凭 SPIFFE SVID 或 GPU TEE 远程证明 [[22]](https://docs.nvidia.com/confidential-computing/index.html) 换取 `256-bit` DEK，在 `mlock` 锁页内存按 `64 MiB` 窗口解密直传 HBM 显存，宿主机 NVMe 全程 `0` 明文落盘。

---

## 第 1 章 · 模型供应链远程代码执行（RCE）解剖：为什么加载权重等价于裸跑任意字节码？

研发人员拉取开源微调检查点并敲下 `torch.load("adapter_model.bin")` 时，往往以为只是在读取浮点矩阵。但在底层，传统 PyTorch `.pt` / `.bin` 是标准 ZIP 归档：除存放原始浮点流的 `archive/data/0..N` 外，核心索引 `archive/data.pkl` 由 Python `pickle` 解析 [[3]](https://docs.pytorch.org/docs/stable/notes/serialization.html)。

### 1.1 `pickle` 栈式虚拟机原理：`GLOBAL` + `REDUCE` 操作码如何在张量就绪前触发 `execve`？

CPython `_pickle.c` 内置了一套独立的栈式字节码解释器（Pickle Machine，PM），维护操作数栈与备忘录表（Memo），顺序求值单字节操作码，`0` 签名校验且无任何沙箱边界 [[1]](https://docs.python.org/3/library/pickle.html)。

![Pickle 反序列化本质是栈式字节码虚拟机直接调系统调用](assets/19-model-supply-weight-security/fig-01.svg)

任何 Python 类都可定义 `__reduce__(self)` 声明重建该对象所需调用的函数与参数元组。当解析器读到以下操作码序列时，远程代码执行立即发生：

1. **模块导入（`GLOBAL` 操作码 `0x63` 或 Protocol `4` 的 `STACK_GLOBAL` `0x93`）**：读取模块与属性名（如 `posix\nsystem\n` 或 `subprocess\nPopen\n`），调用 `__import__` 将目标函数压入栈顶。
2. **参数压栈（`SHORT_BINUNICODE` `0x8c` + `TUPLE1` `0x85`）**：将命令字符串压栈并封装为参数元组。
3. **函数调用（`REDUCE` 操作码 `0x52`）**：弹出参数元组与函数指针，无条件执行 `callable(*args)` 后才继续解析后续张量，子进程 `100%` 继承宿主 UID、GPU 句柄、环境变量（如 `HF_TOKEN`、云密钥）与网络权限。

安全工程师可用标准库 `pickletools.dis()` 对可疑 `.pkl` 做纯静态词法反汇编（绝不执行字节码）：

```bash
python3 - <<'EOF'
import pickle, pickletools
class DemoPayload:
    def __reduce__(self):
        import os
        return (os.system, ("id > /dev/null",))
raw = pickle.dumps(DemoPayload(), protocol=4)
pickletools.dis(raw)
EOF
#   11: \x8c SHORT_BINUNICODE 'posix'
#   18: \x8c SHORT_BINUNICODE 'system'
#   26: \x93 STACK_GLOBAL
#   27: \x8c SHORT_BINUNICODE 'id > /dev/null'
#   43: \x85 TUPLE1
#   44: R    REDUCE   <-- 操作码 0x52 当场触发系统调用
#   45: .    STOP
```

Trail of Bits 的 `fickling` 工具 [[2]](https://blog.trailofbits.com/2021/03/15/never-a-dill-moment-exploiting-machine-learning-pickle-files/) 与 JFrog 披露的在野样本 [[6]](https://jfrog.com/blog/data-scientists-targeted-by-malicious-hugging-face-ml-models-with-silent-backdoor/) 证实，攻击者可借 `__reduce__` 把任意代码注入现有 PyTorch 模型：Fickling 的概念验证在加载时列出当前目录文件并外传到远端；JFrog 2024 年 2 月发现的 `baller423/goober2` 模型加载时起后台线程向 `210.117.212.93:4242` 建立反向 Shell（Linux 分支用 `pty.spawn`，Windows 分支用 `subprocess.Popen` 起 PowerShell），JFrog 根据 IP 属韩国科研网 KREOnet 推测与研究人员有关。

### 1.2 【公开事件·审计报告】为什么黑名单静态扫描拦不住？从 nullifAI 断裂 Pickle 流绕过到 Keras `CVE-2024-3660`

依赖 `picklescan` 等黑名单扫描器过滤 `os`、`subprocess` 存在两类结构性盲区：

![模型供应链四大失陷向量穿透解析器与令牌边界](assets/19-model-supply-weight-security/fig-02.svg)

一是归档解析器差异绕过（Parser Differential）。ReversingLabs 2025 年 2 月披露的 nullifAI 样本 [[4]](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face) 中，两个 Hugging Face 模型改用 `7z` 而不是 PyTorch 默认的 ZIP 压缩（`torch.load()` 无法直接加载），里面的 Pickle 流在开头的恶意载荷之后被一个插入的操作码打断：Picklescan 先校验流结构，遇到断点就报错，没有报出危险函数；而反序列化按操作码顺序边读边执行，恶意载荷在断点之前已经运行。二是间接调用链逃逸：标准库与框架导出了海量合法辅助函数（如 `pydoc.locate`、`operator.attrgetter` 乃至 Keras 2.13 之前版本加载 `Lambda` 层即可注入任意代码的 `CVE-2024-3660` [[5]](https://kb.cert.org/vuls/id/253266)），黑名单无法穷尽所有可达路径。

因此 PyTorch 2.6 正式将 `torch.load(..., weights_only=True)` 设为默认 [[3]](https://docs.pytorch.org/docs/stable/notes/serialization.html)，仅放行标量与张量重建函数 `_rebuild_tensor_v2`。但只要代码库某处残留一行 `weights_only=False`、`joblib.load` 或 `numpy.load(..., allow_pickle=True)`，防线即刻归零。

### 1.3 没有字节码也未必免疫：`GGUF` 原生解析器堆溢出（`CVE-2024-21802`）与元数据模板注入（`CVE-2024-34359`）

改用无脚本二进制格式（如端侧量化常用的 `GGUF` [[8]](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md) 或 `ONNX`）消除了字节码虚拟机，但仍面临两类解析面风险：一是 C/C++ 解析器处理不可信文件头时的内存越界漏洞，以 `llama.cpp` 漏洞 `CVE-2024-21802` / `CVE-2024-21836`（CVSS `8.8`）[[7]](https://nvd.nist.gov/vuln/detail/cve-2024-21802) 为例，`GGUF` 头部含张量计数 `tensor_count`、维度 `n_dims` 与键值元数据，旧版加载器直接信任外部可控的维度与计数字段，触发整数溢出与堆缓冲区写越界；二是上层绑定渲染元数据引发的注入，如 `llama-cpp-python` 漏洞 `CVE-2024-34359`（"Llama Drama"，CVSS `9.6`）在未沙箱化环境下用 Jinja2 渲染 `GGUF` 头部的 `tokenizer.chat_template` 字段导致任意代码执行。因此即便采用无脚本格式，解析外部未验签模型头也需关进启用 `Seccomp-BPF`、`no_new_privs` 与只读根文件系统的非特权沙箱（见 `SEC-11`）。

### 1.4 `trust_remote_code=True` 动态执行与模型中心读写令牌泄露链

现代大模型仓库还伴随两条高频失陷通道：其一是 `trust_remote_code=True` 动态脚本直跑 [[9]](https://huggingface.co/docs/transformers/models)，若加载自定义架构时未用 `revision="<40位Commit-SHA>"` 锁死版本，推理扩容每次都会拉取远端最新 `modeling_*.py` 直接 `import` 执行，上游账号一旦被盗便在数分钟内横向感染全量线上实例；其二是跨仓读写令牌（HF Token）外泄 [[10]](https://www.lasso.security/blog/1500-huggingface-api-tokens-were-exposed-leaving-millions-of-meta-llama-bloom-and-pythia-users-for-supply-chain-attacks)，Lasso Security 2023 年 11 月扫描 GitHub 与 Hugging Face 上的仓库，找到 `1,681` 枚有效令牌（可进入 `723` 个组织，其中 `655` 个用户的令牌带写权限），攻击者持组织级 `write` 令牌即可向基座仓库静默推送篡改脚本或后门分片。

---

## 第 2 章 · 安全模型格式与供应链可信签名：`safetensors` 零拷贝边界校验与 Sigstore `model-signing`

要从根源斩断第 1 章的四条攻击链，工程上必须同步完成两件事：把序列化数据格式降格为不可执行的纯静态张量表（`safetensors`），以及用密码学签名与透明日志锁死每一份张量分片的构建出身（OpenSSF `model-signing`）。

### 2.1 `safetensors` 二进制布局与五大安全不变量：为什么它既防 RCE 又比 `pickle` 快数倍？

由 Hugging Face 设计并经 Trail of Bits 安全审计的 `safetensors` 格式 [[11]](https://huggingface.co/docs/safetensors/index) [[12]](https://huggingface.co/blog/safetensors-security-audit)，抛弃了图对象序列化，将文件极简化为三段连续字节流：

![safetensors 零代码头与零拷贝映射根除反序列化执行](assets/19-model-supply-weight-security/fig-03.svg)

$$\underbrace{\text{uint64\_le } N}_{\text{8 B 头部字节长度}} \;\Vert\; \underbrace{\text{UTF-8 JSON Header}}_{\text{精确 } N \text{ 字节（上限 100 MB）}} \;\Vert\; \underbrace{\text{Raw Contiguous Tensor Byte Buffer}}_{\text{首尾相接、无空洞的原始张量字节流}}$$

其 JSON 头仅声明每个张量的 `dtype`（如 `"BF16"`、`"F8_E4M3"`）、维度 `shape` 与半开字节区间 `data_offsets: [begin, end]`：

```json
{
  "__metadata__": { "format": "pt" },
  "model.embed_tokens.weight": { "dtype": "BF16", "shape": [128256, 4096], "data_offsets": [0, 1050673152] },
  "model.layers.0.input_layernorm.weight": { "dtype": "BF16", "shape": [4096], "data_offsets": [1050673152, 1050681344] }
}
```

Rust 核心解析器在映射字节前强制检验五条数学不变量：

1. **头部硬上限防内存炸弹**：首部 `8 B` 小端整数 $`N`$ 须满足 $`0 < N \le 100\text{ MB}`$（`100,000,000 B`），超限未分配内存即报错阻断 OOM。
2. **零可执行指令（`0` 代码语义）**：纯 JSON 静态结构体，无类导入、函数指针或外部引用。
3. **字节积与区间精确恒等**：用带溢出检查的 `checked_mul` 核验 $`w(\text{dtype}_i) \times \prod_j d_{i,j} = \text{end}_i - \text{begin}_i`$，伪造维度溢出即刻拒绝。
4. **全序单调无重叠无空洞**：区间按起点排序须从 `0` 首尾相接，严禁张量重叠污染，且 `8 + N + max_end` 须精确等于文件总字节数（严禁尾部夹带私货）。
5. **`mmap` 零拷贝映射**：原生连续字节流支持操作系统 `mmap()` 按需缺页读取，省去 CPU 侧多余的一次拷贝（拷到 GPU 仍需一次复制）；官方文档的 gpt2 示例测得 CPU 加载比 PyTorch 快 `76.6` 倍、GPU 快 `2.1` 倍，倍数随机器而变。

### 2.2 存量 Pickle 制品清退与隔离沙箱转换流水线

面对历史遗留的 `.pt` / `.bin` 模型，严禁在线上推理节点直接转换。标准做法是在无公网、无云凭据、挂载只读输入卷的一次性沙箱容器中用 `weights_only=True` 受限加载张量字典，校验通过后写出 `.safetensors` 并删除旧格式 [[3]](https://docs.pytorch.org/docs/stable/notes/serialization.html) [[11]](https://huggingface.co/docs/safetensors/index)：

```python
#!/usr/bin/env python3
"""在无网沙箱容器内将遗留 PyTorch .pt/.bin 安全受限转换为 .safetensors 并做结构复验。"""
import json, struct, sys
from pathlib import Path
import torch
from safetensors.torch import save_file, load_file

MAX_HEADER_BYTES = 100_000_000  # 100 MB 硬上限

def verify_safetensors_header(path: Path) -> int:
    size = path.stat().st_size
    with path.open("rb") as f:
        (n,) = struct.unpack("<Q", f.read(8))
        if n == 0 or n > MAX_HEADER_BYTES or 8 + n > size:
            raise ValueError(f"非法头部长度 N={n}, 文件总长={size}")
        header = json.loads(f.read(n).decode("utf-8"))
    spans = sorted(
        v["data_offsets"] for k, v in header.items() if k != "__metadata__"
    )
    cursor = 0
    for begin, end in spans:
        if begin != cursor or end < begin:
            raise ValueError(f"张量区间不连续或重叠: 期望起点 {cursor}, 实际 [{begin}, {end}]")
        cursor = end
    if 8 + n + cursor != size:
        raise ValueError(f"文件尾部存在未声明字节: 8+{n}+{cursor} != {size}")
    return len(spans)

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
# 强制 weights_only=True 拦截一切非张量 GLOBAL/REDUCE 字节码，且仅映射至 CPU
state_dict = torch.load(src, map_location="cpu", weights_only=True)
save_file(state_dict, str(dst), metadata={"converted_by": "sec19-sandbox-pipeline"})
count = verify_safetensors_header(dst)
_ = load_file(str(dst), device="cpu")
print(f"OK: {dst.name} 校验通过，共 {count} 个连续无重叠张量，0 可执行指令")
```

同时，仓库准入门禁（CI Gate 与私有制品库 Webhook）必须扫描拦截一切残留危险扩展名与不安全代码调用：

```bash
# 1. 扫描模型目录，拦截任何非 safetensors 权重扩展名（允许 json/txt/model 分词器文件）
find ./model-repo -type f \( -name "*.pt" -o -name "*.pth" -o -name "*.bin" -o -name "*.pkl" -o -name "*.joblib" \) \
  -exec echo "BLOCKED_PICKLE_ARTIFACT: {}" \;

# 2. 审计推理服务代码库：禁止 weights_only=False 与未锁 SHA 的 trust_remote_code=True
rg -n "weights_only\s*=\s*False|allow_pickle\s*=\s*True|trust_remote_code\s*=\s*True" ./serving/
```

### 2.3 给千亿参数打上不可伪造钢印：OpenSSF `model-signing` 与 Sigstore 无密钥验签

切换至 `safetensors` 消灭了“加载即执行代码”，但尚未回答供应链与变更可信的另一半问题：如果攻击者篡改了某个注意力层权重的若干浮点数植入后门触发器（Backdoor Trigger）[[17]](https://genai.owasp.org/llm-top-10/) [[18]](https://atlas.mitre.org/)，推理集群如何得知这份权重确实产自受控训练流水线、而非外部掉包的投毒副本？

在 `SEC-16` 中我们拆解过容器镜像的 Sigstore 无密钥签名；针对动辄由数十个 `5 GB` 分片加上 `config.json`、`tokenizer.json` 组成的目录级大模型制品，OpenSSF AI/ML 工作组联合 Sigstore 推出了标准化的 `model-signing`（OMS，OpenSSF Model Signing v1.0） 规范 [[13]](https://github.com/sigstore/model-transparency) [[14]](https://docs.sigstore.dev/about/overview/)：

![Sigstore 无密钥模型签名把训练身份锚入透明日志](assets/19-model-supply-weight-security/fig-04.svg)

其工程工作流解决了大模型体积庞大与私钥易泄露两大痛点：

1. **分片并发流式哈希与目录级 in-toto 证明单**：对于总重 `140.0 GB` 的目录，`model_signing` 按固定分块并发计算每个 `.safetensors` 分片、分词器与配置文件的 `SHA-256` 摘要树，封装为标准 DSSE / in-toto Statement，只对几千字节的清单根摘要签名，无需将百吉字节上传至签名服务器。
2. **零长期私钥驻留（`600 s` 短期证书 + Rekor 透明日志）**：受控训练导出流水线在内存中临时生成一对椭圆曲线密钥，携带工作流运行时签发的 OIDC 令牌向 Fulcio CA 换取有效期仅 `600 s`（`10 min`）的 X.509 代码签名证书（证书 SAN 扩展内嵌精确的工作流 URI 与仓库身份），签名完成后当场销毁内存私钥，并将签名与时间戳包含证明（Inclusion Proof）写入不可篡改的 Rekor Merkle 透明日志，产出随模型分发的捆绑包 `model.sig` [[13]](https://github.com/sigstore/model-transparency) [[14]](https://docs.sigstore.dev/about/overview/)。
3. **推理 InitContainer 挂载前强验签（Fail-Closed）**：线上推理 Pod 启动时，先由无权访问 GPU 的 `initContainer` 执行 `model_signing verify`，同时核对密码学哈希一致性与构建者 OIDC 身份白名单；任一分片哪怕被翻转 `1 bit`、或签名者并非授信导出流水线，容器直接退出返回非 `0` 状态码，绝不将未验真权重送入 vLLM / TensorRT-LLM 进程：

```bash
# [训练导出侧] 使用受控 CI/训练工作流 OIDC 身份对整个模型目录执行 Sigstore 无密钥签名
model_signing sign sigstore \
  --signature ./llama-70b-instruct/model.sig \
  ./llama-70b-instruct/

# [推理准入侧] 挂载模型前强制校验分片 SHA-256 树、Rekor 透明日志证明与精确签发者身份
model_signing verify sigstore \
  --signature /mnt/models/llama-70b-instruct/model.sig \
  --identity "https://ci.corp-ml.example/.github/workflows/export-verified-weights.yml@refs/heads/main" \
  --identity_provider "https://token.actions.githubusercontent.com" \
  /mnt/models/llama-70b-instruct/
```

对于完全断网的私有推理集群，可将组织内部部署的私有 Fulcio 根证书与 Rekor 检查点公钥打入只读基础镜像，通过 `--trust_config` 执行纯本地离线验签，不依赖外部网络即可完成验签。

---

## 第 3 章 · 前沿模型权重（`100 GB–2 TB`）防泄漏工程：零公网出口训练专网与出口限速拖库算术

第 1–2 章防范外部恶意载荷攻入集群，第 3–4 章则守护硬币的另一面：当数千张 GPU 历时数月预训练出耗资数千万美元的核心基座权重（`100 GB–2 TB`）后，怎样防止越权账号或失陷容器将高密度知识产权偷运出境？ RAND 报告 `RRA2849-1` [[15]](https://www.rand.org/pubs/research_reports/RRA2849-1.html) 与 CISA/NSA 联合指南 [[16]](https://www.cisa.gov/news-events/alerts/2024/04/15/joint-guidance-deploying-ai-systems-securely) 指出：模型权重无需构建工具链即可直接挂载变现，一旦全量流出物理边界，事后轮换密钥也无法追回已泄智能。

### 3.1 零公网出口（Zero-Internet Egress）训练专网与单向数据摆渡四层架构

若将大模型训练节点放进挂有公网 NAT 的常规子网，哪怕白名单仅放行公共对象存储域名（如 `*.s3.amazonaws.com`），失陷容器也能以万兆线速向攻击者注册的外部同域存储桶 `PUT` 上传权重。面向数百亿至万亿参数模型（`70B`–`1,000B`，`BF16` 占 `140.0 GB–2,000.0 GB`）的训练专网，须在路由与名字解析层实施四层单向收口隔离：

![前沿模型训练网零公网出口与单向数据摆渡四层隔离](assets/19-model-supply-weight-security/fig-05.svg)

1. **研发交互层（像素流瘦终端 + 禁隧道短时跳板）**：办公终端严禁直挂训练存储。日常调试经由禁剪贴板大块拷贝与禁磁盘映射的 VDI 瘦终端，或签发 `<= 8 h` SSH CA 短证且锁死 `AllowTcpForwarding no`、`PermitTunnel no` 的审计跳板机（见 `SEC-13`），阻断端口转发与 `scp`/`sftp`。
2. **单向摆渡层（离线清洗导入 + 唯一受控审批出口）**：外部语料、Wheel 包与容器镜像在隔离区扫描验签后单向同步至专网制品库；反向导出评测指标或脱敏日志须经双人审批网关，且实施 `10 Mbps` 硬限速与逐流字节审计。
3. **零出口训练层（`0.0.0.0/0` 路由清零 + 闭合算力网 + 禁公网 DNS）**：训练 VPC 删除 `0.0.0.0/0` 与 `::/0` 公网路由，`400 Gbps × 8` RoCEv2 / InfiniBand 算力网物理闭合；同时关闭公网递归 DNS（仅解析内部私有域，外部域名一律返回 `NXDOMAIN`），封死 Base32 子域名 DNS 隧道外传。
4. **加密存储层（VPC Endpoint 私密直连 + 资源策略锁桶）**：并行存储与对象存储经 PrivateLink / Gateway Endpoint 接入，双向绑定组织 ID（`aws:PrincipalOrgID`）与指定训练桶 ARN，阻断向外部云账户写数据。

### 3.2 权重外泄时间窗与 DLP 熔断算术：`tools/arith.py weight_exfil` 完整推导

设模型参数量为 $`P`$（十亿参数 `B`），单参数字节数为 $`b`$（`BF16/FP16` 取 $`2\text{ B}`$，`FP8/INT8` 取 $`1\text{ B}`$）。纯权重总字节数为 $`W_{\text{bytes}} = P \times 10^9 \times b`$（十进制 $`W_{\text{GB}} = P \cdot b`$，二进制 $`W_{\text{GiB}} = W_{\text{bytes}} / 1024^3`$）。在带宽上限 $`R_{\text{egress}}`$（`Mbps`）与单源累积外发告警阈值 $`A_{\text{GiB}}`$（`GiB`）下，全量拖空耗时 $`T_{\text{exfil}}`$、触发 DLP 告警耗时 $`T_{\text{alert}}`$ 与告警时已泄比例 $`\eta_{\text{leak}}`$ 为：

$$T_{\text{exfil}} = \frac{8 \cdot W_{\text{bytes}}}{R_{\text{egress}} \times 10^6 \times 3600}\;\text{(h)}, \quad T_{\text{alert}} = \frac{8 \cdot A_{\text{GiB}} \cdot 1024^3}{R_{\text{egress}} \times 10^6 \times 60}\;\text{(min)}, \quad \eta_{\text{leak}} = \min\!\left(100\%,\; \frac{A_{\text{GiB}}}{W_{\text{GiB}}} \times 100\%\right)$$

固定 $`A_{\text{GiB}} = 5\text{ GiB}`$，将 `70B`（`140.0 GB`）、`405B`（`810.0 GB`）与 `1,000B`（`2,000.0 GB` / `2000.0 GB`）模型代入 `tools/arith.py weight_exfil` 复算：

```bash
$ python3 tools/arith.py weight_exfil 70 2 10 5
weights 140.0 GB, full exfil 31.11 h, DLP alert at 71.6 min (3.83% leaked)
$ python3 tools/arith.py weight_exfil 70 2 50 5
weights 140.0 GB, full exfil 6.22 h, DLP alert at 14.3 min (3.83% leaked)
$ python3 tools/arith.py weight_exfil 70 2 100 5
weights 140.0 GB, full exfil 3.11 h, DLP alert at 7.2 min (3.83% leaked)
$ python3 tools/arith.py weight_exfil 70 2 1000 5
weights 140.0 GB, full exfil 0.31 h, DLP alert at 0.7 min (3.83% leaked)
$ python3 tools/arith.py weight_exfil 70 2 10000 5
weights 140.0 GB, full exfil 0.03 h, DLP alert at 0.1 min (3.83% leaked)
$ python3 tools/arith.py weight_exfil 405 2 10 5
weights 810.0 GB, full exfil 180.00 h, DLP alert at 71.6 min (0.66% leaked)
$ python3 tools/arith.py weight_exfil 1000 2 10 5
weights 2000.0 GB, full exfil 444.44 h, DLP alert at 71.6 min (0.27% leaked)
```

![10 Mbps 出口限速把 140.0 GB 权重拖库拉长至 31.11 h](assets/19-model-supply-weight-security/fig-06.svg)

复算结果清晰标出了防守生死线：在未限速的 `10,000 Mbps` 或 `1,000 Mbps` 出口下，拖空 `140.0 GB` 仅需 `0.03 h`（`1.87 min`）与 `0.31 h`（`18.7 min`），`5 GiB` 告警在 `0.1 min` 与 `0.7 min` 内即被冲穿，人工根本来不及介入；而将审批摆渡口硬限速在 `10 Mbps`（跨区受限通道 `50 Mbps` 对应 `6.22 h` / `14.3 min`，常规办公口 `100 Mbps` 对应 `3.11 h` / `7.2 min`）后，全量外传被拉长至 `31.11 h`（`405B` 与 `1,000B` 更达 `180.00 h` 与 `444.44 h`）。外传满 `71.6 min`（`1.19 h`） 触碰 `5 GiB` 熔断时，泄露比例仅 `3.83%`（`405B` 为 `0.66%`、`1,000B` 为 `0.27%`），缺失逾 `96%` 参数的残片难以单独用于推理（这是推断，不是实测；下面的规则按源 IP 计数，多个源地址并行外传时每个源各有 `5 GiB` 额度）。在摆渡网关上可用 `tc` + `nftables` 原生焊死该边界：

```bash
# 1. 在摆渡网关外口 eth1 配置 HTB 队列，将出向总带宽与突发上限硬锁在 10 Mbps (10mbit)
tc qdisc replace dev eth1 root handle 1: htb default 10
tc class add dev eth1 parent 1: classid 1:10 htb rate 10mbit ceil 10mbit burst 32k

# 2. 用 nftables 按源 IP 统计 24h 滚动窗口出向字节数，单源累计超 5 GiB (5368709120 B) 立即丢包并记审计日志
nft -f - <<'EOF'
table inet weight_dlp {
  set exfil_meter {
    type ipv4_addr
    flags dynamic, timeout
    timeout 24h
  }
  chain egress_guard {
    type filter hook forward priority 0; policy accept;
    oifname "eth1" update @exfil_meter { ip saddr quota over 5368709120 bytes } \
      log prefix "WEIGHT_DLP_5GIB_CUTOFF " drop
  }
}
EOF
```

---

## 第 4 章 · 训练编排控制面加固与推理无盘加密加载：从 ShadowRay 沦陷复盘到显存直灌

即便封死了训练区直接出网路由，AI 基础设施仍有两块极易失守的软肋：训练与实验集群里默认免密的分布式编排控制台（Ray / Jupyter），以及面向公网或半可信边缘推理集群分发核心权重时的宿主机磁盘残留。

### 4.1 【公开事件·审计报告】2024 年 ShadowRay（`CVE-2023-48022`）在野攻击：为什么暴露 `8265` 端口等于奉送整座 GPU 集群？

分布式框架 Ray 是 RLHF/PPO 训练与多机推理的常用底座，但其 Dashboard（端口 `8265`，`ray start` 默认只绑 localhost，改绑 `0.0.0.0` 才对外暴露）与客户端端口（`10001`）长期没有内置身份认证；Ray 2.52.0 起提供令牌认证，2.61 起默认对每个集群开启（可用 `RAY_AUTH_MODE=disabled` 关闭）[[20]](https://docs.ray.io/en/latest/ray-security/index.html)。2024 年 Oligo 披露的 ShadowRay 在野攻击活动（`CVE-2023-48022`） [[19]](https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild) 中，Oligo 称全球数千台公网暴露的 Ray 服务器已被攻破（已发现数百个被攻破的集群），攻击者经 `8265` 端口的 Jobs API 免密提交任务，在 GPU 节点上装 XMRig 等挖矿程序或反弹 Shell；受害机器上的 OpenAI、Hugging Face、Stripe、Slack 令牌、生产数据库凭据与 SSH 私钥随之暴露。Anyscale 把该 CVE 标为有争议（disputed），理由是 Ray 只应运行在受控网络内。

![Ray 8265 端口默认免密让单点暴露演变为整群沦陷](assets/19-model-supply-weight-security/fig-07.svg)

同类免密隐患也见于配置了空 Token 或裸绑 `0.0.0.0:8888` 的 Jupyter Server [[21]](https://jupyter-server.readthedocs.io/en/latest/operators/security.html) 及明文 GCS（`6379`）。KubeRay 与 Jupyter 平台须落实三层硬隔离：① 回环监听与 OIDC 代理，Ray Head 指定 `--dashboard-host=127.0.0.1`，仅由同 Pod 的 `oauth2-proxy` 验明 OIDC 身份后转发（拦截非管理员 `POST /api/jobs/`），Jupyter 强制 `--ServerApp.ip=127.0.0.1` 与高熵 Token；② 内部通信双向加密，启用 `RAY_USE_TLS=1` 为同一 `RayCluster` 签发专属 mTLS 证书；③ 默认拒绝 `NetworkPolicy`，封锁 `8265`、`10001`、`6379` 与 `8888`，仅允许同集群实例互访及认证网关入站：

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: lock-ray-cluster-controlplane
  namespace: rlhf-training
spec:
  podSelector:
    matchLabels:
      ray.io/cluster: ppo-70b-job
  policyTypes: ["Ingress"]
  ingress:
    # 1. 仅允许同一 RayCluster 内部的 Head 与 Worker 节点之间互访 gRPC/GCS/NCCL 端口
    - from:
        - podSelector:
            matchLabels:
              ray.io/cluster: ppo-70b-job
    # 2. 8265 端口仅向命名空间 auth-system 内已完成 OIDC 鉴权的网关开放
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: auth-system
          podSelector:
            matchLabels:
              app: ray-oidc-gateway
      ports:
        - protocol: TCP
          port: 8265
```

### 4.2 推理侧权重防盗：KMS 远程证明解封 + `mlock` 锁页内存流式解密直灌 GPU 显存

自研核心模型部署到公网推理集群或多云算力池时，若在镜像或宿主机本地 NVMe 留存明文 `.safetensors`，边缘节点一旦失守或退役硬盘未消磁，一条 `cp` 即可拷走整包权重。在线推理权重的标准防盗架构是静态分块信封加密 + 运行时身份/硬件证明解封 + 锁页内存流式解密直传显存（Zero-Plaintext-on-Disk） [[22]](https://docs.nvidia.com/confidential-computing/index.html)：

![KMS 内存流式解密直灌显存实现宿主机 NVMe 零明文](assets/19-model-supply-weight-security/fig-08.svg)

1. **出库分块 `AES-256-GCM` 加密**：导出流水线申请 `256-bit` DEK，将 `.safetensors` 按 `64 MiB` 分块，以块序号派生确定性 `96-bit` Nonce（见 `SEC-01`）执行 `AES-256-GCM` 加密（附 `16 B` GCM 认证标签），对象存储仅存密文 `.safetensors.enc` 与 KEK 包裹的 `EncryptedDEK`。
2. **绑定身份或 GPU TEE 证明换取 DEK**：推理容器提交短时 SPIFFE SVID（见 `SEC-07`）或 CPU/GPU TEE 硬件远程证明报告（见 `SEC-18`）；KMS 核验镜像测量哈希通过后经 TLS 回传 `256-bit` 明文 DEK。
3. **禁 Swap 与 `mlock` 锁页窗口**：宿主机执行 `swapoff -a`，加载器申请 `64 MiB` 滑动缓冲并调用 `mlock()` 钉死物理页防止换出，同时设 `MADV_DONTDUMP` 禁止崩溃 Core Dump 泄露明文。
4. **流式解密与 DMA 直灌显存**：按 `64 MiB` 流式拉取密文块，原地验真解密后经 `pin_memory()` 异步 PCIe DMA（`cudaMemcpyAsync`）直拷目标 GPU HBM 显存，绕过本地磁盘与 Page Cache。
5. **用完即刻擦除（`explicit_bzero`）**：灌入显存后立即将 `256-bit` DEK 与 `64 MiB` 缓冲覆写全 `0` 并 `munlock()`，宿主机 NVMe 全程 `0` 明文残留。下例只擦了 `staging` 与 `dek_bytes`：`aesgcm.decrypt()` 返回的明文 `bytes`、`bytes(dek_bytes)` 的副本，以及 `pin_memory()` 另行复制出的页锁定张量都不在擦除范围内：

```python
"""从加密字节流按 64 MiB 窗口在 mlock 锁页内存中流式解密直传 GPU 显存，宿主机磁盘 0 明文。"""
import ctypes, struct
import torch
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CHUNK_SIZE = 64 * 1024 * 1024   # 64 MiB 明文块窗口
TAG_SIZE = 16                   # 16 B AES-GCM 认证标签
MADV_DONTDUMP = 16              # Linux sys/mman.h: 禁止进入 core dump
libc = ctypes.CDLL("libc.so.6", use_errno=True)

def lock_and_hide_buffer(buf: bytearray) -> ctypes.c_void_p:
    addr = ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))
    ptr = ctypes.c_void_p(addr)
    if libc.mlock(ptr, ctypes.c_size_t(len(buf))) != 0:
        raise OSError(ctypes.get_errno(), "mlock 失败：请检查容器 RLIMIT_MEMLOCK 配额")
    libc.madvise(ptr, ctypes.c_size_t(len(buf)), ctypes.c_int(MADV_DONTDUMP))
    return ptr

def stream_decrypt_to_gpu(enc_stream, dek_bytes: bytearray, nonce_prefix: bytes,
                          total_elems: int, device: str = "cuda:0") -> torch.Tensor:
    aesgcm = AESGCM(bytes(dek_bytes))
    staging = bytearray(CHUNK_SIZE)
    ptr = lock_and_hide_buffer(staging)
    # 在目标 GPU HBM 显存预分配连续 BF16 张量存储
    gpu_tensor = torch.empty(total_elems, dtype=torch.bfloat16, device=device)
    elem_offset, chunk_idx = 0, 0
    try:
        while True:
            ct = enc_stream.read(CHUNK_SIZE + TAG_SIZE)
            if not ct:
                break
            # 4 B 前缀 + 8 B 严格递增块序号 = 96-bit 确定性无碰撞 Nonce
            nonce = nonce_prefix[:4] + struct.pack(">Q", chunk_idx)
            pt = aesgcm.decrypt(nonce, ct, associated_data=struct.pack(">Q", chunk_idx))
            n_bytes = len(pt)
            staging[:n_bytes] = pt
            # 包装为锁页 Host Tensor 并通过异步 DMA 拷入 GPU HBM
            host_view = torch.frombuffer(memoryview(staging)[:n_bytes], dtype=torch.bfloat16)
            pinned = host_view.pin_memory()
            n_elems = n_bytes // 2
            gpu_tensor[elem_offset : elem_offset + n_elems].copy_(pinned, non_blocking=True)
            torch.cuda.current_stream(device).synchronize()
            elem_offset += n_elems
            chunk_idx += 1
    finally:
        # 强制覆写清零 64 MiB 滑动缓冲与 256-bit DEK，随后解除页锁定
        staging[:] = b"\x00" * len(staging)
        dek_bytes[:] = b"\x00" * len(dek_bytes)
        libc.munlock(ptr, ctypes.c_size_t(len(staging)))
    return gpu_tensor
```

> ⚠️ 防自锁注意：在 Kubernetes 中使用 `mlock` + `pin_memory()` 需要容器具备足够的 `RLIMIT_MEMLOCK` 限额（NVIDIA 框架容器文档要求启动时显式加 `--ulimit memlock=-1`，没有说运行时会自动抬高）；同时须按 `SEC-05` 的 KMS 配额算术控制滚动发版并发度，防止上千个推理副本在同一秒重启击穿 KMS `Decrypt` QPS 配额引发冷启动雪崩。

---

## 第 5 章 · 训练语料防投毒、Checkpoint 默克尔完整性与十分钟应急止血

除了推理制品掉包与训练网外泄，攻击者还可能在更上游的预训练/微调语料收集期或分布式长周期训练检查点（Checkpoint）保存期植入隐蔽毒药 [[17]](https://genai.owasp.org/llm-top-10/) [[23]](https://doi.org/10.6028/NIST.AI.600-1)。

### 5.1 网页级语料过期域名抢注投毒与分布式 Checkpoint 默克尔树校验

Carlini 等人在 IEEE S&P 2024 的研究 [[24]](https://doi.org/10.1109/SP54263.2024.00179) 指出：许多公开数据集只分发 URL 索引清单，攻击者买下清单里已过期的域名，让后来的下载者拿到与标注时不同的内容（分视图投毒，Split-View Poisoning），约 `60` 美元就能控制 LAION-400M 或 COYO-700M 的 `0.01%`；另一种是在 Wikipedia 等众包内容定期快照前的时间窗里注入恶意样本（抢跑投毒，Frontrunning Poisoning）。论文引用的既有研究表明，`0.001%–0.01%` 的投毒率已足以让定向误分类、植入后门等某些类型的攻击生效。工程上必须贯彻三道完整性校验 [[23]](https://doi.org/10.6028/NIST.AI.600-1)：

1. **语料内容寻址固化**：严禁训练期按 URL 动态抓取外部网页；语料入库须固化为不可变 Parquet / WebDataset 分片，按分片 `SHA-256` 拼装全局 Merkle Tree Root 写入只读训练配置。
2. **分布式 Checkpoint 默克尔根对拍**：`TP × PP × DP` 并行训练保存检查点时，各 Worker 将加密 `.safetensors` 分片 `SHA-256` 汇总至 Rank `0` 签名写入独立只读 WORM 存储；断点续训（Resume）前先复算默克尔根比对，单分片被篡改即刻熔断报警。
3. **外发副本密码学指纹**：向外部交付的模型变体注入不影响评测精度（Perplexity 波动 `< 0.01`）的子空间水印或私有触发响应对，一旦黑市出现泄露副本可快速定界泄密通道。

### 5.2 模型供应链与权重安全事件十分钟分级止血决策树

当运行时 eBPF 探针捕获模型加载进程异常调用 `execve`、Checkpoint 续训报默克尔根失配、或边界网关触发 `WEIGHT_DLP_5GIB_CUTOFF` 告警时，值班 SRE 须在 `10 min` 内按以下决策树完成定界与止血：

![训练投毒、恶意模型RCE与权重外泄十分钟止血树](assets/19-model-supply-weight-security/fig-09.svg)

- **分支一：加载外部模型触发恶意 Pickle 或解析器溢出 RCE**：① 立即在节点网络层隔离失陷容器/开发机，保留内存快照供取证，严禁直接重启抹除攻击痕迹；② 秒级吊销该容器挂载的 Bound SA 短令牌、云临时凭据及曾出现在环境变量中的模型中心 API Token；③ 全局下架问题模型制品，清查所有引用方并在无网沙箱内强制重转为 `safetensors` 加签 `model.sig`。
- **分支二：训练语料或分布式 Checkpoint 默克尔哈希失配（投毒告警）**：① 立即挂起当前训练作业，冻结失配 `step` 之后产出的全部衍生检查点与评测导出单，严禁带毒权重流入线上灰度池；② 利用对象存储版本历史与访问审计定位发起覆盖写入的异常主体；③ 回滚至最近一个通过 Rekor / WORM 默克尔根验签的干净 Checkpoint，剔除受污染语料分片后重跑对应轮次。
- **分支三：摆渡口单流超 `5 GiB` 熔断或发现 Ray `8265` 免密端口暴露**：① 立即切断涉事子网全部出向连接，并在 KMS 控制台对涉事模型的 KEK/DEK 执行紧急禁用（`DisableKey`），使任何已流出的 `.safetensors.enc` 密文分片永久沦为不可解密的废数据；② 若属 Ray `8265` 或 Jupyter 免密沦陷，绝不可仅杀掉恶意挖矿进程了事——必须销毁重建整批 Worker 节点池、全量轮换集群内曾挂载的全部机密凭据，并对后续出库权重嵌入独立溯源指纹。

---

## 第 6 章 · Runbook：AI 模型供应链防毒与核心权重防泄漏加固清单

- [ ] **存量 Pickle 格式清零门禁**：扫描全量线上模型存储桶与镜像层，确认 `.pt`、`.pth`、`.bin`、`.pkl`、`.joblib` 生产挂载数为 `0`，`100%` 切换至 `.safetensors` 格式。
- [ ] **反序列化与远程代码静态拦截**：CI 代码门禁执行 `rg` 扫描，确认业务推理与评测仓库中 `weights_only=False`、`allow_pickle=True` 与未锁 `40` 位 Commit SHA 的 `trust_remote_code=True` 出现次数为 `0`（PyTorch 版本 `>= 2.6`）。
- [ ] **`safetensors` 头部不变量预检**：模型入库网关强制校验首部 `8 B` 长度 $`0 < N \le 100\text{ MB}`$、张量区间有序无重叠且 `8 + N + max_end` 精确等于文件字节长，异常制品 `100%` 拒收。
- [ ] **原生 C++ 解析器沙箱降权**：针对确需运行 `GGUF` / `ONNX` 的推理容器，确认 `llama.cpp` / `llama-cpp-python` / `onnxruntime` 已升级修复 `CVE-2024-21802`、`CVE-2024-34359` 等解析与模板注入漏洞，且进程运行于非 `root`、`no_new_privs`、`readOnlyRootFilesystem: true` 与 `RuntimeDefault` Seccomp 沙箱内。
- [ ] **模型中心令牌细粒度只读化**：审计 CI 与集群凭据，清零组织级通配 `write` Token；推理拉取侧 `100%` 使用绑定单一仓库的细粒度只读（Read-Only）凭据或私有镜像站。
- [ ] **OpenSSF `model-signing` 准入强验签**：确认受控训练导出流水线使用 `600 s` Fulcio 短期证书生成 `model.sig` 并锚定 Rekor 透明日志；推理 Pod `initContainer` 开启离线或在线强验签，无签名或签名失配启动阻断率 `100%`。
- [ ] **训练专网零公网出口与禁公网 DNS 核查**：在训练 GPU 节点实测路由表无 `0.0.0.0/0` 公网出口，探测外部公网 IP 与递归解析外部随机域名 `100%` 超时或返回 `NXDOMAIN`；SSH 跳板机确认 `AllowTcpForwarding no`。
- [ ] **审批摆渡出口 `10 Mbps` 限速与 `5 GiB` 熔断演练**：用 `python3 tools/arith.py weight_exfil` 核算集群最大模型拖库窗口（`70B` 达 `31.11 h`），实测摆渡口 `tc` 限速稳定压在 `<= 10 Mbps`，模拟外传满 `5 GiB`（约 `71.6 min`，仅占 `70B` 模型的 `3.83%`）时 `nftables`/DLP 自动断流并触发 P1 告警。
- [ ] **Ray `8265` 与 Jupyter 编排端口封锁巡检**：每日扫描训练与开发网段，确认裸露无鉴权的 `8265`、`10001`、`6379`、`8888` 端口数为 `0`；KubeRay 命名空间 `100%` 生效默认拒绝 `NetworkPolicy` 并启用 `RAY_USE_TLS=1` 与前置 OIDC 网关。
- [ ] **推理宿主机 Swap 关闭与 NVMe 零明文抽检**：确认全量推理 GPU 节点 `swapon --show` 输出为空，巡检 `/tmp`、`/var/lib/containerd` 与本地 NVMe 挂载盘确认 `.safetensors` 明文权重残留文件数为 `0`。
- [ ] **KMS 流式解密锁页与内存擦除验证**：核验加密模型加载器同时启用 `mlock`、`MADV_DONTDUMP` 与加载完成后的 DEK / `64 MiB` 缓冲全 `0` 覆写，且借助 `python3 tools/arith.py kms_envelope` 校验集群滚动重启峰值 `< 10%` KMS 配额。
- [ ] **语料与分布式 Checkpoint 默克尔根对拍**：确认预训练语料 `100%` 采用内容寻址不可变分片，每次保存与恢复分布式 Checkpoint 均与独立 WORM 存储中的签名默克尔树根自动核验，失配即刻熔断作业。

---

## 延伸阅读

- 关于 `AES-256-GCM` 确定性 `96-bit` Nonce 构造与碰撞红线，回看 [`SEC-01｜工程密码学底座`](./01-crypto-primitives-pitfalls.md)；KMS/HSM 密钥分层、DEK/KEK 信封加密与冷启动限流防自锁算术，详见 [`SEC-05｜硬件安全模块与信封加密`](./05-kms-hsm-envelope.md)。
- 推理加载器向 KMS 证明自身身份所依赖的 SPIFFE SVID 短周期工作负载证书，见 [`SEC-07｜零信任网络与工作负载身份`](./07-spiffe-zero-trust.md)；将模型解析器关进 Seccomp-BPF 沙箱并用 LSM-BPF 在内核层实时拦截异常 `execve` 子进程，参阅 [`SEC-11｜强制访问控制与系统调用过滤`](./11-lsm-selinux-seccomp.md) 与 [`SEC-12｜eBPF 运行时入侵检测与阻断`](./12-ebpf-runtime-detection.md)。
- 训练专网跳板机 SSH CA 短期证书、禁端口转发与 WORM 不可篡改审计见 [`SEC-13｜生产运维访问与不可篡改审计`](./13-bastion-ssh-audit.md)；Sigstore Fulcio/Rekor 无密钥签名与 SLSA 构建溯源底座见 [`SEC-16｜软件供应链安全`](./16-supply-chain-slsa-sigstore.md)。
- 在多云或不可信宿主机上保护显存内运行态权重的 CPU/GPU 可信执行环境（TDX / SEV-SNP / NVIDIA H100 TEE）远程证明与 bounce buffer 带宽代价，回看上一篇 [`SEC-18｜机密计算与可信执行环境`](./18-confidential-computing-gpu.md)；模型安全跑起来之后，如何防御在线推理期的间接提示词注入、约束 Agent 工具最小权限并用微虚机白名单拦截数据外带，紧接下一篇 [`SEC-20｜AI 推理网关与 Agent 执行护栏`](./20-agent-sandbox-llm-guardrails.md)。

## 参考文献

[1] Python Software Foundation. *The Python Standard Library: pickle — Python object serialization & pickletools opcode specification* (2024) [https://docs.python.org/3/library/pickle.html](https://docs.python.org/3/library/pickle.html)
[2] Trail of Bits. *Never a dill moment: Exploiting machine learning pickle files & Fickling decompiler* (2021) [https://blog.trailofbits.com/2021/03/15/never-a-dill-moment-exploiting-machine-learning-pickle-files/](https://blog.trailofbits.com/2021/03/15/never-a-dill-moment-exploiting-machine-learning-pickle-files/)
[3] PyTorch Core Team. *PyTorch Serialization Semantics & torch.load(weights_only=True) Default Migration in PyTorch 2.6* (2025) [https://docs.pytorch.org/docs/stable/notes/serialization.html](https://docs.pytorch.org/docs/stable/notes/serialization.html)
[4] Karlo Zanki (ReversingLabs). *Malicious ML models discovered on Hugging Face platform* (2025-02-06) [https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face)
[5] CERT/CC. *VU#253266: Keras 2 Lambda Layers Allow Arbitrary Code Injection in TensorFlow Models* (2024-04-16) [https://kb.cert.org/vuls/id/253266](https://kb.cert.org/vuls/id/253266)
[6] JFrog Security Research. *Data Scientists Targeted by Malicious Hugging Face ML Models with Silent Backdoor* (2024) [https://jfrog.com/blog/data-scientists-targeted-by-malicious-hugging-face-ml-models-with-silent-backdoor/](https://jfrog.com/blog/data-scientists-targeted-by-malicious-hugging-face-ml-models-with-silent-backdoor/)
[7] NIST National Vulnerability Database (NVD). *CVE-2024-21802 Detail: heap-based buffer overflow in the GGUF library info->ne functionality of llama.cpp* (2024) [https://nvd.nist.gov/vuln/detail/cve-2024-21802](https://nvd.nist.gov/vuln/detail/cve-2024-21802)
[8] GGML Community. *GGUF File Format Specification v3* (2024) [https://github.com/ggml-org/ggml/blob/master/docs/gguf.md](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md)
[9] Hugging Face Documentation. *Transformers: Loading models (custom models, trust_remote_code and revision)* [https://huggingface.co/docs/transformers/models](https://huggingface.co/docs/transformers/models)
[10] Lasso Security. *+1500 HuggingFace API Tokens were exposed, leaving millions of Meta-Llama, Bloom, and Pythia users vulnerable* (2023-12-04) [https://www.lasso.security/blog/1500-huggingface-api-tokens-were-exposed-leaving-millions-of-meta-llama-bloom-and-pythia-users-for-supply-chain-attacks](https://www.lasso.security/blog/1500-huggingface-api-tokens-were-exposed-leaving-millions-of-meta-llama-bloom-and-pythia-users-for-supply-chain-attacks)
[11] Hugging Face Documentation. *Safetensors: Simple, Safe Way to Store and Distribute Tensors (Format & Bounds Verification)* (2024) [https://huggingface.co/docs/safetensors/index](https://huggingface.co/docs/safetensors/index)
[12] Hugging Face Security. *Safetensors External Security Audit Report (with Trail of Bits & Hugging Face)* (2023) [https://huggingface.co/blog/safetensors-security-audit](https://huggingface.co/blog/safetensors-security-audit)
[13] OpenSSF AI/ML Working Group & Sigstore. *Model Transparency (`model-signing` v1.0): Keyless Signing and Merkle Hashing for ML Artifacts* (2025) [https://github.com/sigstore/model-transparency](https://github.com/sigstore/model-transparency)
[14] Sigstore Project. *Sigstore Architecture Overview: Fulcio Code-Signing CA & Rekor Transparency Log* (2024) [https://docs.sigstore.dev/about/overview/](https://docs.sigstore.dev/about/overview/)
[15] Nevo, S. et al. (RAND Corporation). *Securing AI Model Weights: Preventing Theft and Misuse of Frontier Models (RRA2849-1)* (2024) [https://www.rand.org/pubs/research_reports/RRA2849-1.html](https://www.rand.org/pubs/research_reports/RRA2849-1.html)
[16] CISA, NSA, FBI & International Partners. *Deploying AI Systems Securely: Best Practices for Deploying Secure and Resilient AI Systems* (2024) [https://www.cisa.gov/news-events/alerts/2024/04/15/joint-guidance-deploying-ai-systems-securely](https://www.cisa.gov/news-events/alerts/2024/04/15/joint-guidance-deploying-ai-systems-securely)
[17] OWASP Foundation. *OWASP Top 10 for Large Language Model Applications v2025 (LLM03: Supply Chain & LLM04: Data and Model Poisoning)* (2025) [https://genai.owasp.org/llm-top-10/](https://genai.owasp.org/llm-top-10/)
[18] MITRE Corporation. *MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems) Matrix* (2024) [https://atlas.mitre.org/](https://atlas.mitre.org/)
[19] Oligo Security Research. *ShadowRay (CVE-2023-48022): The First Known Attack Campaign Targeting AI Workloads in the Wild* (2024) [https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild](https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild)
[20] Anyscale / Ray Project. *Ray Security Best Practices, TLS Authentication, and KubeRay Network Isolation* (2024) [https://docs.ray.io/en/latest/ray-security/index.html](https://docs.ray.io/en/latest/ray-security/index.html)
[21] Project Jupyter. *Security in the Jupyter Notebook Server: Token Authentication, Origin Checks, and Localhost Binding* (2024) [https://jupyter-server.readthedocs.io/en/latest/operators/security.html](https://jupyter-server.readthedocs.io/en/latest/operators/security.html)
[22] NVIDIA Corporation. *Confidential AI & Protected Model Weights Delivery on NVIDIA Tensor Core GPUs* (2024) [https://docs.nvidia.com/confidential-computing/index.html](https://docs.nvidia.com/confidential-computing/index.html)
[23] NIST. *Artificial Intelligence Risk Management Framework: Generative AI Profile (NIST AI 600-1)* (2024) [https://doi.org/10.6028/NIST.AI.600-1](https://doi.org/10.6028/NIST.AI.600-1)
[24] Carlini, N. et al. *Poisoning Web-Scale Training Datasets is Practical* (2024 IEEE Symposium on Security and Privacy) [https://doi.org/10.1109/SP54263.2024.00179](https://doi.org/10.1109/SP54263.2024.00179)

---

上一篇：[SEC-18｜AI 安全与韧性｜机密计算与可信执行环境：Intel TDX / AMD SEV-SNP 内存加密、远程证明与 NVIDIA GPU TEE 性能边界](./18-confidential-computing-gpu.md) · [目录](./README.md) · 下一篇：[SEC-20｜AI 安全与韧性｜AI 推理网关与 Agent 执行护栏：间接提示词注入、工具最小权限、微虚机出口白名单与多租户防刷爆](./20-agent-sandbox-llm-guardrails.md)
