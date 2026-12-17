#!/usr/bin/env python3
"""SEC-12 calculation models: eBPF hook CPU budgets, Axelsson Bayes base-rate PPV, async SIGKILL escape window, and RingBuf sizing.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/12-ebpf-runtime-detection.md.
"""
from __future__ import annotations

import argparse
import json
import sys


def model1_ebpf_hook_cpu_budget_tiers(
    hook_ns: float = 350.0,
    node_cores: int = 64,
    budget_pct: float = 2.0,
) -> dict[str, object]:
    """核算 64 核节点在 350 ns/次下的四档系统调用挂载 CPU 占比与 2.00% 红线事件上限。"""
    cap_2pct = (budget_pct / 100.0) * node_cores * 1e9 / hook_ns
    tiers = [
        ("档位 1：全量挂数据面 read/write（33,000,000/s）", 33_000_000.0),
        ("档位 2：全量挂 openat/newfstatat（12,000,000/s）", 12_000_000.0),
        ("档位 3：控制面钩子无预过滤（2,000,000/s）", 2_000_000.0),
        ("档位 4：LSM 钩子 + BPF Map 预过滤（180,000/s）", 180_000.0),
    ]
    rows: list[dict[str, float | str | bool]] = []
    for label, ev_s in tiers:
        cores = (ev_s * hook_ns) / 1e9
        pct = (cores / float(node_cores)) * 100.0
        rows.append(
            {
                "tier": label,
                "events_per_sec": ev_s,
                "cores_used": round(cores, 2),
                "node_cpu_pct": round(pct, 2),
                "within_2pct_budget": pct <= budget_pct,
            }
        )
    return {
        "max_events_at_2pct_budget": round(cap_2pct),
        "tiers": rows,
    }


def model2_bayes_base_rate_ppv_ladder(
    events_per_day: float = 1e8,
    base_rate: float = 1e-6,
) -> dict[str, object]:
    """复算 Axelsson 贝叶斯基率谬误五档 FPR 曲线与三维正交特征合取后的综合误报率。"""
    scenarios = [
        ("场景 A：99.9% 对称规则（FPR=1e-3）", 0.999, 1e-3),
        ("场景 B：常规调优规则（FPR=1e-4）", 0.99, 1e-4),
        ("场景 C：叠加命名空间排除（FPR=1e-5）", 0.99, 1e-5),
        ("场景 D：叠加进程祖先树约束（FPR=1e-6）", 0.99, 1e-6),
        ("场景 E：祖先树 + 镜像签名 + 非私网 CIDR（FPR=1e-7）", 0.99, 1e-7),
    ]
    rows: list[dict[str, float | str | bool]] = []
    for label, tpr, fpr in scenarios:
        tp = events_per_day * base_rate * tpr
        fp = events_per_day * (1.0 - base_rate) * fpr
        ppv = tp / (tp + fp)
        rows.append(
            {
                "scenario": label,
                "tpr": tpr,
                "fpr": fpr,
                "tp_per_day": round(tp, 1),
                "fp_per_day": round(fp, 1),
                "ppv_pct": round(ppv * 100.0, 2),
                "pager_ready_ge_49_75pct": (ppv * 100.0) >= 49.75,
                "auto_block_ready_ge_90pct": (ppv * 100.0) >= 90.0,
            }
        )
    # 正交三信号独立合取：派生 Shell (1e-3) * 读 SA Token (1e-2) * 外连非私网 (1e-2) = 1e-7
    joint_fpr = 1e-3 * 1e-2 * 1e-2
    return {
        "scenarios": rows,
        "orthogonal_conjunction_fpr": joint_fpr,
    }


def model3_async_sigkill_escape_window(
    cpu_ghz: float = 3.0,
    async_latency_ms: float = 5.0,
    cron_escape_us: float = 50.0,
    cred_exfil_us: float = 300.0,
    inline_lsm_ns: float = 350.0,
) -> dict[str, float | int]:
    """对比用户态异步 SIGKILL（5 ms）与内核 LSM-BPF 同步内联拦截（350 ns）在 3.0 GHz 核上的时钟周期逃逸窗。"""
    async_us = async_latency_ms * 1000.0
    async_cycles = int(async_latency_ms * 1e-3 * cpu_ghz * 1e9)
    inline_cycles = int(inline_lsm_ns * 1e-9 * cpu_ghz * 1e9)
    return {
        "async_latency_ms": async_latency_ms,
        "async_cpu_cycles": async_cycles,
        "cron_escape_window_margin_x": round(async_us / cron_escape_us, 1),
        "cred_exfil_window_margin_x": round(async_us / cred_exfil_us, 1),
        "inline_lsm_cycles": inline_cycles,
        "inline_escaped_instructions": 0,
    }


def model4_ringbuf_burst_capacity(
    ringbuf_mib: int = 64,
    event_bytes: int = 256,
    filtered_ev_s: float = 180_000.0,
    unfiltered_rw_ev_s: float = 33_000_000.0,
) -> dict[str, float | int]:
    """核算 64 MiB 共享 BPF RingBuf 在过滤后（180k/s）与未过滤（33M/s）事件流下的消费停顿吸收时长及校验器硬界。"""
    buf_bytes = ringbuf_mib * 1024 * 1024
    filtered_bw_mb_s = (filtered_ev_s * event_bytes) / 1e6
    unfiltered_bw_mb_s = (unfiltered_rw_ev_s * event_bytes) / 1e6
    filtered_absorb_s = buf_bytes / (filtered_ev_s * event_bytes)
    unfiltered_absorb_ms = (buf_bytes / (unfiltered_rw_ev_s * event_bytes)) * 1000.0
    return {
        "ringbuf_mib": ringbuf_mib,
        "filtered_stream_mb_s": round(filtered_bw_mb_s, 2),
        "filtered_stall_absorb_s": round(filtered_absorb_s, 2),
        "unfiltered_stream_mb_s": round(unfiltered_bw_mb_s, 1),
        "unfiltered_stall_absorb_ms": round(unfiltered_absorb_ms, 2),
        "verifier_max_insns": 1_000_000,
        "verifier_max_stack_bytes": 512,
        "verifier_max_tail_calls": 33,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_ebpf_hook_cpu_budget_tiers": model1_ebpf_hook_cpu_budget_tiers(),
        "model2_bayes_base_rate_ppv_ladder": model2_bayes_base_rate_ppv_ladder(),
        "model3_async_sigkill_escape_window": model3_async_sigkill_escape_window(),
        "model4_ringbuf_burst_capacity": model4_ringbuf_burst_capacity(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_ebpf_hook_cpu_budget_tiers"]
    assert m1["max_events_at_2pct_budget"] == 3_657_143
    tiers = m1["tiers"]
    assert tiers[0]["cores_used"] == 11.55 and tiers[0]["node_cpu_pct"] == 18.05 and tiers[0]["within_2pct_budget"] is False
    assert tiers[1]["cores_used"] == 4.20 and tiers[1]["node_cpu_pct"] == 6.56 and tiers[1]["within_2pct_budget"] is False
    assert tiers[2]["cores_used"] == 0.70 and tiers[2]["node_cpu_pct"] == 1.09 and tiers[2]["within_2pct_budget"] is True
    assert tiers[3]["cores_used"] == 0.06 and tiers[3]["node_cpu_pct"] == 0.10 and tiers[3]["within_2pct_budget"] is True

    m2 = res["model2_bayes_base_rate_ppv_ladder"]
    sc = m2["scenarios"]
    assert sc[0]["ppv_pct"] == 0.10 and sc[0]["fp_per_day"] == 99_999.9
    assert sc[1]["ppv_pct"] == 0.98 and sc[1]["fp_per_day"] == 10_000.0
    assert sc[2]["ppv_pct"] == 9.01 and sc[2]["fp_per_day"] == 1_000.0
    assert sc[3]["ppv_pct"] == 49.75 and sc[3]["fp_per_day"] == 100.0
    assert sc[4]["ppv_pct"] == 90.83 and sc[4]["fp_per_day"] == 10.0
    assert abs(m2["orthogonal_conjunction_fpr"] - 1e-7) < 1e-12

    m3 = res["model3_async_sigkill_escape_window"]
    assert m3["async_cpu_cycles"] == 15_000_000
    assert m3["cron_escape_window_margin_x"] == 100.0
    assert m3["inline_escaped_instructions"] == 0

    m4 = res["model4_ringbuf_burst_capacity"]
    assert m4["filtered_stall_absorb_s"] == 1.46
    assert m4["verifier_max_insns"] == 1_000_000

    print("SELFTEST PASS: all 4 SEC-12 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-12 calculation models")
    parser.add_argument("--selftest", action="store_true", help="Run built-in assertions")
    parser.add_argument("--json", action="store_true", help="Print JSON results")
    args = parser.parse_args()
    if args.selftest:
        selftest()
        return 0
    out = run_all()
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        for k, v in out.items():
            print(f"=== {k} ===")
            print(" ", v)
    return 0


if __name__ == "__main__":
    sys.exit(main())
