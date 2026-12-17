#!/usr/bin/env python3
"""SEC-11 calculation models: SELinux MCS combinations, seLinuxMount vs recursive relabeling, AVC/Seccomp CPU, and syscall reduction.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/11-lsm-selinux-seccomp.md.
"""
from __future__ import annotations

import argparse
import json
import math
import sys


def model1_selinux_mcs_combinations(
    categories: int = 1024,
    choose_k: int = 2,
    pods_per_node: int = 250,
) -> dict[str, float | int]:
    """核算 SELinux MCS 双范畴互斥组合数 C(1024, 2) = 523,776 与随机抽取下的碰撞概率对照。"""
    total_pairs = math.comb(categories, choose_k)
    # 若不记录已分配集而纯随机抽选 250 个 Pod，生日碰撞概率参考值
    lam = (pods_per_node * (pods_per_node - 1)) / (2.0 * total_pairs)
    random_coll_prob = -math.expm1(-lam)
    return {
        "mcs_categories": categories,
        "categories_per_container": choose_k,
        "unique_mcs_pairs": total_pairs,
        "pods_per_node": pods_per_node,
        "naive_random_collision_pct": round(random_coll_prob * 100.0, 2),
    }


def model2_selinux_relabel_vs_mount_option(
    num_files: int = 1_000_000,
    cloud_xattr_iops: float = 1_000_000.0 / 600.0,
    nvme_xattr_iops: float = 1_000_000.0 / 85.0,
    mount_context_s: float = 0.15,
    kubelet_runtime_timeout_s: float = 120.0,
) -> list[dict[str, float | int | str | bool]]:
    """核算 1,000,000 小文件持久卷在云盘递归打标、NVMe 递归打标与 seLinuxMount 挂载直赋标签下的耗时。"""
    cloud_s = num_files / cloud_xattr_iops
    nvme_s = num_files / nvme_xattr_iops
    modes = [
        ("网络云盘递归 relabel (:Z) @ 1,667 files/s", num_files, cloud_s),
        ("本地 NVMe 递归 lsetxattr @ 11,765 files/s", num_files, nvme_s),
        ("KEP-1710 seLinuxMount（mount -o context=...）", 0, mount_context_s),
    ]
    rows: list[dict[str, float | int | str | bool]] = []
    for label, xattr_writes, dur_s in modes:
        rows.append(
            {
                "mode": label,
                "lsetxattr_writes": xattr_writes,
                "mount_duration_s": round(dur_s, 2),
                "speedup_vs_cloud_relabel_x": round(cloud_s / dur_s, 1),
                "exceeds_120s_kubelet_timeout": dur_s > kubelet_runtime_timeout_s,
            }
        )
    return rows


def model3_lsm_avc_and_seccomp_cpu_budget(
    events_per_sec: float = 2_000_000.0,
    node_cores: int = 64,
) -> list[dict[str, float | str]]:
    """对比 64 核节点 2,000,000 events/s 下 Seccomp-BPF (20 ns)、SELinux AVC (50 ns) 与动态 eBPF (350 ns) 算力开销。"""
    layers = [
        ("Seccomp-BPF JIT 过滤器（20 ns）", 20.0),
        ("SELinux AVC 缓存命中（50 ns）", 50.0),
        ("动态 eBPF / LSM-BPF 探针（350 ns）", 350.0),
    ]
    rows: list[dict[str, float | str]] = []
    for label, hook_ns in layers:
        cores = (events_per_sec * hook_ns) / 1e9
        pct = (cores / float(node_cores)) * 100.0
        rows.append(
            {
                "layer": label,
                "hook_ns": hook_ns,
                "cores_used": round(cores, 2),
                "node_cpu_pct": round(pct, 2),
            }
        )
    return rows


def model4_seccomp_syscall_surface_and_landlock() -> dict[str, object]:
    """核算系统调用暴露面从 350+ 收敛至 RuntimeDefault 与 SPO 65 个调用的降幅，以及 ENOSYS/Landlock 边界参数。"""
    total_syscalls = 350
    runtime_default_blocked = 44
    runtime_default_allowed = total_syscalls - runtime_default_blocked
    spo_minimal = 65
    return {
        "x86_64_baseline_syscalls": total_syscalls,
        "runtime_default_blocked": runtime_default_blocked,
        "runtime_default_allowed": runtime_default_allowed,
        "spo_recorded_minimal": spo_minimal,
        "spo_reduction_vs_baseline_pct": round((1.0 - spo_minimal / float(total_syscalls)) * 100.0, 1),
        "unknown_syscall_safe_errno": 38,   # ENOSYS (-38) triggers glibc 2.34 clone3 (435) -> clone (56) fallback
        "explicit_deny_errno": 1,           # EPERM (-1)
        "landlock_max_nested_layers": 16,
        "landlock_tcp_abi_version": 4,      # Linux 6.7+
    }


def run_all() -> dict[str, object]:
    return {
        "model1_selinux_mcs_combinations": model1_selinux_mcs_combinations(),
        "model2_selinux_relabel_vs_mount_option": model2_selinux_relabel_vs_mount_option(),
        "model3_lsm_avc_and_seccomp_cpu_budget": model3_lsm_avc_and_seccomp_cpu_budget(),
        "model4_seccomp_syscall_surface_and_landlock": model4_seccomp_syscall_surface_and_landlock(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_selinux_mcs_combinations"]
    assert m1["unique_mcs_pairs"] == 523_776

    m2 = res["model2_selinux_relabel_vs_mount_option"]
    assert m2[0]["mount_duration_s"] == 600.0 and m2[0]["exceeds_120s_kubelet_timeout"] is True
    assert m2[1]["mount_duration_s"] == 85.0 and m2[1]["exceeds_120s_kubelet_timeout"] is False
    assert m2[2]["mount_duration_s"] == 0.15 and m2[2]["speedup_vs_cloud_relabel_x"] == 4000.0

    m3 = res["model3_lsm_avc_and_seccomp_cpu_budget"]
    assert m3[0]["cores_used"] == 0.04 and m3[0]["node_cpu_pct"] == 0.06
    assert m3[1]["cores_used"] == 0.10 and m3[1]["node_cpu_pct"] == 0.16
    assert m3[2]["cores_used"] == 0.70 and m3[2]["node_cpu_pct"] == 1.09

    m4 = res["model4_seccomp_syscall_surface_and_landlock"]
    assert m4["spo_reduction_vs_baseline_pct"] == 81.4
    assert m4["unknown_syscall_safe_errno"] == 38
    assert m4["landlock_max_nested_layers"] == 16

    print("SELFTEST PASS: all 4 SEC-11 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-11 calculation models")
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
