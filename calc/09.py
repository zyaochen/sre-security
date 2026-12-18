#!/usr/bin/env python3
"""SEC-09 calculation models: Vault dynamic lease storms, Shannon entropy scanning, Raft quorum & sidecar memory, and 15-min rotation.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/09-secrets-vault-ha.md.
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import sys


def model1_vault_dynamic_lease_storm(
    renew_frac: float = 2.0 / 3.0,
    safe_raft_qps: float = 300.0,
) -> list[dict[str, float | int | str | bool]]:
    """核算四档动态数据库凭据架构的活跃租约数、Vault 续期 QPS 与 PostgreSQL ROLE DDL 速率。"""
    scenarios = [
        ("场景 1：10,000 无池化 Pod × 10 租约（TTL 60 s, max 300 s）", 10_000, 10, 60.0, 300.0),
        ("场景 2：10,000 池化 Pod × 2 租约（TTL 60 s, max 300 s）", 10_000, 2, 60.0, 300.0),
        ("场景 3：6,000 池化 Pod × 2 租约（TTL 900 s, max 3600 s）", 6_000, 2, 900.0, 3600.0),
        ("场景 4：60 PgBouncer 代理 × 2 租约（TTL 3600 s, max 86400 s）", 60, 2, 3600.0, 86400.0),
    ]
    base_qps = (10_000 * 10) / (60.0 * renew_frac)  # 2500.0
    rows: list[dict[str, float | int | str | bool]] = []
    for label, pods, k, ttl_s, max_ttl_s in scenarios:
        active = pods * k
        renew_qps = active / (ttl_s * renew_frac)
        ddl_per_s = (2.0 * active) / max_ttl_s
        rows.append(
            {
                "scenario": label,
                "active_leases": active,
                "renew_qps": round(renew_qps, 2),
                "db_role_ddl_per_s": round(ddl_per_s, 4),
                "reduction_vs_antipattern_x": round(base_qps / renew_qps, 1),
                "exceeds_300qps_raft_budget": renew_qps > safe_raft_qps,
            }
        )
    return rows


def model2_shannon_entropy_secret_scanner() -> list[dict[str, float | int | str | bool]]:
    """计算常规变量名与 44 字符 Base64 32 B 随机密钥的经验香农熵（bit/char）及理论上限。"""
    samples = [
        ("常规配置变量名（低熵）", "order_service_timeout_seconds"),
        ("常规环境变量名（低熵）", "PROD_DATABASE_POOL_MAX_SIZE"),
        ("44 字符 Base64 编码 32 B 高熵密钥", "wJalrXUtnFEMI/K7MDENG+bPxRfiCY9z4q2L8vH0aS1="),
    ]
    rows: list[dict[str, float | int | str | bool]] = []
    for label, s in samples:
        counts = collections.Counter(s)
        n = len(s)
        h = -sum((c / n) * math.log2(c / n) for c in counts.values())
        max_h = math.log2(n)
        rows.append(
            {
                "sample_type": label,
                "length": n,
                "unique_chars": len(counts),
                "shannon_entropy_bits_per_char": round(h, 2),
                "empirical_upper_bound": round(max_h, 2),
                "flagged_high_entropy_gt_4_5": h > 4.5,
            }
        )
    return rows


def model3_raft_quorum_and_sidecar_memory(
    pods: int = 10_000,
    sidecar_mib_low: float = 64.0,
    sidecar_mib_high: float = 128.0,
) -> dict[str, object]:
    """核算 Vault Raft 3/5/7 节点多数派容错能力与万级 Pod Vault Agent Sidecar 内存开销。"""
    raft_tiers = []
    for n in (3, 5, 7):
        q = (n // 2) + 1
        faults = n - q
        raft_tiers.append(
            {
                "nodes": n,
                "quorum": q,
                "max_fault_tolerance": faults,
                "survives_1_maint_plus_1_fault": faults >= 2,
            }
        )
    mem_low_gib = (pods * sidecar_mib_low) / 1024.0
    mem_high_gib = (pods * sidecar_mib_high) / 1024.0
    return {
        "raft_quorum_tiers": raft_tiers,
        "sidecar_memory_tax_10k_pods": {
            "pods": pods,
            "low_gib_at_64mib": round(mem_low_gib, 1),
            "high_gib_at_128mib": round(mem_high_gib, 1),
            "eso_controller_replicas": "2–3",
        },
    }


def model4_dual_slot_15min_rotation_timeline() -> dict[str, object]:
    """核算泄露密钥双槽位（Active + Next）15 分钟零断流应急轮换的四阶段时间窗。"""
    phases = [
        ("阶段 1：写入槽位 B 并切换签发主用（保留槽位 A 验签）", 0, 2),
        ("阶段 2：force-sync 强刷 Secret、热重载与长连接排空", 2, 10),
        ("阶段 3：2 min 零调用确认窗（审计/pg_stat_activity 归零）", 10, 12),
        ("阶段 4：硬吊销槽位 A、强杀残留会话并导出取证日志", 12, 15),
    ]
    rows = [
        {
            "phase": name,
            "start_min": s,
            "end_min": e,
            "duration_min": e - s,
        }
        for name, s, e in phases
    ]
    return {
        "phases": rows,
        "total_rotation_min": sum(r["duration_min"] for r in rows),
        "zero_call_confirm_min": 2,
        "expected_business_error_pct": 0.0,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_vault_dynamic_lease_storm": model1_vault_dynamic_lease_storm(),
        "model2_shannon_entropy_secret_scanner": model2_shannon_entropy_secret_scanner(),
        "model3_raft_quorum_and_sidecar_memory": model3_raft_quorum_and_sidecar_memory(),
        "model4_dual_slot_15min_rotation_timeline": model4_dual_slot_15min_rotation_timeline(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_vault_dynamic_lease_storm"]
    assert m1[0]["active_leases"] == 100_000 and m1[0]["renew_qps"] == 2500.0 and round(m1[0]["db_role_ddl_per_s"], 2) == 666.67
    assert m1[1]["active_leases"] == 20_000 and m1[1]["renew_qps"] == 500.0 and round(m1[1]["db_role_ddl_per_s"], 2) == 133.33
    assert m1[2]["active_leases"] == 12_000 and m1[2]["renew_qps"] == 20.0 and round(m1[2]["db_role_ddl_per_s"], 2) == 6.67
    assert m1[3]["active_leases"] == 120 and m1[3]["renew_qps"] == 0.05 and m1[3]["reduction_vs_antipattern_x"] == 50000.0

    m2 = res["model2_shannon_entropy_secret_scanner"]
    assert m2[0]["flagged_high_entropy_gt_4_5"] is False
    assert m2[2]["length"] == 44 and m2[2]["empirical_upper_bound"] == 5.46
    assert 4.6 <= m2[2]["shannon_entropy_bits_per_char"] <= 5.46

    m3 = res["model3_raft_quorum_and_sidecar_memory"]
    assert m3["raft_quorum_tiers"][0]["survives_1_maint_plus_1_fault"] is False
    assert m3["raft_quorum_tiers"][1]["quorum"] == 3 and m3["raft_quorum_tiers"][1]["survives_1_maint_plus_1_fault"] is True
    assert m3["sidecar_memory_tax_10k_pods"]["low_gib_at_64mib"] == 625.0
    assert m3["sidecar_memory_tax_10k_pods"]["high_gib_at_128mib"] == 1250.0

    m4 = res["model4_dual_slot_15min_rotation_timeline"]
    assert m4["total_rotation_min"] == 15
    assert m4["expected_business_error_pct"] == 0.0

    print("SELFTEST PASS: all 4 SEC-09 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-09 calculation models")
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
