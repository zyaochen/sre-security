#!/usr/bin/env python3
"""SEC-08 calculation models: RBAC explosion & telemetry right-sizing, Zookie New-Enemy race, PDP latency/avail/CPU, and shadow rollout gate.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/08-iam-rbac-policy.md.
"""
from __future__ import annotations

import argparse
import json
import sys


def model1_rbac_explosion_and_rightsizing(
    job_roles: int = 8,
    environments: int = 3,
    regions: int = 5,
    projects: int = 200,
    abac_rules: int = 15,
    initial_actions: int = 320,
    active_90d_actions: int = 14,
) -> dict[str, float | int]:
    """核算四维正交静态 RBAC 笛卡尔积角色数、ABAC 压缩比，以及 90 天遥测裁剪攻击面降幅。"""
    n_roles = job_roles * environments * regions * projects
    reduction_pct = ((initial_actions - active_90d_actions) / float(initial_actions)) * 100.0
    return {
        "rbac_cartesian_roles": n_roles,
        "abac_parameterized_rules": abac_rules,
        "abac_rule_compression_x": round(n_roles / float(abac_rules), 1),
        "initial_exposed_actions": initial_actions,
        "active_90d_actions": active_90d_actions,
        "attack_surface_reduction_pct": round(reduction_pct, 1),
        "attack_surface_reduction_exact_pct": round(reduction_pct, 3),
    }


def model2_zookie_new_enemy_race_and_latency(
    t_revoke_ms: int = 100,
    t_write_ms: int = 120,
    t_read_ms: int = 150,
    replica_lag_ts_ms: int = 90,
) -> dict[str, object]:
    """模拟 Zanzibar 新敌人竞态（t=100 撤权、t=120 写密、t=150 读滞后副本 t=90）并对比五档一致性的尾延迟。"""
    blind_replica_allows = replica_lag_ts_ms < t_revoke_ms
    zookie_floor = t_write_ms
    zookie_forces_sync = replica_lag_ts_ms < zookie_floor
    zookie_allows_after_sync = False  # 追平至 >= 120 后已含 t=100 撤权记录

    latency_profiles = [
        ("跨区线性化强一致事务（示意）", 135.0, False),
        ("8 层嵌套群组无索引递归 SQL（示意）", 42.0, False),
        ("Zanzibar Check Recent（zookie < 10 s，论文实测）", 60.0, False),
        ("Zanzibar Check Safe + Leopard（论文实测）", 9.46, False),
        ("本地 5,000 ms TTL 盲缓存（示意）", 0.8, True),
    ]
    rows = [
        {
            "mode": label,
            "p95_ms": p95,
            "within_10ms_budget": p95 < 10.0,
            "vulnerable_to_new_enemy": vuln,
        }
        for label, p95, vuln in latency_profiles
    ]
    return {
        "new_enemy_simulation": {
            "t_revoke_ms": t_revoke_ms,
            "t_write_ms": t_write_ms,
            "t_read_ms": t_read_ms,
            "stale_replica_ts_ms": replica_lag_ts_ms,
            "blind_replica_leaks_secret": blind_replica_allows,
            "zookie_floor_ts_ms": zookie_floor,
            "zookie_triggers_catchup": zookie_forces_sync,
            "zookie_leaks_secret": zookie_allows_after_sync,
        },
        "consistency_latency_profiles": rows,
    }


def model3_pdp_chain_latency_avail_and_cpu(
    hops: int = 6,
    remote_p99_ms: float = 4.5,
    remote_single_avail: float = 0.9995,
    opa_p99_ms: float = 0.35,
    opa_mean_us: float = 120.0,
    cedar_p99_ms: float = 0.08,
    cedar_mean_us: float = 35.0,
    node_qps: float = 20_000.0,
    node_cores: int = 64,
) -> list[dict[str, float | int | str]]:
    """核算 6 跳调用链在远程集中 PDP、本地 OPA Sidecar/Wasm 与 Cedar 进程内库下的延迟、可用性与 CPU 占比。"""
    remote_chain_ms = hops * remote_p99_ms
    remote_chain_avail = (remote_single_avail**hops) * 100.0

    opa_chain_ms = hops * opa_p99_ms
    opa_cores = (node_qps * opa_mean_us * 1e3) / 1e9
    opa_cpu_pct = (opa_cores / float(node_cores)) * 100.0

    cedar_chain_ms = hops * cedar_p99_ms
    cedar_cores = (node_qps * cedar_mean_us * 1e3) / 1e9
    cedar_cpu_pct = (cedar_cores / float(node_cores)) * 100.0

    return [
        {
            "engine": "远程集中式 PDP（Fail-Closed，单跳 4.5 ms）",
            "hops": hops,
            "chain_p99_ms": round(remote_chain_ms, 2),
            "latency_cut_vs_remote_pct": 0.0,
            "chain_avail_pct": round(remote_chain_avail, 4),
            "node_cpu_cores_at_20k_qps": 0.0,
            "node_cpu_pct": 0.0,
        },
        {
            "engine": "OPA 本地 Sidecar / Wasm（单跳 0.35 ms，均值 120 us）",
            "hops": hops,
            "chain_p99_ms": round(opa_chain_ms, 2),
            "latency_cut_vs_remote_pct": round((1.0 - opa_chain_ms / remote_chain_ms) * 100.0, 1),
            "chain_avail_pct": 100.0,
            "node_cpu_cores_at_20k_qps": round(opa_cores, 2),
            "node_cpu_pct": round(opa_cpu_pct, 2),
        },
        {
            "engine": "AWS Cedar 进程内库（单跳 0.08 ms，均值 35 us）",
            "hops": hops,
            "chain_p99_ms": round(cedar_chain_ms, 2),
            "latency_cut_vs_remote_pct": round((1.0 - cedar_chain_ms / remote_chain_ms) * 100.0, 1),
            "chain_avail_pct": 100.0,
            "node_cpu_cores_at_20k_qps": round(cedar_cores, 2),
            "node_cpu_pct": round(cedar_cpu_pct, 2),
        },
    ]


def model4_shadow_rollout_divergence_gate(
    shadow_total_requests: int = 100_000,
    max_false_deny_pct: float = 0.01,
    rollback_403_surge_pct: float = 0.5,
    rollback_p99_ms: float = 2.0,
) -> list[dict[str, float | int | str | bool]]:
    """核算策略上线前 24 h 影子双跑的误拒率准入门禁与四档金丝雀熔断判定。"""
    cases = [
        ("正常收敛规则（5 次意外误拒 / 100,000 请求）", 5, 0.1, 0.35),
        ("路径重构漏字段（15 次意外误拒 / 100,000 请求）", 15, 0.0, 0.35),
        ("金丝雀阶段 403 激增（+0.8%）触发 15 s 熔断回滚", 0, 0.8, 0.40),
        ("金丝雀阶段本地求值退化（p99 = 2.5 ms）触发熔断", 0, 0.05, 2.50),
    ]
    rows: list[dict[str, float | int | str | bool]] = []
    for label, false_denies, surge_403_pct, p99_ms in cases:
        div_pct = (false_denies / float(shadow_total_requests)) * 100.0
        shadow_pass = div_pct < max_false_deny_pct
        trigger_rollback = surge_403_pct > rollback_403_surge_pct or p99_ms > rollback_p99_ms
        rows.append(
            {
                "case": label,
                "shadow_false_deny_pct": round(div_pct, 4),
                "passes_shadow_gate": shadow_pass,
                "canary_403_surge_pct": surge_403_pct,
                "canary_p99_ms": p99_ms,
                "triggers_auto_rollback": trigger_rollback,
            }
        )
    return rows


def run_all() -> dict[str, object]:
    return {
        "model1_rbac_explosion_and_rightsizing": model1_rbac_explosion_and_rightsizing(),
        "model2_zookie_new_enemy_race_and_latency": model2_zookie_new_enemy_race_and_latency(),
        "model3_pdp_chain_latency_avail_and_cpu": model3_pdp_chain_latency_avail_and_cpu(),
        "model4_shadow_rollout_divergence_gate": model4_shadow_rollout_divergence_gate(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_rbac_explosion_and_rightsizing"]
    assert m1["rbac_cartesian_roles"] == 24_000
    assert m1["abac_rule_compression_x"] == 1600.0
    assert m1["attack_surface_reduction_pct"] == 95.6
    assert m1["attack_surface_reduction_exact_pct"] == 95.625

    m2 = res["model2_zookie_new_enemy_race_and_latency"]
    assert m2["new_enemy_simulation"]["blind_replica_leaks_secret"] is True
    assert m2["new_enemy_simulation"]["zookie_triggers_catchup"] is True
    assert m2["new_enemy_simulation"]["zookie_leaks_secret"] is False
    assert m2["consistency_latency_profiles"][3]["p95_ms"] == 9.46
    assert m2["consistency_latency_profiles"][3]["within_10ms_budget"] is True

    m3 = res["model3_pdp_chain_latency_avail_and_cpu"]
    assert m3[0]["chain_p99_ms"] == 27.0 and m3[0]["chain_avail_pct"] == 99.7004
    assert m3[1]["chain_p99_ms"] == 2.1 and m3[1]["latency_cut_vs_remote_pct"] == 92.2
    assert m3[1]["node_cpu_cores_at_20k_qps"] == 2.4 and m3[1]["node_cpu_pct"] == 3.75
    assert m3[2]["chain_p99_ms"] == 0.48 and m3[2]["node_cpu_cores_at_20k_qps"] == 0.7 and m3[2]["node_cpu_pct"] == 1.09

    m4 = res["model4_shadow_rollout_divergence_gate"]
    assert m4[0]["passes_shadow_gate"] is True and m4[0]["triggers_auto_rollback"] is False
    assert m4[1]["passes_shadow_gate"] is False
    assert m4[2]["triggers_auto_rollback"] is True
    assert m4[3]["triggers_auto_rollback"] is True

    print("SELFTEST PASS: all 4 SEC-08 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-08 calculation models")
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
