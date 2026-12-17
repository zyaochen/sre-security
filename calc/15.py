#!/usr/bin/env python3
"""SEC-15 calculation models: Webhook chain availability & inflight cap, pipeline latency vs CEL, lease deadlock timers, and HA rollout.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/15-admission-webhook-resilience.md.
"""
from __future__ import annotations

import argparse
import json
import sys


def model1_webhook_chain_avail_and_inflight_cap(
    admission_qps: float = 50.0,
    max_mutating_inflight: int = 200,
) -> dict[str, object]:
    """复算 4 个串联 Fail 钩子在 10/5/3/2 s 超时下的可用性、挂起水位，以及迁入 CEL 后 2 钩子 99.95% 方案。"""
    hours_per_year = 8_766.0
    single_avail = 0.999
    chain_4 = single_avail**4
    rows: list[dict[str, float | int | bool]] = []
    for timeout_s in (10.0, 5.0, 3.0, 2.0):
        hung = int(round(admission_qps * timeout_s))
        sat_pct = (hung / float(max_mutating_inflight)) * 100.0
        rows.append(
            {
                "timeout_s": timeout_s,
                "chain_avail_pct": round(chain_4 * 100.0, 4),
                "hung_inflight": hung,
                "cap_saturation_pct": round(sat_pct, 1),
                "exceeds_200_cap": hung > max_mutating_inflight,
            }
        )
    # 迁移 2 个字段规则进 CEL 后，仅剩 2 个 99.95% 外置钩子
    chain_2_ha = 0.9995**2
    time_to_exhaust_200_s = max_mutating_inflight / admission_qps
    return {
        "four_hook_999_timeouts": rows,
        "single_999_annual_downtime_h": round((1.0 - single_avail) * hours_per_year, 2),
        "chain_4_999_annual_downtime_h": round((1.0 - chain_4) * hours_per_year, 2),
        "time_to_fill_200_cap_at_50qps_s": round(time_to_exhaust_200_s, 1),
        "post_cel_2_hook_9995_avail_pct": round(chain_2_ha * 100.0, 4),
        "post_cel_2_hook_annual_downtime_h": round((1.0 - chain_2_ha) * hours_per_year, 2),
    }


def model2_admission_pipeline_latency_and_reinvocation(
    mutating_latencies_ms: tuple[float, float] = (10.0, 15.0),
    validating_latencies_ms: tuple[float, float] = (12.0, 35.0),
    schema_ms: float = 0.5,
    cel_mid_us: float = 50.0,
) -> dict[str, object]:
    """核算 Mutating 串行（单轮 vs IfNeeded 二次重入）+ Validating 并行木桶效应与进程内 CEL 求值延迟及预算上限。"""
    t_mut_once = sum(mutating_latencies_ms)
    t_mut_reinvoke = 2.0 * t_mut_once
    t_val_max = max(validating_latencies_ms)
    total_once_ms = t_mut_once + schema_ms + t_val_max
    total_reinvoke_ms = t_mut_reinvoke + schema_ms + t_val_max
    cel_ms = cel_mid_us / 1000.0
    return {
        "webhook_single_round_ms": round(total_once_ms, 2),
        "webhook_ifneeded_2round_ms": round(total_reinvoke_ms, 2),
        "cel_inprocess_ms": round(cel_ms, 3),
        "speedup_cel_vs_single_round_x": round(total_once_ms / cel_ms, 1),
        "cel_per_expr_cost_limit": 1_000_000,
        "cel_per_binding_cost_budget": 10_000_000,
        "cel_target_migration_share_pct": 80,
    }


def model3_lease_and_node_heartbeat_deadlock_timers(
    leader_renew_interval_s: float = 2.0,
    leader_renew_deadline_s: float = 10.0,
    leader_lease_duration_s: float = 15.0,
    node_heartbeat_interval_s: float = 10.0,
    node_monitor_grace_v132_s: float = 50.0,
    node_monitor_grace_legacy_s: float = 40.0,
    webhook_blackhole_timeout_s: float = 10.0,
) -> dict[str, float | int | bool]:
    """核算拦截 Lease 后的控制面选主失锁（10 s renewDeadline）与节点心跳超时变 NotReady（40/50 s）级联时间线。"""
    return {
        "leader_renew_interval_s": leader_renew_interval_s,
        "leader_renew_deadline_s": leader_renew_deadline_s,
        "leader_lease_duration_s": leader_lease_duration_s,
        "single_10s_blackhole_breaks_leader_deadline": webhook_blackhole_timeout_s >= leader_renew_deadline_s,
        "node_heartbeat_interval_s": node_heartbeat_interval_s,
        "missed_heartbeats_to_notready_v132": int(node_monitor_grace_v132_s // node_heartbeat_interval_s),
        "missed_heartbeats_to_notready_legacy": int(node_monitor_grace_legacy_s // node_heartbeat_interval_s),
        "cluster_429_deadlock_window_s": 180,
    }


def model4_ha_pdb_and_four_stage_rollout_gate() -> dict[str, object]:
    """核验外置准入服务端 3 副本反亲和 + PDB（minAvailable=2）抗节点排水能力，以及四阶段灰度烘烤总时长。"""
    stages = [
        ("阶段 1：CI 离线回放（kyverno test / gator）", 0),
        ("阶段 2：Audit / Ignore 静默盘点期", 7),
        ("阶段 3：Warn（HTTP 299）告警清零期", 7),
        ("阶段 4：单空间 Enforce 金丝雀烘烤期", 1),
    ]
    return {
        "min_replicas": 3,
        "pdb_min_available": 2,
        "max_concurrent_voluntary_evictions": 3 - 2,
        "system_cluster_critical_priority": 2_000_000_000,
        "system_node_critical_priority": 2_000_001_000,
        "rollout_stages": [{"stage": s, "min_days": d} for s, d in stages],
        "total_min_rollout_days": sum(d for _, d in stages),
        "p99_slo_ms": 50.0,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_webhook_chain_avail_and_inflight_cap": model1_webhook_chain_avail_and_inflight_cap(),
        "model2_admission_pipeline_latency_and_reinvocation": model2_admission_pipeline_latency_and_reinvocation(),
        "model3_lease_and_node_heartbeat_deadlock_timers": model3_lease_and_node_heartbeat_deadlock_timers(),
        "model4_ha_pdb_and_four_stage_rollout_gate": model4_ha_pdb_and_four_stage_rollout_gate(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_webhook_chain_avail_and_inflight_cap"]
    t = m1["four_hook_999_timeouts"]
    assert t[0]["chain_avail_pct"] == 99.6006 and t[0]["hung_inflight"] == 500 and t[0]["cap_saturation_pct"] == 250.0
    assert t[1]["hung_inflight"] == 250 and t[1]["cap_saturation_pct"] == 125.0 and t[1]["exceeds_200_cap"] is True
    assert t[2]["hung_inflight"] == 150 and t[2]["cap_saturation_pct"] == 75.0 and t[2]["exceeds_200_cap"] is False
    assert t[3]["hung_inflight"] == 100 and t[3]["cap_saturation_pct"] == 50.0 and t[3]["exceeds_200_cap"] is False
    assert m1["single_999_annual_downtime_h"] == 8.77 and m1["chain_4_999_annual_downtime_h"] == 35.01
    assert m1["time_to_fill_200_cap_at_50qps_s"] == 4.0
    assert m1["post_cel_2_hook_9995_avail_pct"] == 99.9

    m2 = res["model2_admission_pipeline_latency_and_reinvocation"]
    assert m2["webhook_single_round_ms"] == 60.5
    assert m2["webhook_ifneeded_2round_ms"] == 85.5
    assert m2["cel_per_expr_cost_limit"] == 1_000_000
    assert m2["cel_per_binding_cost_budget"] == 10_000_000

    m3 = res["model3_lease_and_node_heartbeat_deadlock_timers"]
    assert m3["single_10s_blackhole_breaks_leader_deadline"] is True
    assert m3["missed_heartbeats_to_notready_v132"] == 5
    assert m3["missed_heartbeats_to_notready_legacy"] == 4

    m4 = res["model4_ha_pdb_and_four_stage_rollout_gate"]
    assert m4["max_concurrent_voluntary_evictions"] == 1
    assert m4["total_min_rollout_days"] == 15
    assert m4["system_cluster_critical_priority"] < m4["system_node_critical_priority"]

    print("SELFTEST PASS: all 4 SEC-15 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-15 calculation models")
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
