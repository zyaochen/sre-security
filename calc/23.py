#!/usr/bin/env python3
"""SEC-23 calculation models: Cyber resilience, immutable WORM vaults, clean-room recovery, and data sovereignty.

All 5 models use pure Python stdlib and match the tables/figures in
book/23-cyber-resilience-clean-room-compliance.md.
"""
from __future__ import annotations

import argparse
import json
import math
import sys


def model1_worm_retention_dwell_survival(
    active_dataset_tb: float = 100.0,
    compression_ratio: float = 0.50,
    daily_churn_pct: float = 2.0,
    storage_usd_per_tb_month: float = 23.0,
    triage_days: int = 7,
    retention_tiers_days: tuple[int, ...] = (7, 14, 30, 90, 180),
) -> list[dict[str, float | int | str]]:
    """核算不同 WORM 留存窗口下的保险库容量、月度存储成本，以及可覆盖的最大攻击驻留时长（T_dwell <= T_retain - T_triage）。"""
    base_tb = active_dataset_tb * compression_ratio  # 50.0 TB
    daily_net_delta_tb = active_dataset_tb * (daily_churn_pct / 100.0) * compression_ratio  # 1.0 TB/d

    rows: list[dict[str, float | int | str]] = []
    for days in retention_tiers_days:
        total_tb = base_tb + daily_net_delta_tb * days
        monthly_usd = total_tb * storage_usd_per_tb_month
        max_dwell_days = max(0, days - triage_days)
        if max_dwell_days < 9:
            coverage = "危险：低于勒索中位驻留 9 d（M-Trends 2026）"
        elif max_dwell_days < 14:
            coverage = "不足：低于全局中位驻留 14 d"
        elif max_dwell_days < 26:
            coverage = "仅覆盖常见勒索，外部通告中位 26 d 仍击穿"
        elif max_dwell_days < 122:
            coverage = "覆盖常规勒索与外部通告，长潜伏间谍仍紧张"
        else:
            coverage = "覆盖长潜伏（90 d 级案例与 122 d 间谍中位）"
        rows.append(
            {
                "retention_days": days,
                "vault_footprint_tb": round(total_tb, 1),
                "footprint_vs_30d_x": round(total_tb / (base_tb + daily_net_delta_tb * 30), 2),
                "monthly_storage_usd": round(monthly_usd, 1),
                "max_survivable_dwell_days": max_dwell_days,
                "coverage_assessment": coverage,
            }
        )
    return rows


def model2_kms_deletion_and_tier0_rebuild(
    deletion_windows_days: tuple[int, ...] = (7, 14, 30),
    detection_cancel_days: tuple[tuple[str, float], ...] = (
        ("自动化 CloudTrail 告警 + 隔离破窗（6 h）", 0.25),
        ("值班告警 + 跨周末人工升级（48 h）", 2.0),
        ("无专用告警，仅靠月度巡检发现（15 d）", 15.0),
    ),
) -> dict[str, list[dict[str, float | int | str]]]:
    """核算 (A) KMS ScheduleKeyDeletion 等待窗口与响应撤销时差的存亡边界，以及 (B) Tier-0 分阶段重建关键路径耗时。"""
    kms_rows: list[dict[str, float | int | str]] = []
    for scenario, cancel_d in detection_cancel_days:
        for w_days in deletion_windows_days:
            margin_d = w_days - cancel_d
            kms_rows.append(
                {
                    "response_tier": scenario,
                    "pending_window_days": w_days,
                    "cancel_time_days": cancel_d,
                    "safety_margin_days": round(margin_d, 2),
                    "outcome": "撤销成功（密钥存活）" if margin_d > 0 else "永久销毁（密文报废）",
                }
            )

    # Part B: Tier-0 -> Tier-2 分阶段冷启动重建关键路径（单位：小时）
    stages = [
        ("Stage 0：带外破窗与隔离恢复账号 IaC 引导", 2.0, 1.0),
        ("Stage 1：Tier-0 身份/AD 森林/PKI/DNS 权威恢复与双次 krbtgt 重置", 6.0, 5.0),
        ("Stage 2：基础控制面（KMS 核验、K8s 控制面、Vault、干净 CI Runner）", 4.0, 2.5),
        ("Stage 3：Tier-1 状态数据层（洁净快照挂载与 PITR 日志回放）", 8.0, 6.0),
        ("Stage 4：Tier-2 无状态应用重建、冒烟验证与 DNS 切流", 3.0, 2.0),
    ]
    serial_total_h = sum(s[1] for s in stages)  # 23.0 h
    optimized_total_h = sum(s[2] for s in stages)  # 16.5 h
    adhoc_rework_h = serial_total_h * 3.0  # 69.0 h（无启动序手册触发循环依赖返工）
    tier0_rows: list[dict[str, float | int | str]] = [
        {
            "rebuild_mode": "无序人工抢修（循环依赖死锁返工 3x）",
            "total_hours": round(adhoc_rework_h, 1),
            "vs_serial_pct": round(adhoc_rework_h / serial_total_h * 100.0, 1),
        },
        {
            "rebuild_mode": "标准分阶段串行重建（Stage 0→4 严格有序）",
            "total_hours": round(serial_total_h, 1),
            "vs_serial_pct": 100.0,
        },
        {
            "rebuild_mode": "预置热备 IaC + 阶段流水重叠（并行预拉控制面与存储）",
            "total_hours": round(optimized_total_h, 1),
            "vs_serial_pct": round(optimized_total_h / serial_total_h * 100.0, 1),
        },
    ]
    return {"kms_deletion_race": kms_rows, "tier0_rebuild_modes": tier0_rows}


def model3_clean_room_binary_search_rto(
    snapshot_chain_days: int = 90,
    hydrate_mount_hours: float = 0.5,
    scan_volume_gb: float = 3600.0,
    scan_throughput_gb_s: float = 0.5,
    full_restore_tb: float = 36.0,
    restore_throughput_gb_s: float = 2.0,
    bake_observe_hours: float = 48.0,
) -> list[dict[str, float | int | str]]:
    """核算 90 天每日快照链在洁净室（IRE）中线性回溯 vs 二分法 vs 双工位三分法定位最后已知干净快照的总 RTO。"""
    scan_hours = scan_volume_gb / (scan_throughput_gb_s * 3600.0)  # 2.0 h
    probe_hours = hydrate_mount_hours + scan_hours  # 2.5 h / probe
    full_restore_hours = (full_restore_tb * 1000.0) / (restore_throughput_gb_s * 3600.0)  # 5.0 h

    binary_probes = math.ceil(math.log2(snapshot_chain_days + 1))  # ceil(log2(91)) = 7
    ternary_rounds = math.ceil(math.log(snapshot_chain_days + 1, 3))  # ceil(log3(91)) = 5

    strategies = [
        ("线性倒序逐日扫描（实际潜伏 14 d，需测 15 份）", 15, 1),
        ("线性倒序逐日扫描（实际潜伏 45 d，需测 46 份）", 46, 1),
        ("线性倒序逐日扫描（实际潜伏 85 d，需测 86 份）", 86, 1),
        ("单工位洁净室二分法（90 天链最坏固定 7 轮）", binary_probes, 1),
        ("双工位并行洁净室三分法（90 天链最坏固定 5 轮）", ternary_rounds, 2),
    ]
    rows: list[dict[str, float | int | str]] = []
    for name, rounds, workers in strategies:
        search_h = rounds * probe_hours
        total_rto_h = search_h + full_restore_hours + bake_observe_hours
        rows.append(
            {
                "strategy": name,
                "parallel_workers": workers,
                "probe_rounds": rounds,
                "probe_hours_each": round(probe_hours, 2),
                "search_hours": round(search_h, 1),
                "full_restore_hours": round(full_restore_hours, 1),
                "bake_observe_hours": round(bake_observe_hours, 1),
                "total_rto_hours": round(total_rto_h, 1),
                "total_rto_days": round(total_rto_h / 24.0, 2),
            }
        )
    return rows


def model4_crypto_shredding_keytable_overhead(
    total_subjects: int = 10_000_000,
    wrapped_dek_record_bytes: int = 256,
    live_read_qps: int = 50_000,
    daily_erasure_requests: int = 1_000,
) -> list[dict[str, float | int | str]]:
    """核算千万级主体平台实施按用户加密擦除（Crypto-Shredding）的密钥表体积、KMS 回源 QPS 与擦除能力对比。"""
    keydb_gb_per_subject = (total_subjects * wrapped_dek_record_bytes) / 1e9  # 2.56 GB
    keydb_gb_100m = (total_subjects * 10 * wrapped_dek_record_bytes) / 1e9  # 25.6 GB
    erasure_qps = daily_erasure_requests / 86400.0  # 0.0116 req/s

    configs = [
        ("全局单把表级 DEK（1 把密钥，常驻内存缓存）", 1, 1.0, 0.0, "不可按人擦除，只能靠抑制列表 + 等 WORM 过期"),
        ("分桶队列 DEK（10,000 桶，每桶 1,000 人）", 10_000, 0.999, 50.0, "删单人连坐 999 人，不可直接用于 WORM"),
        ("按主体独立 DEK + 无本地缓存直调 KMS", total_subjects, 0.0, float(live_read_qps), "可秒级擦除，但 50,000 QPS 击穿区域 KMS 配额"),
        ("按主体独立 DEK + Pod 本地 LRU（95.0% 命中）", total_subjects, 0.95, live_read_qps * 0.05, "可秒级擦除，KMS 回源 2,500 QPS 需专用配额池"),
        ("按主体独立 DEK + 密钥代理热缓存（99.8% 命中）", total_subjects, 0.998, live_read_qps * 0.002, "推荐解：密钥表 2.56 GB，KMS 回源压至 100 QPS"),
    ]
    rows: list[dict[str, float | int | str]] = []
    for name, n_keys, hit_rate, kms_qps, verdict in configs:
        size_mb = (n_keys * wrapped_dek_record_bytes) / 1e6
        keys_100m = 1 if n_keys == 1 else n_keys * 10
        scale_100m_gb = (keys_100m * wrapped_dek_record_bytes) / 1e9
        rows.append(
            {
                "architecture": name,
                "key_count": n_keys,
                "key_table_mb": round(size_mb, 4),
                "cache_hit_rate_pct": round(hit_rate * 100.0, 1),
                "kms_decrypt_qps": round(kms_qps, 1),
                "erasure_rate_per_sec": round(erasure_qps, 4),
                "scale_100m_keytable_gb": round(scale_100m_gb, 2),
                "verdict": verdict,
            }
        )
    # 核验千万级与亿级 SI 体积
    assert abs(keydb_gb_per_subject - 2.56) < 1e-9
    assert abs(keydb_gb_100m - 25.6) < 1e-9
    return rows


def model5_suppression_list_and_residency_overhead(
    tombstone_record_bytes: int = 64,
    filter_throughput_rec_s: int = 200_000,
    erasure_profiles: tuple[tuple[str, int, int], ...] = (
        ("中型平台：1,000 次/日 × 180 d 留存窗", 1_000, 180),
        ("大型平台：10,000 次/日 × 365 d 留存窗", 10_000, 365),
        ("超大型平台：100,000 次/日 × 365 d 留存窗", 100_000, 365),
    ),
    sovereign_regions: int = 3,
    per_region_data_tb: float = 50.0,
    control_plane_overhead_pct_per_region: float = 6.0,
) -> dict[str, object]:
    """核算 (A) 抑制列表（Suppression List）在恢复重放阶段的体积与过滤附加耗时，以及 (B) 多司法辖区数据主权隔离开销。"""
    supp_rows: list[dict[str, float | int | str]] = []
    for label, daily_req, days in erasure_profiles:
        n_records = daily_req * days
        size_mb = (n_records * tombstone_record_bytes) / 1e6
        filter_sec = n_records / float(filter_throughput_rec_s)
        supp_rows.append(
            {
                "profile": label,
                "active_tombstones": n_records,
                "tombstone_table_mb": round(size_mb, 2),
                "restore_filter_sec": round(filter_sec, 2),
                "restore_filter_min": round(filter_sec / 60.0, 2),
            }
        )

    residency_summary = {
        "sovereign_regions": sovereign_regions,
        "total_protected_tb": round(sovereign_regions * per_region_data_tb, 1),
        "single_global_vault_compliant": False,
        "control_plane_overhead_pct_per_region": control_plane_overhead_pct_per_region,
        "regional_isolated_vault_total_control_plane_pct": round(
            sovereign_regions * control_plane_overhead_pct_per_region, 1
        ),
        "incremental_overhead_vs_single_global_pct": round(
            max(0, sovereign_regions - 1) * control_plane_overhead_pct_per_region, 1
        ),
        "cross_jurisdiction_pii_egress_bytes": 0,
    }
    return {"suppression_list": supp_rows, "sovereign_residency": residency_summary}


def run_all() -> dict[str, object]:
    return {
        "model1_worm_retention_dwell_survival": model1_worm_retention_dwell_survival(),
        "model2_kms_deletion_and_tier0_rebuild": model2_kms_deletion_and_tier0_rebuild(),
        "model3_clean_room_binary_search_rto": model3_clean_room_binary_search_rto(),
        "model4_crypto_shredding_keytable_overhead": model4_crypto_shredding_keytable_overhead(),
        "model5_suppression_list_and_residency_overhead": model5_suppression_list_and_residency_overhead(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_worm_retention_dwell_survival"]
    assert m1[0]["vault_footprint_tb"] == 57.0
    assert m1[2]["vault_footprint_tb"] == 80.0
    assert m1[2]["monthly_storage_usd"] == 1840.0
    assert m1[2]["max_survivable_dwell_days"] == 23
    assert m1[3]["vault_footprint_tb"] == 140.0
    assert m1[4]["vault_footprint_tb"] == 230.0
    assert m1[4]["footprint_vs_30d_x"] == 2.88
    assert m1[4]["max_survivable_dwell_days"] == 173

    m2 = res["model2_kms_deletion_and_tier0_rebuild"]
    kms = m2["kms_deletion_race"]
    assert kms[2]["safety_margin_days"] == 29.75
    assert kms[6]["safety_margin_days"] == -8.0
    assert kms[6]["outcome"] == "永久销毁（密文报废）"
    assert kms[8]["safety_margin_days"] == 15.0
    t0 = m2["tier0_rebuild_modes"]
    assert t0[0]["total_hours"] == 69.0
    assert t0[1]["total_hours"] == 23.0
    assert t0[2]["total_hours"] == 16.5

    m3 = res["model3_clean_room_binary_search_rto"]
    assert m3[0]["total_rto_hours"] == 90.5
    assert m3[1]["total_rto_hours"] == 168.0
    assert m3[2]["total_rto_hours"] == 268.0
    assert m3[3]["probe_rounds"] == 7
    assert m3[3]["search_hours"] == 17.5
    assert m3[3]["total_rto_hours"] == 70.5
    assert m3[4]["probe_rounds"] == 5
    assert m3[4]["search_hours"] == 12.5
    assert m3[4]["total_rto_hours"] == 65.5

    m4 = res["model4_crypto_shredding_keytable_overhead"]
    assert m4[0]["key_table_mb"] == 0.0003
    assert m4[0]["cache_hit_rate_pct"] == 100.0
    assert m4[0]["scale_100m_keytable_gb"] == 0.0
    assert m4[1]["scale_100m_keytable_gb"] == 0.03
    assert m4[2]["kms_decrypt_qps"] == 50000.0
    assert m4[3]["kms_decrypt_qps"] == 2500.0
    assert m4[4]["key_table_mb"] == 2560.0
    assert m4[4]["kms_decrypt_qps"] == 100.0
    assert m4[4]["scale_100m_keytable_gb"] == 25.6

    m5 = res["model5_suppression_list_and_residency_overhead"]
    supp = m5["suppression_list"]
    assert supp[0]["active_tombstones"] == 180_000
    assert supp[0]["tombstone_table_mb"] == 11.52
    assert supp[0]["restore_filter_sec"] == 0.9
    assert supp[1]["active_tombstones"] == 3_650_000
    assert supp[1]["restore_filter_sec"] == 18.25
    assert supp[2]["tombstone_table_mb"] == 2336.0
    assert supp[2]["restore_filter_min"] == 3.04
    assert m5["sovereign_residency"]["regional_isolated_vault_total_control_plane_pct"] == 18.0
    assert m5["sovereign_residency"]["incremental_overhead_vs_single_global_pct"] == 12.0

    print("SELFTEST PASS: all 5 SEC-23 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-23 calculation models")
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
