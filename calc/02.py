#!/usr/bin/env python3
"""SEC-02 calculation models: TLS 1.3 handshake CPU budgets, STEK rotation, 0-RTT anti-replay Bloom sizing, and RTT savings.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/02-tls-mtls-handshake.md.
"""
from __future__ import annotations

import argparse
import json
import math
import sys


def model1_tls_cpu_steady_vs_storm(
    throughput_gbps: float = 40.0,
    aead_cpb: float = 1.2,
    westmere_ctr_cpb: float = 1.38,
    core_ghz: float = 3.0,
    gateway_cores: int = 32,
) -> dict[str, object]:
    """核算 32 核 3.0 GHz 40 Gbps 网关在稳态（10,000/s）与重连风暴（80,000/s）下的非对称握手与对称记录层核数。"""
    bytes_s = throughput_gbps * 1e9 / 8.0
    record_cores = (bytes_s * aead_cpb) / (core_ghz * 1e9)
    westmere_ref_cores = (bytes_s * westmere_ctr_cpb) / (core_ghz * 1e9)

    scenarios = [
        ("稳态 10k/s · ECDSA P-256（35 us）", 10_000.0, 35.0),
        ("稳态 10k/s · RSA-2048（450 us）", 10_000.0, 450.0),
        ("稳态 10k/s · RSA-4096（1800 us）", 10_000.0, 1800.0),
        ("重连风暴 80k/s · ECDSA P-256（35 us）", 80_000.0, 35.0),
        ("重连风暴 80k/s · RSA-2048（450 us）", 80_000.0, 450.0),
        ("重连风暴 80k/s · RSA-4096（1800 us）", 80_000.0, 1800.0),
    ]
    rows: list[dict[str, float | int | str | bool]] = []
    for label, conn_qps, sign_us in scenarios:
        hs_cores = conn_qps * (sign_us / 1e6)
        tot_cores = hs_cores + record_cores
        rows.append(
            {
                "scenario": label,
                "new_conn_qps": int(conn_qps),
                "sign_us": sign_us,
                "handshake_cores": round(hs_cores, 2),
                "record_cores": round(record_cores, 2),
                "total_cores": round(tot_cores, 2),
                "exceeds_32_core_gateway": tot_cores > gateway_cores,
            }
        )
    return {
        "aead_record_cores_1_2cpb": round(record_cores, 2),
        "aead_record_cores_westmere_1_38cpb": round(westmere_ref_cores, 2),
        "scenarios": rows,
    }


def model2_stek_rotation_and_resumption_impact(
    gateway_nodes: int = 20,
    steady_resumption_pct: float = 85.0,
    hard_overwrite_resumption_pct: float = 10.0,
    rotation_step_h: int = 1,
    ticket_ttl_h: int = 2,
) -> dict[str, object]:
    """核算多网关未共享 STEK 失败率、整点硬覆写导致的完整握手放大倍率，以及三槽位滑动窗口寿命。"""
    unshared_miss_pct = ((gateway_nodes - 1) / float(gateway_nodes)) * 100.0
    steady_full_hs_pct = 100.0 - steady_resumption_pct
    overwrite_full_hs_pct = 100.0 - hard_overwrite_resumption_pct
    cpu_spike_factor = overwrite_full_hs_pct / steady_full_hs_pct

    # 三槽位滑动：签发窗 rotation_step_h + 只读解密窗 ticket_ttl_h = zeroize_after_h
    zeroize_after_h = rotation_step_h + ticket_ttl_h
    slot_schedule: list[dict[str, int | str]] = []
    for k_idx in (1, 2, 3):
        issue_start = (k_idx - 1) * rotation_step_h
        issue_end = issue_start + rotation_step_h
        decrypt_end = issue_end + ticket_ttl_h
        slot_schedule.append(
            {
                "key_slot": f"K{k_idx}",
                "issue_window_h": f"{issue_start}–{issue_end} h",
                "decrypt_only_window_h": f"{issue_end}–{decrypt_end} h",
                "zeroize_at_h": decrypt_end,
            }
        )
    return {
        "unshared_stek_cross_node_miss_pct": round(unshared_miss_pct, 1),
        "hard_overwrite_full_hs_jump": {
            "steady_full_hs_pct": steady_full_hs_pct,
            "overwrite_full_hs_pct": overwrite_full_hs_pct,
            "handshake_cpu_multiplier": round(cpu_spike_factor, 2),
        },
        "three_slot_pfs_window_hours": zeroize_after_h,
        "slot_schedule": slot_schedule,
    }


def model3_0rtt_bloom_filter_memory(
    early_data_qps: float = 20_000.0,
    window_sec: float = 10.0,
    false_positive_rate: float = 1e-4,
) -> dict[str, float | int]:
    """核算 0-RTT 10 秒防重放双缓冲布隆过滤器的理论最优位宽、哈希函数个数与内存占用。"""
    n_items = int(early_data_qps * window_sec)
    ln2 = math.log(2.0)
    m_bits = -n_items * math.log(false_positive_rate) / (ln2 * ln2)
    k_hashes = round((m_bits / n_items) * ln2)
    single_bytes = m_bits / 8.0
    single_kib = single_bytes / 1024.0
    single_kb = single_bytes / 1000.0
    double_kib = single_kib * 2.0
    return {
        "window_items": n_items,
        "target_fpr": false_positive_rate,
        "optimal_hash_functions": k_hashes,
        "single_filter_kib": round(single_kib, 2),
        "single_filter_kb": round(single_kb, 2),
        "double_buffer_kib": round(double_kib, 2),
    }


def model4_tls13_rtt_savings(cross_ocean_rtt_ms: float = 140.0) -> list[dict[str, float | int | str]]:
    """核算跨洋 140 ms 链路上 TLS 1.2、TLS 1.3 1-RTT、HRR 退化与 0-RTT 的建连至首包业务请求耗时。"""
    modes = [
        ("TLS 1.2 完整握手（TCP 1 + TLS 2 RTT）", 1, 2),
        ("TLS 1.3 1-RTT 完整握手（TCP 1 + TLS 1 RTT）", 1, 1),
        ("TLS 1.3 命中 HelloRetryRequest 退化（TCP 1 + TLS 2 RTT）", 1, 2),
        ("TLS 1.3 0-RTT 恢复（TCP 1 + EarlyData 0 RTT）", 1, 0),
    ]
    baseline_ms = 3 * cross_ocean_rtt_ms
    rows: list[dict[str, float | int | str]] = []
    for label, tcp_rtts, tls_rtts in modes:
        tot_rtts = tcp_rtts + tls_rtts
        tot_ms = tot_rtts * cross_ocean_rtt_ms
        rows.append(
            {
                "mode": label,
                "total_rtts_to_app_data": tot_rtts,
                "latency_ms": round(tot_ms, 1),
                "saved_vs_tls12_ms": round(baseline_ms - tot_ms, 1),
            }
        )
    return rows


def run_all() -> dict[str, object]:
    return {
        "model1_tls_cpu_steady_vs_storm": model1_tls_cpu_steady_vs_storm(),
        "model2_stek_rotation_and_resumption_impact": model2_stek_rotation_and_resumption_impact(),
        "model3_0rtt_bloom_filter_memory": model3_0rtt_bloom_filter_memory(),
        "model4_tls13_rtt_savings": model4_tls13_rtt_savings(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_tls_cpu_steady_vs_storm"]
    assert m1["aead_record_cores_1_2cpb"] == 2.0
    assert m1["aead_record_cores_westmere_1_38cpb"] == 2.3
    sc = m1["scenarios"]
    assert sc[0]["total_cores"] == 2.35
    assert sc[1]["total_cores"] == 6.5
    assert sc[2]["total_cores"] == 20.0
    assert sc[3]["total_cores"] == 4.8 and sc[3]["exceeds_32_core_gateway"] is False
    assert sc[4]["total_cores"] == 38.0 and sc[4]["exceeds_32_core_gateway"] is True
    assert sc[5]["total_cores"] == 146.0 and sc[5]["handshake_cores"] == 144.0

    m2 = res["model2_stek_rotation_and_resumption_impact"]
    assert m2["unshared_stek_cross_node_miss_pct"] == 95.0
    assert m2["hard_overwrite_full_hs_jump"]["handshake_cpu_multiplier"] == 6.0
    assert m2["three_slot_pfs_window_hours"] == 3
    assert m2["slot_schedule"][0]["zeroize_at_h"] == 3

    m3 = res["model3_0rtt_bloom_filter_memory"]
    assert m3["window_items"] == 200_000
    assert abs(m3["single_filter_kib"] - 468.02) < 0.05
    assert abs(m3["single_filter_kb"] - 479.25) < 0.05
    assert abs(m3["double_buffer_kib"] - 936.04) < 0.1

    m4 = res["model4_tls13_rtt_savings"]
    assert m4[0]["latency_ms"] == 420.0
    assert m4[1]["latency_ms"] == 280.0 and m4[1]["saved_vs_tls12_ms"] == 140.0
    assert m4[3]["latency_ms"] == 140.0 and m4[3]["saved_vs_tls12_ms"] == 280.0

    print("SELFTEST PASS: all 4 SEC-02 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-02 calculation models")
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
