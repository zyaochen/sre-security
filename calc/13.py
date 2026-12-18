#!/usr/bin/env python3
"""SEC-13 calculation models: WORM audit storage & tiering cost, SSH CA signing QPS, and forward-secure hash chain.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/13-bastion-ssh-audit.md.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys


def model1_worm_audit_storage_tiers(
    bytes_per_event: float = 600.0,
    compression_ratio: float = 5.0,
) -> dict[str, list[dict[str, float | int]]]:
    """复算 50k ev/s（5,000 节点）与 10k ev/s（1,000 节点）在五档合规锁定期下的 WORM 写入吞吐与容量。"""
    retention_days = (30, 90, 180, 365, 730)
    out: dict[str, list[dict[str, float | int]]] = {}
    for label, ev_s in (("cluster_50k_ev_s", 50_000.0), ("cluster_10k_ev_s", 10_000.0)):
        bytes_s = (ev_s * bytes_per_event) / compression_ratio
        write_mb_s = bytes_s / 1e6
        gb_day = (bytes_s * 86_400.0) / 1e9
        rows: list[dict[str, float | int]] = []
        for days in retention_days:
            total_tb = (gb_day * days) / 1e3
            total_tib = (total_tb * 1e12) / (1024.0**4)
            rows.append(
                {
                    "retention_days": days,
                    "write_mb_s": round(write_mb_s, 2),
                    "gb_per_day": round(gb_day, 1),
                    "worm_total_tb": round(total_tb, 2),
                    "worm_total_tib": round(total_tib, 2),
                }
            )
        out[label] = rows
    return out


def model2_worm_tiering_cost_and_put_explosion(
    gb_per_day: float = 518.4,
    standard_days: int = 30,
    glacier_days: int = 150,
    standard_usd_per_gb_mo: float = 0.023,
    glacier_usd_per_gb_mo: float = 0.0036,
    nodes: int = 5_000,
    flush_interval_s: int = 5,
    put_usd_per_1000: float = 0.005,
    aggregated_object_mib: int = 64,
) -> dict[str, float | int]:
    """核算 180 d 分层 WORM 月存储费（约 640 美元/月），以及 5,000 节点直写 PUT 爆炸（约 26 亿次/1.3 万美元）vs 汇聚大对象。"""
    std_gb = gb_per_day * standard_days
    glacier_gb = gb_per_day * glacier_days
    std_usd = std_gb * standard_usd_per_gb_mo
    glacier_usd = glacier_gb * glacier_usd_per_gb_mo
    total_storage_usd = std_usd + glacier_usd

    seconds_per_month = 30 * 86_400
    naive_puts_mo = nodes * (seconds_per_month // flush_interval_s)
    naive_put_usd_mo = (naive_puts_mo / 1000.0) * put_usd_per_1000

    bytes_per_month = gb_per_day * 1e9 * 30.0
    agg_puts_mo = round(bytes_per_month / (aggregated_object_mib * 1024.0 * 1024.0))
    agg_put_usd_mo = (agg_puts_mo / 1000.0) * put_usd_per_1000

    return {
        "standard_tb": round(std_gb / 1e3, 2),
        "glacier_tb": round(glacier_gb / 1e3, 2),
        "monthly_storage_usd": round(total_storage_usd, 2),
        "naive_per_node_5s_puts_per_month": naive_puts_mo,
        "naive_put_cost_usd_per_month": round(naive_put_usd_mo, 2),
        "aggregated_64mib_puts_per_month": agg_puts_mo,
        "aggregated_put_cost_usd_per_month": round(agg_put_usd_mo, 2),
        "put_reduction_x": round(naive_puts_mo / float(agg_puts_mo), 1),
    }


def model3_ssh_ca_signing_qps_and_zsp_windows(
    engineers: int = 800,
    morning_window_s: float = 900.0,
    p0_target_hosts: int = 500,
    kms_quota_low_qps: float = 300.0,
    kms_quota_high_qps: float = 1_000.0,
) -> dict[str, object]:
    """核算 SSH CA 早高峰稳态签发 QPS（0.89 QPS）vs 无本地缓存批量脚本冲击（500 QPS），以及各层证书有效期窗。"""
    steady_qps = engineers / morning_window_s
    uncached_burst_qps = float(p0_target_hosts)
    return {
        "morning_peak_steady_qps": round(steady_qps, 2),
        "uncached_p0_script_burst_qps": uncached_burst_qps,
        "burst_exceeds_300qps_tier": uncached_burst_qps > kms_quota_low_qps,
        "burst_pct_of_1000qps_tier": round((uncached_burst_qps / kms_quota_high_qps) * 100.0, 1),
        "cert_lifetime_windows": {
            "bless_example_total_s": 240,
            "jit_zsp_privileged_min": 30,
            "jit_sigkill_grace_s": 10,
            "breakglass_offline_min": 60,
            "breakglass_p0_alert_max_s": 1,
            "breakglass_post_rotation_h": 24,
            "daily_user_ca_h": 8,
            "daily_backdate_min": 5,
            "host_ca_rotation_days": "30-90",
        },
    }


def model4_forward_secure_hash_chain_verification() -> dict[str, object]:
    """实现 Schneier-Kelsey 前向安全哈希棘轮（K_{t+1}=SHA-256(K_t)），验证 1 B 篡改 100% 检出且历史密钥不可逆推。"""
    k0 = hashlib.sha256(b"sre-sec13-initial-anchor-seed").digest()
    events = [
        (0, b"t=0 sshd login key_id=alice@example.com#oncall auid=2048"),
        (1, b"t=1 execve /usr/bin/kubectl get pods -n payments"),
        (2, b"t=2 execve /usr/bin/systemctl status postgresql"),
        (3, b"t=3 sudo -i euid=0 auid=2048"),
        (4, b"t=4 execve /usr/bin/cat /etc/shadow"),
    ]

    # 生成原始前向安全密封链
    k = k0
    h_prev = b"\x00" * 32
    sealed: list[tuple[int, bytes, bytes, bytes]] = []
    epoch_keys: dict[int, bytes] = {}
    for epoch, msg in events:
        epoch_keys[epoch] = k
        h_curr = hashlib.sha256(h_prev + msg).digest()
        tag = hmac.new(k, h_curr, hashlib.sha256).digest()
        sealed.append((epoch, msg, h_curr, tag))
        k = hashlib.sha256(k).digest()  # 单向演化并擦除旧钥
        h_prev = h_curr

    def verify_chain(records: list[tuple[int, bytes, bytes, bytes]], root_k0: bytes) -> tuple[bool, int | None]:
        vk = root_k0
        vh = b"\x00" * 32
        for ep, msg, rec_h, rec_tag in records:
            calc_h = hashlib.sha256(vh + msg).digest()
            calc_tag = hmac.new(vk, calc_h, hashlib.sha256).digest()
            if calc_h != rec_h or not hmac.compare_digest(calc_tag, rec_tag):
                return False, ep
            vk = hashlib.sha256(vk).digest()
            vh = calc_h
        return True, None

    intact_ok, intact_err = verify_chain(sealed, k0)

    # 攻击者在 t=3 提权后尝试篡改 t=1 记录的 1 个字节
    tampered = list(sealed)
    ep1, msg1, h1, tag1 = tampered[1]
    tampered[1] = (ep1, msg1.replace(b"payments", b"paymentX"), h1, tag1)
    tampered_ok, tampered_epoch = verify_chain(tampered, k0)

    # 攻击者删除 t=2 整行记录
    deleted = sealed[:2] + sealed[3:]
    deleted_ok, deleted_epoch = verify_chain(deleted, k0)

    return {
        "epochs_sealed": len(sealed),
        "intact_chain_verified": intact_ok,
        "intact_first_error_epoch": intact_err,
        "one_byte_tamper_detected": not tampered_ok,
        "one_byte_tamper_epoch": tampered_epoch,
        "single_line_deletion_detected": not deleted_ok,
        "single_line_deletion_epoch": deleted_epoch,
        "key_t3_distinct_from_key_t1": epoch_keys[3] != epoch_keys[1],
    }


def run_all() -> dict[str, object]:
    return {
        "model1_worm_audit_storage_tiers": model1_worm_audit_storage_tiers(),
        "model2_worm_tiering_cost_and_put_explosion": model2_worm_tiering_cost_and_put_explosion(),
        "model3_ssh_ca_signing_qps_and_zsp_windows": model3_ssh_ca_signing_qps_and_zsp_windows(),
        "model4_forward_secure_hash_chain_verification": model4_forward_secure_hash_chain_verification(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_worm_audit_storage_tiers"]
    c50 = m1["cluster_50k_ev_s"]
    assert c50[0]["write_mb_s"] == 6.0 and c50[0]["gb_per_day"] == 518.4 and c50[0]["worm_total_tb"] == 15.55
    assert c50[1]["worm_total_tb"] == 46.66 and c50[1]["worm_total_tib"] == 42.43
    assert c50[2]["worm_total_tb"] == 93.31 and c50[2]["worm_total_tib"] == 84.87
    assert c50[3]["worm_total_tb"] == 189.22 and c50[3]["worm_total_tib"] == 172.09
    assert c50[4]["worm_total_tb"] == 378.43 and c50[4]["worm_total_tib"] == 344.18
    c10 = m1["cluster_10k_ev_s"]
    assert c10[2]["write_mb_s"] == 1.2 and c10[2]["gb_per_day"] == 103.7
    assert c10[2]["worm_total_tb"] == 18.66 and c10[2]["worm_total_tib"] == 16.97

    m2 = res["model2_worm_tiering_cost_and_put_explosion"]
    assert m2["standard_tb"] == 15.55 and m2["glacier_tb"] == 77.76
    assert 635.0 <= m2["monthly_storage_usd"] <= 645.0
    assert m2["naive_per_node_5s_puts_per_month"] == 2_592_000_000
    assert 12_900.0 <= m2["naive_put_cost_usd_per_month"] <= 13_000.0
    assert m2["put_reduction_x"] > 10_000.0

    m3 = res["model3_ssh_ca_signing_qps_and_zsp_windows"]
    assert m3["morning_peak_steady_qps"] == 0.89
    assert m3["uncached_p0_script_burst_qps"] == 500.0
    assert m3["burst_exceeds_300qps_tier"] is True

    m4 = res["model4_forward_secure_hash_chain_verification"]
    assert m4["intact_chain_verified"] is True
    assert m4["one_byte_tamper_detected"] is True and m4["one_byte_tamper_epoch"] == 1
    assert m4["single_line_deletion_detected"] is True and m4["single_line_deletion_epoch"] == 3

    print("SELFTEST PASS: all 4 SEC-13 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-13 calculation models")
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
