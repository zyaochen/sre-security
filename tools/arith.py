#!/usr/bin/env python3
"""Recompute the security engineering arithmetic used in the book (SEC-22 lists every formula).

  python3 tools/arith.py birthday 96 4294967296         # 96-bit AES-GCM nonce at 2^32 encryptions
  python3 tools/arith.py entropy 12 64 1e12             # 12-char alphabet=64 at 1 TH/s -> bits & years
  python3 tools/arith.py pqc_size 2200 2272 1460 10     # X25519+ML-KEM768 bytes, TCP segs & IW10 RTTs
  python3 tools/arith.py tls_cpu 10000 35 40 1.2 3.0    # 10k conn/s * 35us + 40Gbps AES-GCM @ 3GHz
  python3 tools/arith.py cert_window 2160 0.333333 6 5  # 90d (2160h) cert, 1/3 renew, 6h retry, 5m skew
  python3 tools/arith.py ocsp_storm 200000 99.5 500 200 # 200k hs/s, 99.5% stapling hit, 500*200 refresh
  python3 tools/arith.py kms_envelope 500000 4000 300 2 # 500k op/s, 4k pods, 300s DEK TTL, 2s cold boot
  python3 tools/arith.py jwt_window 300000 150000 300   # 300k users, 150k QPS, 300s JWT TTL -> IdP QPS
  python3 tools/arith.py spiffe_renew 50000 3600 0.5 30 # 50k pods, 1h SVID, 50% renew, 30s boot burst
  python3 tools/arith.py vault_lease 6000 2 900 3600    # 6k pods * 2 leases, 15m TTL, 1h max_ttl DDL/s
  python3 tools/arith.py base_rate 1e-6 0.99 0.0001 1e8 # Bayes PPV at p=1e-6, TPR=99%, FPR=0.01%
  python3 tools/arith.py ebpf_budget 2000000 350 64     # 2M events/s * 350ns across 64 cores -> CPU %
  python3 tools/arith.py audit_storage 50000 600 5 180  # 50k ev/s * 600B, 5x zstd, 180d WORM -> TB
  python3 tools/arith.py webhook_avail 4 0.999 10 50    # 4 serial Fail webhooks, 10s timeout * 50 QPS
  python3 tools/arith.py vuln_mttr 1.5 4000 1000 0.5    # 1.5h build/sign + 4k pods @ 1k/h + 0.5h bake
  python3 tools/arith.py redos 30 5 8                   # n=30 O(2^n) @ 5ns/step vs O(n) RE2 @ 8ns/B
  python3 tools/arith.py token_bucket 1000 500 3500     # 1000 RPS refill, 500 burst vs 3500 RPS surge
  python3 tools/arith.py tee_io 64 56 14 35             # 64 MiB over 56 GB/s PCIe + 14 GB/s TEE bounce
  python3 tools/arith.py weight_exfil 70 2 10 5         # 70B*2B weights, 10 Mbps egress cap, 5 GiB DLP
  python3 tools/arith.py llm_quota 256 4096 64 2000000  # 256 GPU slots, 4k tok @ 64 tok/s, 2M TPM cap
  python3 tools/arith.py worm_dwell 100 180 0.5 2 7 23  # 100 TB active, 180d WORM, 50% comp, 2%/d churn
  python3 tools/arith.py cleanroom_rto 90 0.5 3600 0.5 36 2 48 1  # 90d chain, 3.6TB scan, 36TB restore, 48h bake

Standard library only.
"""

import math
import sys

# --- Group 1: Cryptography & Nonce Bounds ---


def birthday_collision(bits, count, target_prob=2.0**-32):
    """Return (collision_prob, log2_prob, safe_max_count) for random `bits`-bit nonces."""
    b = int(bits)
    q = float(count)
    if b < 1 or q < 1.0 or not (0.0 < target_prob < 1.0):
        raise ValueError("bits >= 1, count >= 1, and target_prob in (0, 1) required")
    space = math.ldexp(1.0, b)
    if q >= space:
        prob = 1.0
    else:
        lam = (q * (q - 1.0)) / (2.0 * space)
        prob = -math.expm1(-lam)
    log2_p = math.log2(prob) if prob > 0.0 else float("-inf")
    safe_q = math.floor(math.sqrt(-2.0 * space * math.log1p(-target_prob)))
    return prob, log2_p, safe_q


def keyspace_entropy(length, alphabet_size, guesses_per_sec):
    """Return (entropy_bits, mean_crack_seconds, mean_crack_years) for uniform random secrets."""
    ln = int(length)
    alpha = int(alphabet_size)
    rate = float(guesses_per_sec)
    if ln < 1 or alpha < 2 or rate <= 0.0:
        raise ValueError(
            "length >= 1, alphabet_size >= 2, and guesses_per_sec > 0 required"
        )
    bits = ln * math.log2(alpha)
    mean_s = math.pow(2.0, bits - 1.0) / rate
    mean_yrs = mean_s / (365.25 * 86400.0)
    return bits, mean_s, mean_yrs


def pqc_handshake_size(base_hs_bytes, pqc_extra_bytes, mss_bytes=1460, iw_segments=10):
    """Return (total_bytes, amp_factor, tcp_segments, extra_iw_rtts) for hybrid PQC handshakes."""
    base = int(base_hs_bytes)
    extra = int(pqc_extra_bytes)
    mss = int(mss_bytes)
    iw = int(iw_segments)
    if base <= 0 or extra < 0 or mss <= 0 or iw < 1:
        raise ValueError(
            "base_hs_bytes > 0, pqc_extra_bytes >= 0, mss > 0, iw >= 1 required"
        )
    total = base + extra
    amp = total / float(base)
    segs = math.ceil(total / mss)
    extra_rtts = max(0, math.ceil(segs / iw) - 1)
    return total, amp, segs, extra_rtts


# --- Group 2: TLS/PKI & Rotation Math ---


def tls_cpu_budget(new_conn_qps, sign_us, throughput_gbps, aead_cpb=1.2, core_ghz=3.0):
    """Return (handshake_cores, record_cores, total_cores) for TLS termination."""
    if (
        new_conn_qps < 0
        or sign_us < 0
        or throughput_gbps < 0
        or aead_cpb < 0
        or core_ghz <= 0
    ):
        raise ValueError("non-negative rates/costs and core_ghz > 0 required")
    hs_cores = new_conn_qps * (sign_us / 1e6)
    bytes_s = throughput_gbps * 1e9 / 8.0
    rec_cores = (bytes_s * aead_cpb) / (core_ghz * 1e9)
    return hs_cores, rec_cores, hs_cores + rec_cores


def cert_renewal_window(
    lifetime_hours,
    renew_left_frac=1.0 / 3.0,
    retry_interval_hours=6.0,
    clock_skew_min=5.0,
):
    """Return (renew_at_h, outage_margin_h, max_retries) before certificate notAfter."""
    if (
        lifetime_hours <= 0
        or not (0.0 < renew_left_frac < 1.0)
        or retry_interval_hours <= 0
        or clock_skew_min < 0
    ):
        raise ValueError(
            "invalid certificate lifetime, renew_left_frac, retry, or skew"
        )
    renew_at_h = lifetime_hours * (1.0 - renew_left_frac)
    margin_h = max(0.0, lifetime_hours * renew_left_frac - (clock_skew_min / 60.0))
    retries = math.floor(margin_h / retry_interval_hours)
    return renew_at_h, margin_h, retries


def ocsp_responder_qps(
    handshake_qps, stapling_hit_pct, edge_nodes=0, certs=1, refresh_s=3600.0
):
    """Return (leak_qps, staple_refresh_qps, total_qps, reduction_factor) at CA OCSP responder."""
    if (
        handshake_qps <= 0
        or not (0.0 <= stapling_hit_pct <= 100.0)
        or edge_nodes < 0
        or certs < 0
        or refresh_s <= 0
    ):
        raise ValueError("invalid OCSP stapling or fleet refresh parameters")
    leak_qps = handshake_qps * (1.0 - stapling_hit_pct / 100.0)
    refresh_qps = (edge_nodes * certs) / float(refresh_s)
    total_qps = leak_qps + refresh_qps
    reduction = handshake_qps / total_qps if total_qps > 0 else float("inf")
    return leak_qps, refresh_qps, total_qps, reduction


def kms_envelope_qps(
    crypto_ops_per_s, instances, dek_ttl_s, cold_window_s=2.0, kms_quota_qps=1500.0
):
    """Return (steady_qps, reduction_factor, cold_burst_qps, quota_util_pct) for DEK caching."""
    if (
        crypto_ops_per_s <= 0
        or instances < 1
        or dek_ttl_s <= 0
        or cold_window_s <= 0
        or kms_quota_qps <= 0
    ):
        raise ValueError(
            "positive crypto_ops, instances >= 1, TTL, window, and quota required"
        )
    steady_qps = min(float(crypto_ops_per_s), instances / float(dek_ttl_s))
    reduction = crypto_ops_per_s / steady_qps
    cold_burst = instances / float(cold_window_s)
    quota_pct = (cold_burst / kms_quota_qps) * 100.0
    return steady_qps, reduction, cold_burst, quota_pct


# --- Group 3: Identity, Tokens & Vault ---


def jwt_token_tradeoff(
    active_users, req_qps, access_ttl_s, verifier_nodes=200, jwks_ttl_s=600.0
):
    """Return (mean_exposure_s, idp_control_qps, qps_reduction_vs_introspection)."""
    if (
        active_users < 0
        or req_qps <= 0
        or access_ttl_s <= 0
        or verifier_nodes < 0
        or jwks_ttl_s <= 0
    ):
        raise ValueError("invalid JWT user, QPS, or TTL parameters")
    mean_exp = access_ttl_s / 2.0
    idp_qps = (active_users / float(access_ttl_s)) + (
        verifier_nodes / float(jwks_ttl_s)
    )
    reduction = req_qps / idp_qps if idp_qps > 0 else float("inf")
    return mean_exp, idp_qps, reduction


def spiffe_svid_renewal(workloads, svid_ttl_s, renew_at_frac=0.5, sync_burst_s=30.0):
    """Return (renew_every_s, steady_sign_qps, sync_burst_qps) for SPIRE SVID rotation."""
    if (
        workloads < 1
        or svid_ttl_s <= 0
        or not (0.0 < renew_at_frac < 1.0)
        or sync_burst_s <= 0
    ):
        raise ValueError(
            "workloads >= 1, svid_ttl_s > 0, renew_at_frac in (0,1), burst > 0"
        )
    renew_every = svid_ttl_s * renew_at_frac
    steady_qps = workloads / float(renew_every)
    burst_qps = workloads / float(sync_burst_s)
    return renew_every, steady_qps, burst_qps


def vault_dynamic_leases(
    pods, leases_per_pod, lease_ttl_s, max_ttl_s=3600.0, renew_frac=2.0 / 3.0
):
    """Return (active_leases, lease_renew_qps, db_ddl_per_s) for dynamic DB credentials."""
    if (
        pods < 1
        or leases_per_pod < 1
        or lease_ttl_s <= 0
        or max_ttl_s < lease_ttl_s
        or not (0.0 < renew_frac < 1.0)
    ):
        raise ValueError(
            "invalid Vault pod, lease TTL, max_ttl, or renew_frac parameters"
        )
    active = int(pods) * int(leases_per_pod)
    renew_qps = active / (lease_ttl_s * renew_frac)
    ddl_qps = (2.0 * active) / float(max_ttl_s)
    return active, renew_qps, ddl_qps


# --- Group 4: Host, Detection & Bayes False Positives ---


def bayes_alert_precision(base_rate, tpr, fpr, events_per_day=1e8):
    """Return (ppv_precision, true_alerts_day, false_alerts_day) under Axelsson's base-rate rule."""
    if (
        not (0.0 < base_rate < 1.0)
        or not (0.0 < tpr <= 1.0)
        or not (0.0 <= fpr < 1.0)
        or events_per_day <= 0
    ):
        raise ValueError(
            "base_rate in (0,1), tpr in (0,1], fpr in [0,1), events > 0 required"
        )
    tp = events_per_day * base_rate * tpr
    fp = events_per_day * (1.0 - base_rate) * fpr
    ppv = tp / (tp + fp)
    return ppv, tp, fp


def ebpf_cpu_overhead(events_per_sec, hook_ns, num_cores):
    """Return (cores_used, node_cpu_pct, max_events_at_2pct_budget) for eBPF/LSM hooks."""
    if events_per_sec < 0 or hook_ns <= 0 or num_cores < 1:
        raise ValueError(
            "events_per_sec >= 0, hook_ns > 0, and num_cores >= 1 required"
        )
    cores = (events_per_sec * hook_ns) / 1e9
    pct = (cores / float(num_cores)) * 100.0
    cap_2pct = (0.02 * num_cores * 1e9) / hook_ns
    return cores, pct, cap_2pct


def audit_worm_storage(events_per_sec, raw_bytes, compression_ratio, retention_days):
    """Return (comp_mb_s, daily_gb, retention_tb, retention_tib) for WORM audit logs."""
    if (
        events_per_sec <= 0
        or raw_bytes <= 0
        or compression_ratio < 1.0
        or retention_days <= 0
    ):
        raise ValueError(
            "positive event rate/size/retention and compression_ratio >= 1 required"
        )
    comp_bytes_s = (events_per_sec * raw_bytes) / float(compression_ratio)
    comp_mb_s = comp_bytes_s / 1e6
    daily_bytes = comp_bytes_s * 86400.0
    total_bytes = daily_bytes * retention_days
    return comp_mb_s, daily_bytes / 1e9, total_bytes / 1e12, total_bytes / (1024.0**4)


# --- Group 5: K8s Control Plane & Supply Chain ---


def webhook_chain_risk(
    num_webhooks, single_avail, timeout_s=10.0, admission_qps=50.0, max_inflight=200
):
    """Return (chain_avail, blocked_inflight, inflight_saturation_pct) for admission webhooks."""
    n = int(num_webhooks)
    if (
        n < 1
        or not (0.0 < single_avail <= 1.0)
        or timeout_s <= 0
        or admission_qps < 0
        or max_inflight < 1
    ):
        raise ValueError(
            "invalid webhook count, availability, timeout, or inflight cap"
        )
    chain_avail = single_avail**n
    blocked = admission_qps * timeout_s
    sat_pct = (blocked / float(max_inflight)) * 100.0
    return chain_avail, blocked, sat_pct


def supply_chain_mttr(detect_sign_h, total_workloads, rollout_per_h, canary_bake_h=0.5):
    """Return (rollout_h, total_mttr_h, mean_exposure_h) across SBOM/SLSA rebuild & canary."""
    if (
        detect_sign_h < 0
        or total_workloads <= 0
        or rollout_per_h <= 0
        or canary_bake_h < 0
    ):
        raise ValueError(
            "non-negative detect/bake hours and positive workloads/rate required"
        )
    sweep_h = total_workloads / float(rollout_per_h)
    rollout_h = canary_bake_h + sweep_h
    total_h = detect_sign_h + rollout_h
    mean_exp_h = detect_sign_h + canary_bake_h + 0.5 * sweep_h
    return rollout_h, total_h, mean_exp_h


# --- Group 6: Edge WAF, Rate Limiting & ReDoS ---


def redos_blowup(input_len, step_ns=5.0, linear_ns_per_byte=8.0):
    """Return (backtrack_s, linear_us, slowdown_factor) for O(2^n) NFA vs O(n) DFA/Thompson NFA."""
    n = int(input_len)
    if n < 1 or step_ns <= 0 or linear_ns_per_byte <= 0:
        raise ValueError("input_len >= 1 and positive step/linear ns costs required")
    bt_ns = math.pow(2.0, n) * step_ns
    lin_ns = n * linear_ns_per_byte
    return bt_ns / 1e9, lin_ns / 1e3, bt_ns / lin_ns


def token_bucket_sizing(refill_rps, burst_tokens, incoming_rps):
    """Return (burst_absorb_s, steady_drop_pct, steady_allowed_rps) under traffic surge."""
    if refill_rps <= 0 or burst_tokens < 0 or incoming_rps < 0:
        raise ValueError(
            "refill_rps > 0 and non-negative burst_tokens / incoming_rps required"
        )
    if incoming_rps <= refill_rps:
        return float("inf"), 0.0, float(incoming_rps)
    excess = incoming_rps - refill_rps
    absorb_s = burst_tokens / float(excess)
    drop_pct = (excess / float(incoming_rps)) * 100.0
    return absorb_s, drop_pct, float(refill_rps)


# --- Group 7: Confidential Computing & AI Guardrails ---


def tee_io_overhead(payload_mib, raw_pcie_gb_s, bounce_crypto_gb_s, setup_us=35.0):
    """Return (native_ms, tee_ms, eff_gb_s, slowdown_x) for SWIOTLB bounce + TEE AEAD copy."""
    if (
        payload_mib <= 0
        or raw_pcie_gb_s <= 0
        or bounce_crypto_gb_s <= 0
        or setup_us < 0
    ):
        raise ValueError(
            "positive payload/bandwidths and non-negative setup_us required"
        )
    n_bytes = payload_mib * (1024.0**2)
    native_ms = (n_bytes / (raw_pcie_gb_s * 1e9)) * 1000.0
    bounce_ms = (n_bytes / (bounce_crypto_gb_s * 1e9)) * 1000.0
    tee_ms = (setup_us / 1000.0) + bounce_ms + native_ms
    eff_gb_s = (n_bytes / 1e9) / (tee_ms / 1000.0)
    return native_ms, tee_ms, eff_gb_s, tee_ms / native_ms


def weight_exfil_window(params_billions, bytes_per_param, egress_mbps, alert_gib=5.0):
    """Return (weight_gb, exfil_hours, alert_minutes, leaked_pct_at_alert) under egress cap."""
    if (
        params_billions <= 0
        or bytes_per_param <= 0
        or egress_mbps <= 0
        or alert_gib <= 0
    ):
        raise ValueError("positive model size, egress_mbps, and alert_gib required")
    total_bytes = params_billions * 1e9 * bytes_per_param
    total_gib = total_bytes / (1024.0**3)
    exfil_h = (total_bytes * 8.0) / (egress_mbps * 1e6) / 3600.0
    alert_min = (alert_gib * (1024.0**3) * 8.0) / (egress_mbps * 1e6) / 60.0
    leaked_pct = min(100.0, (alert_gib / total_gib) * 100.0)
    return total_bytes / 1e9, exfil_h, alert_min, leaked_pct


def llm_tenant_quota(
    total_gpu_slots,
    avg_req_tokens,
    decode_tok_per_s,
    tenant_tpm_limit,
    prefill_ms=400.0,
):
    """Return (slot_hold_s, tenant_max_rps, tenant_concurrent_slots, cluster_slot_pct)."""
    if (
        total_gpu_slots < 1
        or avg_req_tokens <= 0
        or decode_tok_per_s <= 0
        or tenant_tpm_limit <= 0
        or prefill_ms < 0
    ):
        raise ValueError(
            "invalid GPU slot, token length, decode speed, or TPM parameters"
        )
    hold_s = (prefill_ms / 1000.0) + (avg_req_tokens / float(decode_tok_per_s))
    max_rps = (tenant_tpm_limit / 60.0) / float(avg_req_tokens)
    slots = max_rps * hold_s
    share_pct = (slots / float(total_gpu_slots)) * 100.0
    return hold_s, max_rps, slots, share_pct


# --- Group 8: Cyber Resilience, WORM Vaults & Clean-Room Recovery (SEC-23) ---


def worm_dwell_budget(
    active_tb,
    retention_days,
    compression_ratio=0.50,
    daily_churn_pct=2.0,
    triage_days=7.0,
    usd_per_tb_month=23.0,
):
    """Return (vault_tb, monthly_usd, max_dwell_days, ratio_vs_30d) for WORM vault sizing."""
    if (
        active_tb <= 0
        or retention_days <= 0
        or not (0.0 < compression_ratio <= 1.0)
        or daily_churn_pct < 0
        or triage_days < 0
        or usd_per_tb_month < 0
    ):
        raise ValueError(
            "active_tb > 0, retention_days > 0, compression in (0, 1], and non-negative churn/triage/price required"
        )
    base_tb = active_tb * compression_ratio
    daily_net_tb = active_tb * (daily_churn_pct / 100.0) * compression_ratio
    vault_tb = base_tb + daily_net_tb * retention_days
    vault_30d_tb = base_tb + daily_net_tb * 30.0
    ratio_vs_30d = vault_tb / vault_30d_tb
    monthly_usd = vault_tb * usd_per_tb_month
    max_dwell_days = max(0.0, retention_days - triage_days)
    return vault_tb, monthly_usd, max_dwell_days, ratio_vs_30d


def cleanroom_binary_rto(
    chain_days,
    mount_h=0.5,
    scan_gb=3600.0,
    scan_gb_s=0.5,
    restore_tb=36.0,
    restore_gb_s=2.0,
    bake_h=48.0,
    workers=1,
):
    """Return (probe_rounds, search_h, restore_h, total_rto_h, total_rto_d) for IRE recovery."""
    n = int(chain_days)
    w = int(workers)
    if (
        n < 1
        or mount_h < 0
        or scan_gb < 0
        or scan_gb_s <= 0
        or restore_tb < 0
        or restore_gb_s <= 0
        or bake_h < 0
        or w < 1
    ):
        raise ValueError(
            "chain_days >= 1, workers >= 1, positive throughputs, and non-negative durations/volumes required"
        )
    rounds = 0
    span = 1
    branch = w + 1
    while span < n + 1:
        span *= branch
        rounds += 1
    probe_h = mount_h + scan_gb / (scan_gb_s * 3600.0)
    search_h = rounds * probe_h
    restore_h = (restore_tb * 1000.0) / (restore_gb_s * 3600.0)
    total_h = search_h + restore_h + bake_h
    return rounds, search_h, restore_h, total_h, total_h / 24.0


def run(cmd, a):
    f = [float(x) for x in a]
    if cmd == "birthday":
        tp = f[2] if len(f) > 2 else 2.0**-32
        prob, lg2, qmax = birthday_collision(int(f[0]), f[1], tp)
        return f"collision prob {prob:.3e} (2^{lg2:.2f}), safe limit q_max={qmax:,}"
    if cmd == "entropy":
        bits, sec, yrs = keyspace_entropy(int(f[0]), int(f[1]), f[2])
        return f"entropy {bits:.2f} bits, mean crack {sec:.3e} s ({yrs:.2f} years)"
    if cmd == "pqc_size":
        mss = int(f[2]) if len(f) > 2 else 1460
        iw = int(f[3]) if len(f) > 3 else 10
        tot, amp, segs, rtts = pqc_handshake_size(int(f[0]), int(f[1]), mss, iw)
        return (
            f"total {tot} B ({amp:.2f}x), {segs} TCP segments, +{rtts} extra IW{iw} RTT"
        )
    if cmd == "tls_cpu":
        cpb = f[3] if len(f) > 3 else 1.2
        ghz = f[4] if len(f) > 4 else 3.0
        hs, rec, tot = tls_cpu_budget(f[0], f[1], f[2], cpb, ghz)
        return (
            f"handshake {hs:.2f} cores + AEAD record {rec:.2f} cores = {tot:.2f} cores"
        )
    if cmd == "cert_window":
        frac = f[1] if len(f) > 1 else 1.0 / 3.0
        retry = f[2] if len(f) > 2 else 6.0
        skew = f[3] if len(f) > 3 else 5.0
        ren, mar, nret = cert_renewal_window(f[0], frac, retry, skew)
        return f"renew at {ren:.1f} h, margin {mar:.2f} h, {nret} retries before expiry"
    if cmd == "ocsp_storm":
        nodes = int(f[2]) if len(f) > 2 else 0
        certs = int(f[3]) if len(f) > 3 else 1
        ref_s = f[4] if len(f) > 4 else 3600.0
        leak, ref_q, tot, red = ocsp_responder_qps(f[0], f[1], nodes, certs, ref_s)
        return f"responder {tot:.1f} QPS (leak {leak:.1f} + staple {ref_q:.2f}), {red:.1f}x reduction"
    if cmd == "kms_envelope":
        cw = f[3] if len(f) > 3 else 2.0
        quota = f[4] if len(f) > 4 else 1500.0
        st, red, burst, qpct = kms_envelope_qps(f[0], f[1], f[2], cw, quota)
        return f"steady {st:.2f} QPS ({red:,.0f}x lower), cold burst {burst:.0f} QPS ({qpct:.1f}% quota)"
    if cmd == "jwt_window":
        vn = int(f[3]) if len(f) > 3 else 200
        jttl = f[4] if len(f) > 4 else 600.0
        exp, idp, red = jwt_token_tradeoff(f[0], f[1], f[2], vn, jttl)
        return f"mean exposure {exp:.1f} s, IdP {idp:.2f} QPS ({red:.1f}x vs introspection)"
    if cmd == "spiffe_renew":
        frac = f[2] if len(f) > 2 else 0.5
        bs = f[3] if len(f) > 3 else 30.0
        every, st, burst = spiffe_svid_renewal(f[0], f[1], frac, bs)
        return f"renew every {every:.0f} s, steady {st:.2f} sign/s, boot burst {burst:.1f} sign/s"
    if cmd == "vault_lease":
        mttl = f[3] if len(f) > 3 else 3600.0
        rfrac = f[4] if len(f) > 4 else 2.0 / 3.0
        act, rqps, ddl = vault_dynamic_leases(int(f[0]), int(f[1]), f[2], mttl, rfrac)
        return f"active leases {act:,}, renew {rqps:.2f} QPS, DB role DDL {ddl:.2f}/s"
    if cmd == "base_rate":
        ev = f[3] if len(f) > 3 else 1e8
        ppv, tp, fp = bayes_alert_precision(f[0], f[1], f[2], ev)
        return f"PPV precision {ppv:.2%} (TP {tp:.1f}/day vs FP {fp:,.1f}/day)"
    if cmd == "ebpf_budget":
        cores, pct, cap = ebpf_cpu_overhead(f[0], f[1], int(f[2]))
        return f"eBPF {cores:.2f} cores ({pct:.2f}% node CPU), 2% cap = {cap:,.0f} events/s"
    if cmd == "audit_storage":
        mb_s, day_gb, tb, tib = audit_worm_storage(f[0], f[1], f[2], f[3])
        return f"write {mb_s:.2f} MB/s, {day_gb:.1f} GB/day, WORM total {tb:.2f} TB ({tib:.2f} TiB)"
    if cmd == "webhook_avail":
        to_s = f[2] if len(f) > 2 else 10.0
        aqps = f[3] if len(f) > 3 else 50.0
        mif = int(f[4]) if len(f) > 4 else 200
        av, blk, sat = webhook_chain_risk(int(f[0]), f[1], to_s, aqps, mif)
        return f"chain avail {av:.4%}, hung inflight {blk:.0f} ({sat:.1f}% of API server cap)"
    if cmd == "vuln_mttr":
        bake = f[3] if len(f) > 3 else 0.5
        rh, tot, mexp = supply_chain_mttr(f[0], f[1], f[2], bake)
        return f"rollout {rh:.2f} h, full MTTR {tot:.2f} h, mean fleet exposure {mexp:.2f} h"
    if cmd == "redos":
        sns = f[1] if len(f) > 1 else 5.0
        lns = f[2] if len(f) > 2 else 8.0
        bts, lus, slow = redos_blowup(int(f[0]), sns, lns)
        return f"backtrack {bts:.4f} s vs linear {lus:.3f} us ({slow:,.0f}x slowdown)"
    if cmd == "token_bucket":
        ab, drop, alw = token_bucket_sizing(f[0], f[1], f[2])
        ab_str = "inf" if math.isinf(ab) else f"{ab:.3f} s"
        return (
            f"burst absorbed {ab_str}, steady drop {drop:.2f}%, allowed {alw:.1f} RPS"
        )
    if cmd == "tee_io":
        su = f[3] if len(f) > 3 else 35.0
        nms, tms, ebw, slow = tee_io_overhead(f[0], f[1], f[2], su)
        return f"native {nms:.3f} ms vs TEE {tms:.3f} ms ({slow:.2f}x), effective {ebw:.2f} GB/s"
    if cmd == "weight_exfil":
        agib = f[3] if len(f) > 3 else 5.0
        wgb, exh, amin, lpct = weight_exfil_window(f[0], f[1], f[2], agib)
        return f"weights {wgb:.1f} GB, full exfil {exh:.2f} h, DLP alert at {amin:.1f} min ({lpct:.2f}% leaked)"
    if cmd == "llm_quota":
        pms = f[4] if len(f) > 4 else 400.0
        hs, rps, sl, spct = llm_tenant_quota(int(f[0]), f[1], f[2], f[3], pms)
        return f"hold {hs:.2f} s, max {rps:.2f} RPS, {sl:.1f} slots ({spct:.1f}% of cluster)"
    if cmd == "worm_dwell":
        comp = f[2] if len(f) > 2 else 0.50
        churn = f[3] if len(f) > 3 else 2.0
        triage = f[4] if len(f) > 4 else 7.0
        price = f[5] if len(f) > 5 else 23.0
        vtb, musd, mdwell, r30 = worm_dwell_budget(
            f[0], f[1], comp, churn, triage, price
        )
        return f"vault {vtb:.1f} TB ({r30:.2f}x vs 30d), {musd:,.1f} USD/mo, max survivable dwell {mdwell:.1f} d"
    if cmd == "cleanroom_rto":
        mh = f[1] if len(f) > 1 else 0.5
        sgb = f[2] if len(f) > 2 else 3600.0
        sgbs = f[3] if len(f) > 3 else 0.5
        rtb = f[4] if len(f) > 4 else 36.0
        rgbs = f[5] if len(f) > 5 else 2.0
        bh = f[6] if len(f) > 6 else 48.0
        wk = int(f[7]) if len(f) > 7 else 1
        rds, sh, rh, th, td = cleanroom_binary_rto(
            int(f[0]), mh, sgb, sgbs, rtb, rgbs, bh, wk
        )
        return f"{rds} rounds (search {sh:.1f} h) + restore {rh:.1f} h + bake {bh:.1f} h = {th:.1f} h ({td:.2f} d)"
    raise KeyError(cmd)


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    try:
        print(run(argv[0], argv[1:]))
    except KeyError:
        print(f"unknown command {argv[0]!r}\n{__doc__}")
        return 2
    except (IndexError, ValueError, ZeroDivisionError) as e:
        print(f"bad arguments for {argv[0]}: {e}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
