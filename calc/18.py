#!/usr/bin/env python3
"""SEC-18 calculation models: GPU TEE PCIe bounce vs TEE-I/O, LLM decode & weight load, SHA-384 RTMR chain, and SWIOTLB/RMP checks.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/18-confidential-computing-gpu.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys


def _tee_io_point(payload_mib: float, pcie_gb_s: float, bounce_gb_s: float, setup_us: float) -> dict[str, float]:
    n_bytes = payload_mib * 1024.0 * 1024.0
    t_native_s = n_bytes / (pcie_gb_s * 1e9)
    t_tee_s = (setup_us * 1e-6) + (n_bytes / (bounce_gb_s * 1e9)) + t_native_s
    b_eff_gb_s = (n_bytes / t_tee_s) / 1e9
    return {
        "payload_mib": payload_mib,
        "native_ms": round(t_native_s * 1e3, 3),
        "tee_ms": round(t_tee_s * 1e3, 3),
        "slowdown_x": round(t_tee_s / t_native_s, 2),
        "effective_gb_s": round(b_eff_gb_s, 2),
    }


def model1_tee_io_h100_vs_b200_curve(
    pcie_gb_s: float = 56.0,
) -> dict[str, object]:
    """复算 H100 弹跳缓冲（14 GB/s 示意与 4 GB/s 白皮书保守值）vs Blackwell B200 TEE-I/O（900 GB/s）六档载荷曲线。"""
    payloads = (0.0625, 1.0, 4.0, 16.0, 64.0, 256.0)
    h100_14 = [_tee_io_point(m, pcie_gb_s, 14.0, 35.0) for m in payloads]
    b200_900 = [_tee_io_point(m, pcie_gb_s, 900.0, 5.0) for m in payloads]
    h100_whitepaper_4 = _tee_io_point(64.0, pcie_gb_s, 4.0, 35.0)
    harmonic_ceiling_h100 = 1.0 / ((1.0 / 14.0) + (1.0 / pcie_gb_s))
    return {
        "h100_harmonic_ceiling_gb_s": round(harmonic_ceiling_h100, 2),
        "h100_14gb_s_curve": h100_14,
        "h100_whitepaper_4gb_s_at_64mib": h100_whitepaper_4,
        "b200_tee_io_curve": b200_900,
    }


def model2_llm_decode_and_weight_cold_load(
    weights_gb: float = 140.0,
    h100_eff_gb_s: float = 11.13,
    b200_eff_gb_s: float = 52.51,
    dual_h100_nvl_hbm_tb_s: float = 7.8,
    decode_token_transfer_ms: float = 0.041,
) -> dict[str, float]:
    """核算 140 GB 70B 权重冷加载耗时（H100 12.58 s vs B200 2.67 s）与单步解码 HBM 扫描中的弹跳占比。"""
    h100_load_s = weights_gb / h100_eff_gb_s
    b200_load_s = weights_gb / b200_eff_gb_s
    step_hbm_ms = (weights_gb / (dual_h100_nvl_hbm_tb_s * 1e3)) * 1e3
    bounce_share_pct = (decode_token_transfer_ms / step_hbm_ms) * 100.0
    return {
        "h100_140gb_cold_load_s": round(h100_load_s, 2),
        "b200_140gb_cold_load_s": round(b200_load_s, 2),
        "b200_cold_load_speedup_x": round(h100_load_s / b200_load_s, 2),
        "dual_h100_fp16_step_hbm_ms": round(step_hbm_ms, 2),
        "decode_64kib_bounce_share_pct": round(bounce_share_pct, 2),
        "arxiv_2409_llama31_70b_4bit_overhead_pct": -0.13,
        "arxiv_2409_llama31_14b_4bit_overhead_pct": 4.58,
        "arxiv_2409_llama31_8b_4bit_overhead_pct": 6.85,
    }


def model3_measured_boot_sha384_rtmr_chain() -> dict[str, object]:
    """模拟 SHA-384 单向 RTMR 扩展链与 ReportData=SHA-512(Nonce || JWK(pk_eph)) 绑定，验证 1-bit 篡改雪崩失配。"""
    def extend_chain(artifacts: list[bytes]) -> bytes:
        rtmr = b"\x00" * 48  # 384-bit initial register
        for art in artifacts:
            art_hash = hashlib.sha384(art).digest()
            rtmr = hashlib.sha384(rtmr + art_hash).digest()
        return rtmr

    golden_artifacts = [
        b"TDVF-OVMF-2025.06-signed",
        b"UKI:vmlinuz-6.8+cmdline:ro root=/dev/dm-0 quiet",
        b"initramfs+dm-verity-root-hash=9a8b7c6d",
        b"agent-policy.rego:ExecProcessRequest=false",
    ]
    tampered_artifacts = list(golden_artifacts)
    # 篡改 cmdline 1 个字符（加调试参数）
    tampered_artifacts[1] = b"UKI:vmlinuz-6.8+cmdline:ro root=/dev/dm-0 quieu"

    golden_digest = extend_chain(golden_artifacts)
    tampered_digest = extend_chain(tampered_artifacts)

    nonce_64b = hashlib.sha512(b"rats-fresh-nonce-60s").digest()
    pk_eph = b'{"kty":"RSA","n":"ephemeral-cvm-key"}'
    report_data_64b = hashlib.sha512(nonce_64b + pk_eph).digest()

    return {
        "rtmr_digest_bytes": len(golden_digest),
        "report_data_bytes": len(report_data_64b),
        "nonce_bytes": len(nonce_64b),
        "one_char_cmdline_tamper_detected": golden_digest != tampered_digest,
        "golden_rtmr_prefix": golden_digest.hex()[:16],
        "tampered_rtmr_prefix": tampered_digest.hex()[:16],
        "ear_token_ttl_s": 300,
    }


def model4_swiotlb_auto_sizing_and_rmp_check() -> dict[str, object]:
    """核算 Linux CVM SWIOTLB 6% 自动分配（64 MiB–1 GiB）边界，以及 AMD SEV-SNP RMP 反向映射表防重映射判定。"""
    def swiotlb_auto_mib(vm_gib: float) -> float:
        raw = vm_gib * 1024.0 * 0.06
        return min(1024.0, max(64.0, raw))

    def rmp_check(
        rmp_asid: int,
        current_asid: int,
        rmp_gpa: int,
        access_gpa: int,
        validated: int,
    ) -> bool:
        return rmp_asid == current_asid and rmp_gpa == access_gpa and validated == 1

    return {
        "swiotlb_min_64mib_slabs_2kib": (64 * 1024 * 1024) // 2048,
        "swiotlb_auto_at_1gib_vm_mib": round(swiotlb_auto_mib(1.0), 1),
        "swiotlb_auto_at_16gib_vm_mib": round(swiotlb_auto_mib(16.0), 1),
        "swiotlb_auto_at_32gib_vm_mib": round(swiotlb_auto_mib(32.0), 1),
        "explicit_512mib_shrinks_above_vm_gib": round((512.0 / 0.06) / 1024.0, 2),
        "rmp_legitimate_private_access": rmp_check(7, 7, 0x1000, 0x1000, 1),
        "rmp_blocks_severed_npt_remap": not rmp_check(7, 7, 0x2000, 0x1000, 1),
        "rmp_blocks_unvalidated_page": not rmp_check(7, 7, 0x1000, 0x1000, 0),
    }


def run_all() -> dict[str, object]:
    return {
        "model1_tee_io_h100_vs_b200_curve": model1_tee_io_h100_vs_b200_curve(),
        "model2_llm_decode_and_weight_cold_load": model2_llm_decode_and_weight_cold_load(),
        "model3_measured_boot_sha384_rtmr_chain": model3_measured_boot_sha384_rtmr_chain(),
        "model4_swiotlb_auto_sizing_and_rmp_check": model4_swiotlb_auto_sizing_and_rmp_check(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_tee_io_h100_vs_b200_curve"]
    assert m1["h100_harmonic_ceiling_gb_s"] == 11.2
    h100 = m1["h100_14gb_s_curve"]
    assert h100[0]["native_ms"] == 0.001 and h100[0]["tee_ms"] == 0.041 and h100[0]["slowdown_x"] == 34.91 and h100[0]["effective_gb_s"] == 1.6
    assert h100[1]["effective_gb_s"] == 8.15
    assert h100[2]["effective_gb_s"] == 10.24
    assert h100[3]["effective_gb_s"] == 10.94
    assert h100[4]["native_ms"] == 1.198 and h100[4]["tee_ms"] == 6.027 and h100[4]["slowdown_x"] == 5.03 and h100[4]["effective_gb_s"] == 11.13
    assert h100[5]["effective_gb_s"] == 11.18
    wp4 = m1["h100_whitepaper_4gb_s_at_64mib"]
    assert round(wp4["tee_ms"], 1) == 18.0 and wp4["effective_gb_s"] == 3.73
    b200 = m1["b200_tee_io_curve"]
    assert b200[0]["effective_gb_s"] == 10.5
    assert b200[1]["effective_gb_s"] == 42.13
    assert b200[2]["effective_gb_s"] == 49.6
    assert b200[3]["effective_gb_s"] == 51.9
    assert b200[4]["tee_ms"] == 1.278 and b200[4]["slowdown_x"] == 1.07 and b200[4]["effective_gb_s"] == 52.51
    assert b200[5]["effective_gb_s"] == 52.67

    m2 = res["model2_llm_decode_and_weight_cold_load"]
    assert m2["h100_140gb_cold_load_s"] == 12.58
    assert m2["b200_140gb_cold_load_s"] == 2.67
    assert 17.5 <= m2["dual_h100_fp16_step_hbm_ms"] <= 18.5
    assert m2["decode_64kib_bounce_share_pct"] < 0.5

    m3 = res["model3_measured_boot_sha384_rtmr_chain"]
    assert m3["rtmr_digest_bytes"] == 48 and m3["report_data_bytes"] == 64
    assert m3["one_char_cmdline_tamper_detected"] is True

    m4 = res["model4_swiotlb_auto_sizing_and_rmp_check"]
    assert m4["swiotlb_min_64mib_slabs_2kib"] == 32_768
    assert m4["swiotlb_auto_at_32gib_vm_mib"] == 1024.0
    assert m4["rmp_legitimate_private_access"] is True
    assert m4["rmp_blocks_severed_npt_remap"] is True
    assert m4["rmp_blocks_unvalidated_page"] is True

    print("SELFTEST PASS: all 4 SEC-18 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-18 calculation models")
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
