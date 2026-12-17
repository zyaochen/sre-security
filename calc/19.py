#!/usr/bin/env python3
"""SEC-19 calculation models: Weight exfil & DLP cutoff, safetensors 5 invariants, streaming GPU decrypt chunks, and pickle static audit.

All 4 models use pure Python stdlib and match the formulas, tables, and figures in
book/19-model-supply-weight-security.md.
"""
from __future__ import annotations

import argparse
import json
import math
import pickle
import pickletools
import struct
import sys


def model1_weight_exfil_bandwidth_and_dlp_cutoff(
    bytes_per_param: int = 2,
    dlp_alert_gib: float = 5.0,
) -> list[dict[str, float | int | str]]:
    """复算 70B/405B/1000B（BF16）在 10–10,000 Mbps 出口限速下的全量拖库时长与 5 GiB DLP 熔断泄露比。"""
    cases = [
        ("70B BF16 @ 10 Mbps 审批摆渡口", 70.0, 10.0),
        ("70B BF16 @ 50 Mbps 跨区受限通道", 70.0, 50.0),
        ("70B BF16 @ 100 Mbps 常规办公出口", 70.0, 100.0),
        ("70B BF16 @ 1,000 Mbps 千兆出口", 70.0, 1_000.0),
        ("70B BF16 @ 10,000 Mbps 未限速万兆出口", 70.0, 10_000.0),
        ("405B BF16 @ 10 Mbps 审批摆渡口", 405.0, 10.0),
        ("1,000B BF16 @ 10 Mbps 审批摆渡口", 1_000.0, 10.0),
    ]
    rows: list[dict[str, float | int | str]] = []
    for label, params_b, egress_mbps in cases:
        w_bytes = params_b * 1e9 * bytes_per_param
        w_gb = w_bytes / 1e9
        w_gib = w_bytes / (1024.0**3)
        full_h = (w_bytes * 8.0) / (egress_mbps * 1e6 * 3600.0)
        alert_min = (dlp_alert_gib * (1024.0**3) * 8.0) / (egress_mbps * 1e6 * 60.0)
        leaked_pct = min(100.0, (dlp_alert_gib / w_gib) * 100.0)
        rows.append(
            {
                "scenario": label,
                "weights_gb": round(w_gb, 1),
                "egress_mbps": int(egress_mbps),
                "full_exfil_h": round(full_h, 2),
                "dlp_alert_min": round(alert_min, 1),
                "leaked_at_alert_pct": round(leaked_pct, 2),
            }
        )
    return rows


def model2_safetensors_five_invariants_verifier() -> dict[str, object]:
    """验证 safetensors 头部长度上限（100 MB）、dtype*shape 字节恒等、连续无重叠与无尾部夹带五项安全不变量。"""
    max_header_bytes = 100_000_000
    dtype_widths = {"BF16": 2, "F16": 2, "F32": 4, "F8_E4M3": 1}

    def check_layout(header_dict: dict[str, object], declared_n: int, total_file_size: int) -> tuple[bool, str]:
        if declared_n <= 0 or declared_n > max_header_bytes or 8 + declared_n > total_file_size:
            return False, "invalid_header_length"
        spans: list[tuple[int, int]] = []
        for name, meta in header_dict.items():
            if name == "__metadata__":
                continue
            assert isinstance(meta, dict)
            width = dtype_widths[str(meta["dtype"])]
            numel = 1
            for dim in meta["shape"]:
                numel *= int(dim)
            begin, end = int(meta["data_offsets"][0]), int(meta["data_offsets"][1])
            if width * numel != (end - begin):
                return False, f"byte_length_mismatch:{name}"
            spans.append((begin, end))
        spans.sort()
        cursor = 0
        for begin, end in spans:
            if begin != cursor or end < begin:
                return False, "non_contiguous_or_overlap"
            cursor = end
        if 8 + declared_n + cursor != total_file_size:
            return False, "trailing_smuggled_bytes"
        return True, "valid"

    # 正文示例 JSON 头：embed_tokens [128256, 4096] BF16 + layernorm [4096] BF16
    valid_header: dict[str, object] = {
        "__metadata__": {"format": "pt"},
        "model.embed_tokens.weight": {"dtype": "BF16", "shape": [128_256, 4_096], "data_offsets": [0, 1_050_673_152]},
        "model.layers.0.input_layernorm.weight": {"dtype": "BF16", "shape": [4_096], "data_offsets": [1_050_673_152, 1_050_681_344]},
    }
    raw_json = json.dumps(valid_header).encode("utf-8")
    n = len(raw_json)
    exact_size = 8 + n + 1_050_681_344

    ok_valid, r_valid = check_layout(valid_header, n, exact_size)
    ok_bomb, r_bomb = check_layout(valid_header, 100_000_001, exact_size + 200_000_000)
    ok_tail, r_tail = check_layout(valid_header, n, exact_size + 64)

    overlap_header = dict(valid_header)
    overlap_header["model.layers.0.input_layernorm.weight"] = {
        "dtype": "BF16", "shape": [4_096], "data_offsets": [1_050_670_000, 1_050_678_192],
    }
    ok_overlap, r_overlap = check_layout(overlap_header, n, 8 + n + 1_050_678_192)

    return {
        "embed_tensor_bytes": 128_256 * 4_096 * 2,
        "valid_header_passes": ok_valid and r_valid == "valid",
        "header_bomb_gt_100mb_blocked": (not ok_bomb) and r_bomb == "invalid_header_length",
        "trailing_bytes_blocked": (not ok_tail) and r_tail == "trailing_smuggled_bytes",
        "overlapping_spans_blocked": (not ok_overlap) and r_overlap == "non_contiguous_or_overlap",
    }


def model3_stream_decrypt_gpu_chunks_and_nonce(
    weights_gb: float = 140.0,
    chunk_mib: int = 64,
    gcm_tag_bytes: int = 16,
) -> dict[str, float | int]:
    """核算 140.0 GB 模型按 64 MiB 分块 AES-256-GCM 流式解密直灌 GPU 的分块数、标签开销与锁页内存占比。"""
    total_bytes = int(weights_gb * 1e9)
    chunk_bytes = chunk_mib * 1024 * 1024
    chunks = math.ceil(total_bytes / chunk_bytes)
    tag_overhead_bytes = chunks * gcm_tag_bytes
    host_mlock_pct = (chunk_bytes / float(total_bytes)) * 100.0
    # 验证确定性 96-bit Nonce 构造长度：4 B 前缀 + 8 B 大端块序号 = 12 B (96 bit)
    sample_nonce = b"\x01\x02\x03\x04" + struct.pack(">Q", chunks - 1)
    return {
        "weights_gb": weights_gb,
        "chunk_mib": chunk_mib,
        "total_chunks": chunks,
        "gcm_tag_overhead_bytes": tag_overhead_bytes,
        "nonce_bits": len(sample_nonce) * 8,
        "host_mlock_window_pct_of_model": round(host_mlock_pct, 4),
        "nvme_plaintext_bytes": 0,
    }


def model4_pickle_opcode_audit_and_poisoning_budget() -> dict[str, object]:
    """使用标准库 pickletools 静态检测危险操作码（零执行），并复算 Carlini 网页级语料 0.01% 投毒样本量。"""
    # 构造仅含操作码字节流的演示载荷（不执行任何反序列化）
    # Protocol 4: SHORT_BINUNICODE 'posix', SHORT_BINUNICODE 'system', STACK_GLOBAL, SHORT_BINUNICODE 'id', TUPLE1, REDUCE, STOP
    synthetic_malicious_pkl = (
        b"\x80\x04"
        b"\x8c\x05posix"
        b"\x8c\x06system"
        b"\x93"
        b"\x8c\x02id"
        b"\x85"
        b"R"
        b"."
    )
    benign_pkl = pickle.dumps({"weights_version": 1, "shape": [4096, 4096]}, protocol=4)

    dangerous_ops = {"GLOBAL", "STACK_GLOBAL", "REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX"}

    def scan_opcodes(blob: bytes) -> list[str]:
        return [op.name for op, _, _ in pickletools.genops(blob) if op.name in dangerous_ops]

    mal_hits = scan_opcodes(synthetic_malicious_pkl)
    benign_hits = scan_opcodes(benign_pkl)

    return {
        "malicious_pickle_dangerous_ops": mal_hits,
        "malicious_pickle_blocked": len(mal_hits) > 0,
        "benign_dict_dangerous_ops": benign_hits,
        "laion_400m_0_01pct_poison_samples": int(400_000_000 * 0.0001),
        "coyo_700m_0_01pct_poison_samples": int(700_000_000 * 0.0001),
        "carlini_2024_est_cost_usd": 60,
        "fulcio_model_signing_cert_ttl_s": 600,
    }


def run_all() -> dict[str, object]:
    return {
        "model1_weight_exfil_bandwidth_and_dlp_cutoff": model1_weight_exfil_bandwidth_and_dlp_cutoff(),
        "model2_safetensors_five_invariants_verifier": model2_safetensors_five_invariants_verifier(),
        "model3_stream_decrypt_gpu_chunks_and_nonce": model3_stream_decrypt_gpu_chunks_and_nonce(),
        "model4_pickle_opcode_audit_and_poisoning_budget": model4_pickle_opcode_audit_and_poisoning_budget(),
    }


def selftest() -> None:
    res = run_all()

    m1 = res["model1_weight_exfil_bandwidth_and_dlp_cutoff"]
    assert m1[0]["weights_gb"] == 140.0 and m1[0]["full_exfil_h"] == 31.11 and m1[0]["dlp_alert_min"] == 71.6 and m1[0]["leaked_at_alert_pct"] == 3.83
    assert m1[1]["full_exfil_h"] == 6.22 and m1[1]["dlp_alert_min"] == 14.3
    assert m1[2]["full_exfil_h"] == 3.11 and m1[2]["dlp_alert_min"] == 7.2
    assert m1[3]["full_exfil_h"] == 0.31 and m1[3]["dlp_alert_min"] == 0.7
    assert m1[4]["full_exfil_h"] == 0.03 and m1[4]["dlp_alert_min"] == 0.1
    assert m1[5]["weights_gb"] == 810.0 and m1[5]["full_exfil_h"] == 180.0 and m1[5]["leaked_at_alert_pct"] == 0.66
    assert m1[6]["weights_gb"] == 2000.0 and m1[6]["full_exfil_h"] == 444.44 and m1[6]["leaked_at_alert_pct"] == 0.27

    m2 = res["model2_safetensors_five_invariants_verifier"]
    assert m2["embed_tensor_bytes"] == 1_050_673_152
    assert m2["valid_header_passes"] is True
    assert m2["header_bomb_gt_100mb_blocked"] is True
    assert m2["trailing_bytes_blocked"] is True
    assert m2["overlapping_spans_blocked"] is True

    m3 = res["model3_stream_decrypt_gpu_chunks_and_nonce"]
    assert m3["total_chunks"] == 2_087
    assert m3["nonce_bits"] == 96
    assert m3["nvme_plaintext_bytes"] == 0

    m4 = res["model4_pickle_opcode_audit_and_poisoning_budget"]
    assert m4["malicious_pickle_blocked"] is True
    assert "STACK_GLOBAL" in m4["malicious_pickle_dangerous_ops"] and "REDUCE" in m4["malicious_pickle_dangerous_ops"]
    assert m4["benign_dict_dangerous_ops"] == []
    assert m4["laion_400m_0_01pct_poison_samples"] == 40_000

    print("SELFTEST PASS: all 4 SEC-19 models verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SEC-19 calculation models")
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
