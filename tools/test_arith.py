"""Unit tests for tools/arith.py: python3 -m unittest discover -s tools"""

import contextlib
import io
import math
import unittest

import arith


class ArithTest(unittest.TestCase):
    def test_group1_crypto_nonce_entropy_and_pqc(self):
        prob, lg2, qmax = arith.birthday_collision(96, 2**32, 2.0**-32)
        self.assertAlmostEqual(prob, 2.0**-33, places=18)
        self.assertAlmostEqual(lg2, -33.0, places=5)
        self.assertEqual(qmax, 6_074_001_000)

        full_prob, _, _ = arith.birthday_collision(8, 300)
        self.assertEqual(full_prob, 1.0)

        bits, sec, yrs = arith.keyspace_entropy(12, 64, 1e12)
        self.assertAlmostEqual(bits, 72.0)
        self.assertAlmostEqual(sec, (2.0**71) / 1e12, places=2)
        self.assertAlmostEqual(yrs, 74.82138, places=4)

        tot1, amp1, seg1, rtt1 = arith.pqc_handshake_size(2200, 2272, 1460, 10)
        self.assertEqual((tot1, seg1, rtt1), (4472, 4, 0))
        self.assertAlmostEqual(amp1, 4472.0 / 2200.0, places=5)

        tot2, _, seg2, rtt2 = arith.pqc_handshake_size(2200, 15500, 1460, 10)
        self.assertEqual((tot2, seg2, rtt2), (17700, 13, 1))

    def test_group2_tls_cert_ocsp_and_kms(self):
        hs, rec, tot = arith.tls_cpu_budget(10000, 35, 40, 1.2, 3.0)
        self.assertAlmostEqual(hs, 0.35)
        self.assertAlmostEqual(rec, 2.0)
        self.assertAlmostEqual(tot, 2.35)

        ren, mar, nret = arith.cert_renewal_window(2160, 1.0 / 3.0, 6.0, 60.0)
        self.assertAlmostEqual(ren, 1440.0)
        self.assertAlmostEqual(mar, 719.0)
        self.assertEqual(nret, 119)

        leak, ref_q, tot_q, red = arith.ocsp_responder_qps(200000, 99.5, 500, 200, 3600)
        self.assertAlmostEqual(leak, 1000.0)
        self.assertAlmostEqual(ref_q, 100000.0 / 3600.0, places=5)
        self.assertAlmostEqual(tot_q, 1027.777778, places=4)
        self.assertAlmostEqual(red, 200000.0 / tot_q, places=4)

        st, kred, burst, qpct = arith.kms_envelope_qps(500000, 4000, 300, 2.0, 1500.0)
        self.assertAlmostEqual(st, 4000.0 / 300.0, places=5)
        self.assertAlmostEqual(kred, 37500.0, places=3)
        self.assertAlmostEqual(burst, 2000.0)
        self.assertAlmostEqual(qpct, 133.333333, places=4)

    def test_group3_jwt_spiffe_and_vault(self):
        exp, idp, jred = arith.jwt_token_tradeoff(300000, 150000, 300, 200, 600)
        self.assertAlmostEqual(exp, 150.0)
        self.assertAlmostEqual(idp, 1000.333333, places=4)
        self.assertAlmostEqual(jred, 150000.0 / idp, places=4)

        every, sqps, bqps = arith.spiffe_svid_renewal(50000, 3600, 0.5, 30.0)
        self.assertAlmostEqual(every, 1800.0)
        self.assertAlmostEqual(sqps, 50000.0 / 1800.0, places=5)
        self.assertAlmostEqual(bqps, 50000.0 / 30.0, places=4)

        act, rqps, ddl = arith.vault_dynamic_leases(6000, 2, 900, 3600, 2.0 / 3.0)
        self.assertEqual(act, 12000)
        self.assertAlmostEqual(rqps, 20.0)
        self.assertAlmostEqual(ddl, 24000.0 / 3600.0, places=5)

    def test_group4_bayes_ebpf_and_audit(self):
        ppv, tp, fp = arith.bayes_alert_precision(1e-6, 0.99, 1e-4, 1e8)
        self.assertAlmostEqual(tp, 99.0)
        self.assertAlmostEqual(fp, 9999.99, places=2)
        self.assertAlmostEqual(ppv, 99.0 / (99.0 + 9999.99), places=6)

        cores, pct, cap = arith.ebpf_cpu_overhead(2_000_000, 350, 64)
        self.assertAlmostEqual(cores, 0.70)
        self.assertAlmostEqual(pct, 1.09375, places=5)
        self.assertAlmostEqual(cap, (0.02 * 64 * 1e9) / 350.0, places=2)

        mb_s, day_gb, tb, tib = arith.audit_worm_storage(50000, 600, 5.0, 180)
        self.assertAlmostEqual(mb_s, 6.0)
        self.assertAlmostEqual(day_gb, 518.4)
        self.assertAlmostEqual(tb, 93.312)
        self.assertAlmostEqual(tib, (93.312 * 1e12) / (1024.0**4), places=5)

    def test_group5_webhook_and_supply_chain_mttr(self):
        av, blk, sat = arith.webhook_chain_risk(4, 0.999, 10.0, 50.0, 200)
        self.assertAlmostEqual(av, 0.999**4, places=7)
        self.assertAlmostEqual(blk, 500.0)
        self.assertAlmostEqual(sat, 250.0)

        rh, tot, mexp = arith.supply_chain_mttr(1.5, 4000, 1000, 0.5)
        self.assertAlmostEqual(rh, 4.5)
        self.assertAlmostEqual(tot, 6.0)
        self.assertAlmostEqual(mexp, 4.0)

    def test_group6_redos_and_token_bucket(self):
        bts, lus, slow = arith.redos_blowup(30, 5.0, 8.0)
        self.assertAlmostEqual(bts, (2.0**30) * 5.0 / 1e9, places=5)
        self.assertAlmostEqual(lus, 0.24)
        self.assertAlmostEqual(slow, ((2.0**30) * 5.0) / 240.0, places=1)

        ab_inf, drop0, alw0 = arith.token_bucket_sizing(1000, 500, 800)
        self.assertTrue(math.isinf(ab_inf))
        self.assertEqual((drop0, alw0), (0.0, 800.0))

        ab, drop, alw = arith.token_bucket_sizing(1000, 500, 3500)
        self.assertAlmostEqual(ab, 0.2)
        self.assertAlmostEqual(drop, (2500.0 / 3500.0) * 100.0, places=5)
        self.assertAlmostEqual(alw, 1000.0)

    def test_group7_tee_weight_exfil_and_llm_quota(self):
        nms, tms, ebw, slow = arith.tee_io_overhead(64, 56.0, 14.0, 35.0)
        n_bytes = 64.0 * (1024.0**2)
        self.assertAlmostEqual(nms, (n_bytes / 56e9) * 1000.0, places=5)
        self.assertAlmostEqual(tms, 0.035 + (n_bytes / 14e9) * 1000.0 + nms, places=5)
        self.assertAlmostEqual(ebw, (n_bytes / 1e9) / (tms / 1000.0), places=5)
        self.assertAlmostEqual(slow, tms / nms, places=5)

        wgb, exh, amin, lpct = arith.weight_exfil_window(70, 2, 10.0, 5.0)
        self.assertAlmostEqual(wgb, 140.0)
        self.assertAlmostEqual(exh, (140e9 * 8.0) / 10e6 / 3600.0, places=4)
        self.assertAlmostEqual(amin, (5.0 * (1024.0**3) * 8.0) / 10e6 / 60.0, places=4)
        self.assertAlmostEqual(lpct, (5.0 / (140e9 / (1024.0**3))) * 100.0, places=4)

        hs, rps, sl, spct = arith.llm_tenant_quota(256, 4096, 64, 2_000_000, 400.0)
        self.assertAlmostEqual(hs, 64.4)
        self.assertAlmostEqual(rps, (2_000_000.0 / 60.0) / 4096.0, places=5)
        self.assertAlmostEqual(sl, rps * 64.4, places=3)
        self.assertAlmostEqual(spct, (sl / 256.0) * 100.0, places=3)

    def test_group8_worm_dwell_and_cleanroom_rto(self):
        vtb, musd, mdwell, r30 = arith.worm_dwell_budget(100, 180, 0.5, 2.0, 7.0, 23.0)
        self.assertAlmostEqual(vtb, 230.0)
        self.assertAlmostEqual(musd, 5290.0)
        self.assertAlmostEqual(mdwell, 173.0)
        self.assertAlmostEqual(r30, 230.0 / 80.0, places=5)

        v30, m30, d30, r30_base = arith.worm_dwell_budget(100, 30, 0.5, 2.0, 7.0, 23.0)
        self.assertAlmostEqual(v30, 80.0)
        self.assertAlmostEqual(m30, 1840.0)
        self.assertAlmostEqual(d30, 23.0)
        self.assertAlmostEqual(r30_base, 1.0)

        rds1, sh1, rh1, th1, td1 = arith.cleanroom_binary_rto(
            90, 0.5, 3600.0, 0.5, 36.0, 2.0, 48.0, 1
        )
        self.assertEqual(rds1, 7)
        self.assertAlmostEqual(sh1, 17.5)
        self.assertAlmostEqual(rh1, 5.0)
        self.assertAlmostEqual(th1, 70.5)
        self.assertAlmostEqual(td1, 70.5 / 24.0, places=5)

        rds2, sh2, rh2, th2, td2 = arith.cleanroom_binary_rto(
            90, 0.5, 3600.0, 0.5, 36.0, 2.0, 48.0, 2
        )
        self.assertEqual(rds2, 5)
        self.assertAlmostEqual(sh2, 12.5)
        self.assertAlmostEqual(rh2, 5.0)
        self.assertAlmostEqual(th2, 65.5)
        self.assertAlmostEqual(td2, 65.5 / 24.0, places=5)

        # Boundary powers: ceil(log_2(64 + 1)) == 7, ceil(log_3(81 + 1)) == 5
        self.assertEqual(arith.cleanroom_binary_rto(64, workers=1)[0], 7)
        self.assertEqual(arith.cleanroom_binary_rto(63, workers=1)[0], 6)
        self.assertEqual(arith.cleanroom_binary_rto(81, workers=2)[0], 5)
        self.assertEqual(arith.cleanroom_binary_rto(80, workers=2)[0], 4)

    def test_all_22_cli_subcommands_and_exit_codes(self):
        valid_calls = [
            ["birthday", "96", "4294967296"],
            ["entropy", "12", "64", "1e12"],
            ["pqc_size", "2200", "2272", "1460", "10"],
            ["tls_cpu", "10000", "35", "40", "1.2", "3.0"],
            ["cert_window", "2160", "0.333333", "6", "5"],
            ["ocsp_storm", "200000", "99.5", "500", "200", "3600"],
            ["kms_envelope", "500000", "4000", "300", "2", "1500"],
            ["jwt_window", "300000", "150000", "300", "200", "600"],
            ["spiffe_renew", "50000", "3600", "0.5", "30"],
            ["vault_lease", "6000", "2", "900", "3600"],
            ["base_rate", "1e-6", "0.99", "0.0001", "1e8"],
            ["ebpf_budget", "2000000", "350", "64"],
            ["audit_storage", "50000", "600", "5", "180"],
            ["webhook_avail", "4", "0.999", "10", "50", "200"],
            ["vuln_mttr", "1.5", "4000", "1000", "0.5"],
            ["redos", "30", "5", "8"],
            ["token_bucket", "1000", "500", "3500"],
            ["tee_io", "64", "56", "14", "35"],
            ["weight_exfil", "70", "2", "10", "5"],
            ["llm_quota", "256", "4096", "64", "2000000", "400"],
            ["worm_dwell", "100", "180", "0.5", "2", "7", "23"],
            ["cleanroom_rto", "90", "0.5", "3600", "0.5", "36", "2", "48", "1"],
        ]
        self.assertEqual(len(valid_calls), 22)
        with contextlib.redirect_stdout(io.StringIO()):
            for argv in valid_calls:
                with self.subTest(cmd=argv[0]):
                    self.assertEqual(arith.main(argv), 0)

            self.assertEqual(arith.main(["--help"]), 0)
            self.assertEqual(arith.main([]), 2)
            self.assertEqual(arith.main(["nonexistent"]), 2)
            self.assertEqual(arith.main(["birthday", "0", "10"]), 2)
            self.assertEqual(arith.main(["base_rate", "1.5", "0.9", "0.1"]), 2)
            self.assertEqual(arith.main(["webhook_avail", "0", "0.999"]), 2)
            self.assertEqual(arith.main(["worm_dwell", "100", "0"]), 2)
            self.assertEqual(
                arith.main(
                    ["cleanroom_rto", "90", "0.5", "3600", "0.5", "36", "2", "48", "0"]
                ),
                2,
            )


if __name__ == "__main__":
    unittest.main()
