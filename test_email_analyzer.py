import unittest

from email_analyzer import DEMO_HEADER, analyze_header

CLEAN = """\
Received: from mail.example.com (mail.example.com [8.8.4.4]) by mx.test with ESMTP id 8.17.1.19
Received: from laptop (10.0.0.5) by mail.example.com
Authentication-Results: mx.test; spf=pass; dkim=pass (2048-bit key); dmarc=pass
From: Team <news@mail.example.com>
Reply-To: help@example.com
Subject: Hello
"""


class AnalyzeHeaderTests(unittest.TestCase):
    def test_demo_is_high_risk_and_capped(self):
        result = analyze_header(DEMO_HEADER)
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(len(result["red_flags"]), 4)
        self.assertEqual(result["sending_ips"], ["185.220.101.45"])

    def test_clean_message_scores_zero(self):
        result = analyze_header(CLEAN)
        self.assertEqual(result["risk_score"], 0, result["red_flags"])

    def test_private_ips_and_server_versions_are_ignored(self):
        self.assertEqual(analyze_header(CLEAN)["sending_ips"], ["8.8.4.4"])
        private = "Received: from a (172.16.4.4) by b\nFrom: a@b.com\n"
        self.assertEqual(analyze_header(private)["sending_ips"], [])

    def test_ipv6_sender(self):
        header = "Received: from a ([IPv6:2607:f8b0:4864:20::52b]) by b\nFrom: a@b.com\n"
        self.assertIn("2607:f8b0:4864:20::52b", analyze_header(header)["sending_ips"])

    def test_missing_authentication_is_not_clean(self):
        result = analyze_header("From: a@example.com\nSubject: hi\n")
        self.assertGreater(result["risk_score"], 0)
        self.assertIn("unverified", result["red_flags"][0])

    def test_planted_authentication_header_is_ignored(self):
        header = ("Authentication-Results: mx.test; spf=fail; dkim=none; dmarc=fail\n"
                  "Authentication-Results: evil.test; spf=pass; dkim=pass; dmarc=pass\n"
                  "From: a@example.com\n")
        result = analyze_header(header)
        self.assertEqual((result["spf"], result["dmarc"]), ("fail", "fail"))

    def test_display_name_spoof(self):
        header = ("Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n"
                  'From: "support@paypal.com" <x@random.example>\n')
        self.assertEqual(analyze_header(header)["risk_score"], 25)

    def test_folded_headers(self):
        header = "Authentication-Results: mx.test;\n spf=softfail;\n dkim=pass;\n dmarc=pass\nFrom: a@b.com\n"
        self.assertEqual(analyze_header(header)["spf"], "softfail")

    def test_empty_input(self):
        self.assertIsNone(analyze_header("")["from_domain"])


if __name__ == "__main__":
    unittest.main()
