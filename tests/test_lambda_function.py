#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
======================================================================
 UNIT TESTS for the Security Group Compliance Checker
======================================================================
WHAT: Verifies the core detection logic works correctly using FAKE
      Security Group data — no real AWS account or network needed.
WHY : Lets you prove the checker behaves as expected BEFORE deploying,
      and guards against accidentally breaking the rules later.

HOW TO RUN (from the project root):
      python -m pytest -v            # if you have pytest installed
   or python -m unittest -v tests.test_lambda_function

REQUIREMENTS: only boto3 (so the module imports) + Python's built-in
      unittest. No AWS credentials are used by these tests.
"""

import os
import sys
import json
import unittest
from unittest.mock import MagicMock, patch

# Make the 'src' folder importable so we can load lambda_function.
# WHY: Tests live in tests/, code lives in src/; this bridges them.
SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, os.path.abspath(SRC_DIR))

import lambda_function as lf  # noqa: E402  (import after sys.path tweak)


# ---------------------------------------------------------------------
# Small helpers to build fake Security Group data that looks exactly
# like what EC2's describe_security_groups returns.
# WHY: Realistic fixtures make the tests trustworthy.
# ---------------------------------------------------------------------
def make_permission(protocol, from_port, to_port, ipv4=None, ipv6=None):
    """Build one inbound rule (IpPermission) dict."""
    perm = {"IpProtocol": protocol}
    if from_port is not None:
        perm["FromPort"] = from_port
    if to_port is not None:
        perm["ToPort"] = to_port
    perm["IpRanges"] = [{"CidrIp": c} for c in (ipv4 or [])]
    perm["Ipv6Ranges"] = [{"CidrIpv6": c} for c in (ipv6 or [])]
    return perm


def make_sg(group_id, permissions, name="test-sg", vpc="vpc-123"):
    """Build one Security Group dict."""
    return {
        "GroupId": group_id,
        "GroupName": name,
        "VpcId": vpc,
        "IpPermissions": permissions,
        "IpPermissionsEgress": [],
    }


class TestSensitivePortRange(unittest.TestCase):
    """Tests for the port-range matching helper."""

    def test_single_sensitive_port_matches(self):
        # Port 22 exactly should match SSH.
        result = lf._sensitive_ports_in_range(22, 22, "tcp")
        matched_ports = [p for p, _ in result]
        self.assertIn(22, matched_ports)

    def test_wide_range_includes_sensitive_ports(self):
        # A 0-65535 range must catch 22 AND 3389 (the "open everything" trap).
        result = lf._sensitive_ports_in_range(0, 65535, "tcp")
        matched_ports = [p for p, _ in result]
        self.assertIn(22, matched_ports)
        self.assertIn(3389, matched_ports)

    def test_protocol_mismatch_does_not_match(self):
        # SSH is tcp; a udp rule on port 22 should NOT match.
        result = lf._sensitive_ports_in_range(22, 22, "udp")
        self.assertEqual(result, [])

    def test_none_ports_return_empty(self):
        # protocol "-1" style rules have no ports; must not crash.
        result = lf._sensitive_ports_in_range(None, None, "tcp")
        self.assertEqual(result, [])


class TestEvaluatePermission(unittest.TestCase):
    """Tests for evaluating a single inbound rule."""

    def setUp(self):
        # Shared context passed to every finding.
        self.ctx = {
            "region": "us-east-1",
            "group_id": "sg-1",
            "group_name": "web",
            "vpc_id": "vpc-1",
        }

    def test_ssh_open_to_world_is_flagged(self):
        # 22 open to 0.0.0.0/0 -> exactly one CRITICAL finding.
        perm = make_permission("tcp", 22, 22, ipv4=["0.0.0.0/0"])
        findings = lf._evaluate_permission(perm, self.ctx, False)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "CRITICAL")
        self.assertEqual(findings[0]["service"], "SSH")

    def test_ssh_from_private_cidr_is_ok(self):
        # 22 open only to a private range -> NO finding.
        perm = make_permission("tcp", 22, 22, ipv4=["10.0.0.0/16"])
        findings = lf._evaluate_permission(perm, self.ctx, False)
        self.assertEqual(findings, [])

    def test_all_traffic_open_to_world_is_critical(self):
        # protocol "-1" (all) to the world -> single CRITICAL finding.
        perm = make_permission("-1", None, None, ipv4=["0.0.0.0/0"])
        findings = lf._evaluate_permission(perm, self.ctx, False)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["protocol"], "ALL")
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_ipv6_open_to_world_is_flagged(self):
        # RDP over IPv6 ::/0 must also be caught.
        perm = make_permission("tcp", 3389, 3389, ipv6=["::/0"])
        findings = lf._evaluate_permission(perm, self.ctx, False)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source_cidr"], "::/0")

    def test_non_sensitive_port_not_flagged_in_normal_mode(self):
        # Port 8080 open to world -> ignored in normal mode.
        perm = make_permission("tcp", 8080, 8080, ipv4=["0.0.0.0/0"])
        findings = lf._evaluate_permission(perm, self.ctx, False)
        self.assertEqual(findings, [])

    def test_non_sensitive_port_flagged_in_strict_mode(self):
        # Same port 8080, but strict mode ON -> one LOW finding.
        perm = make_permission("tcp", 8080, 8080, ipv4=["0.0.0.0/0"])
        findings = lf._evaluate_permission(perm, self.ctx, True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "LOW")


class TestReportBuilding(unittest.TestCase):
    """Tests for report assembly and CSV conversion."""

    def test_compliant_report_status(self):
        # No findings -> COMPLIANT.
        report = lf._build_report([], 5, ["us-east-1"], "111122223333")
        self.assertEqual(report["report_metadata"]["compliance_status"], "COMPLIANT")
        self.assertEqual(report["report_metadata"]["total_findings"], 0)

    def test_non_compliant_report_counts_distinct_groups(self):
        # Two findings on the SAME group should count as 1 affected group.
        findings = [
            {"security_group_id": "sg-1", "severity": "CRITICAL", "service": "SSH",
             "region": "us-east-1", "security_group_name": "a", "vpc_id": "v",
             "protocol": "tcp", "port_range": "22", "source_cidr": "0.0.0.0/0",
             "issue": "x", "recommendation": "y"},
            {"security_group_id": "sg-1", "severity": "CRITICAL", "service": "RDP",
             "region": "us-east-1", "security_group_name": "a", "vpc_id": "v",
             "protocol": "tcp", "port_range": "3389", "source_cidr": "0.0.0.0/0",
             "issue": "x", "recommendation": "y"},
        ]
        report = lf._build_report(findings, 3, ["us-east-1"], "111122223333")
        self.assertEqual(report["report_metadata"]["compliance_status"], "NON_COMPLIANT")
        self.assertEqual(report["report_metadata"]["total_findings"], 2)
        self.assertEqual(report["report_metadata"]["total_non_compliant_groups"], 1)

    def test_csv_has_header_and_rows(self):
        # CSV should contain the header and a data row.
        findings = [
            {"security_group_id": "sg-1", "severity": "CRITICAL", "service": "SSH",
             "region": "us-east-1", "security_group_name": "a", "vpc_id": "v",
             "protocol": "tcp", "port_range": "22", "source_cidr": "0.0.0.0/0",
             "issue": "SSH open", "recommendation": "restrict"},
        ]
        report = lf._build_report(findings, 1, ["us-east-1"], "111122223333")
        csv_text = lf._report_to_csv(report)
        self.assertIn("security_group_id", csv_text)  # header present
        self.assertIn("sg-1", csv_text)               # data present


class TestLambdaHandler(unittest.TestCase):
    """
    End-to-end test of the handler with ALL AWS calls mocked.
    WHY: Proves the wiring (config -> scan -> report -> S3 -> SNS) works
         without touching real AWS.
    """

    @patch.dict(os.environ, {
        "REPORT_BUCKET_NAME": "test-bucket",
        "SNS_TOPIC_ARN": "arn:aws:sns:us-east-1:111122223333:test",
        "AWS_REGION": "us-east-1",
        "SCAN_REGIONS": "",
        "STRICT_MODE": "false",
    })
    @patch("lambda_function.boto3.client")
    def test_handler_runs_and_reports(self, mock_boto_client):
        # ---- Arrange: build fake AWS clients ----
        # A Security Group with SSH open to the world (should be flagged).
        risky_sg = make_sg("sg-danger", [
            make_permission("tcp", 22, 22, ipv4=["0.0.0.0/0"])
        ])

        # Fake EC2 client whose paginator returns our risky SG.
        fake_ec2 = MagicMock()
        fake_paginator = MagicMock()
        fake_paginator.paginate.return_value = [{"SecurityGroups": [risky_sg]}]
        fake_ec2.get_paginator.return_value = fake_paginator

        # Fake S3 + SNS clients that just record calls.
        fake_s3 = MagicMock()
        fake_sns = MagicMock()

        # Return the right fake client depending on which service is asked for.
        def client_router(service_name, *args, **kwargs):
            return {"ec2": fake_ec2, "s3": fake_s3, "sns": fake_sns}[service_name]
        mock_boto_client.side_effect = client_router

        # Fake Lambda context so the handler can read the account id.
        fake_context = MagicMock()
        fake_context.invoked_function_arn = \
            "arn:aws:lambda:us-east-1:111122223333:function:test"

        # ---- Act: run the handler ----
        result = lf.lambda_handler({"source": "unit-test"}, fake_context)

        # ---- Assert: it found the violation and used S3 + SNS ----
        self.assertEqual(result["statusCode"], 200)
        self.assertEqual(result["body"]["compliance_status"], "NON_COMPLIANT")
        self.assertEqual(result["body"]["total_findings"], 1)
        # Two S3 uploads: one JSON + one CSV.
        self.assertEqual(fake_s3.put_object.call_count, 2)
        # One SNS email published.
        self.assertEqual(fake_sns.publish.call_count, 1)


if __name__ == "__main__":
    # Allow running directly:  python tests/test_lambda_function.py
    unittest.main(verbosity=2)
