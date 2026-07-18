#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
======================================================================
 AWS SECURITY GROUP COMPLIANCE CHECKER  —  AWS Lambda Function
======================================================================

WHAT THIS FILE IS
-----------------
This is the "brain" of the project. Amazon EventBridge triggers this
Lambda function on a schedule (every 1 hour). On each run it:

  1. Reads EVERY Security Group in the configured AWS region(s).
  2. Inspects each Security Group's INBOUND rules and compares them
     against a set of security policies (see SECTION 1 below).
  3. Flags any rule that is risky — e.g. SSH (port 22) or RDP (3389)
     left open to the entire internet (0.0.0.0/0 or ::/0).
  4. Builds a human-readable compliance report (both JSON and CSV).
  5. Uploads that report to an Amazon S3 bucket (long-term archive).
  6. Sends an email summary through Amazon SNS so admins are notified.

WHY IT IS DESIGNED THIS WAY
---------------------------
  * Serverless (Lambda)  -> no servers to patch/keep running; we only
                            pay for the few seconds the scan takes.
  * EventBridge schedule -> reliable "cron in the cloud" with no
                            always-on machine required.
  * S3 for reports       -> extremely cheap + durable (11 nines of
                            durability) + easy to query later.
  * SNS for email        -> fully managed email fan-out; no SMTP server
                            or mail credentials for us to manage.

CONFIGURATION
-------------
Everything environment-specific (bucket name, SNS topic, regions, etc.)
is passed in through Lambda ENVIRONMENT VARIABLES so that NO account
values are hard-coded in the source. See the README for the full list.
"""

# ----------------------------------------------------------------------
# STANDARD LIBRARY IMPORTS
# ----------------------------------------------------------------------
# WHAT: Pull in Python's built-in modules.
# WHY : csv/io let us build a CSV report in memory (no temp files needed);
#       json serialises the report; os reads environment variables;
#       datetime timestamps every report; logging writes to CloudWatch.
import os
import io
import csv
import json
import logging
from datetime import datetime, timezone

# ----------------------------------------------------------------------
# THIRD-PARTY IMPORTS (boto3 is pre-installed inside the Lambda runtime)
# ----------------------------------------------------------------------
# WHAT: boto3 is the official AWS SDK for Python; ClientError lets us
#       catch AWS API errors cleanly.
# WHY : We use boto3 to talk to EC2 (read Security Groups), S3 (upload
#       reports) and SNS (send email). It ships with Lambda, so there is
#       nothing extra to package for the AWS deployment.
import boto3
from botocore.exceptions import ClientError

# ----------------------------------------------------------------------
# LOGGING SETUP
# ----------------------------------------------------------------------
# WHAT: Grab the root logger and set it to INFO level.
# WHY : Anything we log() here is automatically streamed into Amazon
#       CloudWatch Logs by the Lambda service. That gives us a searchable
#       audit trail and is how we debug executions (and take the
#       "successful execution" screenshot the project asks for).
logger = logging.getLogger()
logger.setLevel(logging.INFO)


# ======================================================================
# SECTION 1: COMPLIANCE RULES
# ======================================================================
# WHAT: This is the security policy the checker enforces. Edit this block
#       to change what counts as "non-compliant" — you do NOT need to
#       touch any other code.
# WHY : Keeping the policy in one clearly-labelled place makes the tool
#       easy to audit and adapt to different organisations.

# -- 1a. Which source CIDRs are considered "open to the whole internet" --
# WHAT: Any inbound rule whose source is one of these is "world-open".
# WHY : 0.0.0.0/0 means "any IPv4 address on earth"; ::/0 is the IPv6
#       equivalent. Allowing sensitive ports from these ranges is the
#       classic misconfiguration that leads to breaches.
OPEN_TO_WORLD_CIDRS = {"0.0.0.0/0", "::/0"}

# -- 1b. Sensitive ports we care about, with metadata ------------------
# WHAT: A lookup of port number -> details about that port.
#       "protocol" = which IP protocol the port applies to (tcp/udp).
#       "service"  = friendly name for the report.
#       "severity" = how bad it is if this port is world-open.
# WHY : Grouping the metadata here means the report can automatically
#       explain *why* a finding matters and how urgent it is.
SENSITIVE_PORTS = {
    22:    {"protocol": "tcp", "service": "SSH",              "severity": "CRITICAL"},
    3389:  {"protocol": "tcp", "service": "RDP",              "severity": "CRITICAL"},
    23:    {"protocol": "tcp", "service": "Telnet",           "severity": "CRITICAL"},
    21:    {"protocol": "tcp", "service": "FTP",              "severity": "HIGH"},
    3306:  {"protocol": "tcp", "service": "MySQL/MariaDB",    "severity": "HIGH"},
    5432:  {"protocol": "tcp", "service": "PostgreSQL",       "severity": "HIGH"},
    1433:  {"protocol": "tcp", "service": "Microsoft SQL",    "severity": "HIGH"},
    1521:  {"protocol": "tcp", "service": "Oracle DB",        "severity": "HIGH"},
    27017: {"protocol": "tcp", "service": "MongoDB",          "severity": "HIGH"},
    6379:  {"protocol": "tcp", "service": "Redis",            "severity": "HIGH"},
    9200:  {"protocol": "tcp", "service": "Elasticsearch",    "severity": "HIGH"},
    5601:  {"protocol": "tcp", "service": "Kibana",           "severity": "MEDIUM"},
    11211: {"protocol": "tcp", "service": "Memcached",        "severity": "HIGH"},
    2375:  {"protocol": "tcp", "service": "Docker API",       "severity": "CRITICAL"},
}

# -- 1c. Recommended remediation text ----------------------------------
# WHAT: A generic fix suggestion attached to every finding.
# WHY : A report is far more useful if it tells the admin what to do next
#       instead of only what is wrong.
DEFAULT_RECOMMENDATION = (
    "Restrict the inbound source to a specific trusted CIDR "
    "(e.g. your corporate VPN, bastion host, or office IP range) "
    "instead of allowing the entire internet."
)


# ======================================================================
# SECTION 2: HELPER — DETERMINE WHICH PORTS A RULE COVERS
# ======================================================================
def _sensitive_ports_in_range(from_port, to_port, protocol):
    """
    WHAT: Given a rule's port range (from_port..to_port) and its protocol,
          return a list of (port, metadata) for every SENSITIVE port that
          falls inside that range.
    WHY : A Security Group rule can open a *range* of ports (e.g. 0-65535).
          We must catch the case where a wide range silently includes a
          sensitive port like 22, not just exact single-port matches.
    """
    matches = []

    # Guard clause: some rules (e.g. protocol "-1") have no ports at all.
    # WHY: Without this check the comparison below would crash on None.
    if from_port is None or to_port is None:
        return matches

    # Walk our sensitive-port list and keep the ones inside the range
    # AND whose protocol matches the rule's protocol.
    for port, meta in SENSITIVE_PORTS.items():
        protocol_matches = (meta["protocol"] == protocol)
        port_in_range = (from_port <= port <= to_port)
        if protocol_matches and port_in_range:
            matches.append((port, meta))

    return matches


# ======================================================================
# SECTION 3: EVALUATE A SINGLE INBOUND RULE (IpPermission)
# ======================================================================
def _evaluate_permission(permission, sg_context, flag_all_world_open):
    """
    WHAT: Inspect ONE inbound rule of a Security Group and return a list of
          findings (violations). Returns an empty list if the rule is fine.
    WHY : Breaking the logic down to a single rule keeps it testable and
          keeps the main loop readable.

    `permission`          = one item from a Security Group's IpPermissions.
    `sg_context`          = dict with region / group id / name / vpc for
                            attaching to any finding we create.
    `flag_all_world_open` = if True, flag ANY world-open inbound rule,
                            even on non-sensitive ports (stricter mode).
    """
    findings = []

    # ---- Pull the fields we care about out of the rule ----
    # WHAT: IpProtocol is "tcp", "udp", "icmp", or "-1" (meaning ALL).
    #       FromPort/ToPort define the port range (may be absent).
    # WHY : These three values fully describe "what traffic is allowed".
    protocol = permission.get("IpProtocol")
    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")

    # ---- Collect every "world-open" source in this rule ----
    # WHAT: A rule can list several IPv4 (IpRanges) and IPv6 (Ipv6Ranges)
    #       sources. We gather the ones that mean "the whole internet".
    # WHY : We only raise a finding if the risky port is actually reachable
    #       from anywhere; a rule limited to a private CIDR is fine.
    open_sources = []
    for ipv4 in permission.get("IpRanges", []):
        if ipv4.get("CidrIp") in OPEN_TO_WORLD_CIDRS:
            open_sources.append(ipv4["CidrIp"])
    for ipv6 in permission.get("Ipv6Ranges", []):
        if ipv6.get("CidrIpv6") in OPEN_TO_WORLD_CIDRS:
            open_sources.append(ipv6["CidrIpv6"])

    # If nothing in this rule is open to the world, there is no violation.
    # WHY: Early return keeps the rest of the function focused on problems.
    if not open_sources:
        return findings

    # ---- Now decide what kind of violation this world-open rule is ----
    for source in open_sources:

        # CASE A: protocol "-1" means ALL protocols AND ALL ports.
        # WHY : This is the most dangerous setting — it exposes SSH, RDP,
        #       databases, everything. We raise a single CRITICAL finding
        #       rather than one per port (to avoid a noisy report).
        if protocol == "-1":
            findings.append({
                "region": sg_context["region"],
                "security_group_id": sg_context["group_id"],
                "security_group_name": sg_context["group_name"],
                "vpc_id": sg_context["vpc_id"],
                "severity": "CRITICAL",
                "protocol": "ALL",
                "port_range": "ALL",
                "service": "ALL TRAFFIC",
                "source_cidr": source,
                "issue": "All ports and all protocols are open to the entire internet.",
                "recommendation": DEFAULT_RECOMMENDATION,
            })
            continue  # done with this source; move to the next

        # CASE B: tcp/udp rule — check which sensitive ports it exposes.
        # WHY : This is the core check the project asks for (e.g. 22/3389).
        matched_ports = _sensitive_ports_in_range(from_port, to_port, protocol)
        for port, meta in matched_ports:
            # Show the range nicely: "22" if single port, "22-1024" if range.
            port_display = str(port) if from_port == to_port else f"{from_port}-{to_port}"
            findings.append({
                "region": sg_context["region"],
                "security_group_id": sg_context["group_id"],
                "security_group_name": sg_context["group_name"],
                "vpc_id": sg_context["vpc_id"],
                "severity": meta["severity"],
                "protocol": protocol,
                "port_range": port_display,
                "service": meta["service"],
                "source_cidr": source,
                "issue": (f"{meta['service']} (port {port}) is open to the entire "
                          f"internet via {source}."),
                "recommendation": DEFAULT_RECOMMENDATION,
            })

        # CASE C (optional strict mode): flag a world-open rule even if it
        # did not hit a known sensitive port.
        # WHY : Some organisations treat ANY 0.0.0.0/0 ingress as a finding.
        #       Controlled by an environment variable so it is opt-in.
        if flag_all_world_open and not matched_ports:
            port_display = "ALL" if from_port is None else (
                str(from_port) if from_port == to_port else f"{from_port}-{to_port}"
            )
            findings.append({
                "region": sg_context["region"],
                "security_group_id": sg_context["group_id"],
                "security_group_name": sg_context["group_name"],
                "vpc_id": sg_context["vpc_id"],
                "severity": "LOW",
                "protocol": protocol,
                "port_range": port_display,
                "service": "Non-sensitive port",
                "source_cidr": source,
                "issue": (f"Inbound {protocol} port(s) {port_display} open to the "
                          f"entire internet via {source} (strict-mode finding)."),
                "recommendation": DEFAULT_RECOMMENDATION,
            })

    return findings


# ======================================================================
# SECTION 4: EVALUATE AN ENTIRE SECURITY GROUP
# ======================================================================
def _evaluate_security_group(sg, region, flag_all_world_open):
    """
    WHAT: Run every inbound rule of a Security Group through the checker
          and return a combined list of findings for that group.
    WHY : Wrapping the per-rule loop here gives the main handler a simple
          "give me all problems for this group" call.
    """
    # Package the identifying info once so each finding can reference it.
    # WHY: Avoids repeating .get() calls and keeps findings consistent.
    sg_context = {
        "region": region,
        "group_id": sg.get("GroupId", "unknown"),
        "group_name": sg.get("GroupName", "unknown"),
        "vpc_id": sg.get("VpcId", "EC2-Classic/none"),
    }

    findings = []
    # IpPermissions = the INBOUND rules. (IpPermissionsEgress = outbound,
    # which this project does not audit.)
    # WHY: Inbound exposure to the internet is the primary attack surface.
    for permission in sg.get("IpPermissions", []):
        findings.extend(
            _evaluate_permission(permission, sg_context, flag_all_world_open)
        )
    return findings


# ======================================================================
# SECTION 5: FETCH ALL SECURITY GROUPS IN A REGION (with pagination)
# ======================================================================
def _get_all_security_groups(ec2_client):
    """
    WHAT: Return a list of every Security Group in the region the given
          EC2 client is pointed at.
    WHY : Accounts can have more Security Groups than one API call returns.
          Using a paginator guarantees we see ALL of them, not just the
          first page — a subtle but important correctness detail.
    """
    security_groups = []
    # A paginator automatically handles the "NextToken" loop for us.
    paginator = ec2_client.get_paginator("describe_security_groups")
    for page in paginator.paginate():
        security_groups.extend(page.get("SecurityGroups", []))
    return security_groups


# ======================================================================
# SECTION 6: BUILD THE COMPLIANCE REPORT (Python dict)
# ======================================================================
def _build_report(all_findings, scanned_groups_count, regions_scanned, account_id):
    """
    WHAT: Assemble the final report object (a dict) from the raw findings.
    WHY : A single well-structured object is easy to (a) dump to JSON,
          (b) flatten to CSV, and (c) summarise in an email — one source
          of truth for all three outputs.
    """
    # Count how many DISTINCT security groups had at least one finding.
    # WHY: "3 groups affected" is a clearer headline than "7 findings".
    non_compliant_group_ids = {f["security_group_id"] for f in all_findings}

    # Overall status flag for the summary / email subject line.
    status = "NON_COMPLIANT" if all_findings else "COMPLIANT"

    report = {
        "report_metadata": {
            # ISO-8601 UTC timestamp so reports sort chronologically.
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "aws_account_id": account_id,
            "regions_scanned": regions_scanned,
            "total_security_groups_scanned": scanned_groups_count,
            "total_non_compliant_groups": len(non_compliant_group_ids),
            "total_findings": len(all_findings),
            "compliance_status": status,
        },
        # The detailed list of every violation found.
        "findings": all_findings,
    }
    return report


# ======================================================================
# SECTION 7: CONVERT THE REPORT TO CSV TEXT
# ======================================================================
def _report_to_csv(report):
    """
    WHAT: Turn the findings into CSV text (a spreadsheet-friendly format).
    WHY : Many auditors prefer opening findings in Excel/Sheets. We build
          it in-memory with io.StringIO so we never write a temp file
          (Lambda's only writable disk area is /tmp and we do not need it).
    """
    output = io.StringIO()

    # The column headers for the CSV — order matters for readability.
    fieldnames = [
        "region", "security_group_id", "security_group_name", "vpc_id",
        "severity", "protocol", "port_range", "service", "source_cidr",
        "issue", "recommendation",
    ]

    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()

    # If there are no findings, still emit one friendly row so the CSV
    # is never confusingly empty.
    # WHY: An empty file looks like an error; this makes "all clear" obvious.
    if not report["findings"]:
        writer.writerow({
            "region": "-", "security_group_id": "-", "security_group_name": "-",
            "vpc_id": "-", "severity": "NONE", "protocol": "-", "port_range": "-",
            "service": "-", "source_cidr": "-",
            "issue": "No non-compliant Security Group rules were found.",
            "recommendation": "No action required.",
        })
    else:
        for finding in report["findings"]:
            writer.writerow(finding)

    return output.getvalue()


# ======================================================================
# SECTION 8: UPLOAD THE REPORT TO AMAZON S3
# ======================================================================
def _upload_report_to_s3(s3_client, bucket, report_json, report_csv):
    """
    WHAT: Upload BOTH the JSON and CSV versions of the report to S3 and
          return the S3 keys (paths) they were stored at.
    WHY : Storing both formats covers programmatic use (JSON) and human
          review (CSV). We partition the keys by date (YYYY/MM/DD) so that
          the bucket stays organised and is easy to query with Athena later.
    """
    # Build a timestamp used in the filename, e.g. 20250109T143000Z.
    # WHY: A sortable, collision-resistant name for each hourly report.
    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y%m%dT%H%M%SZ")
    date_prefix = now.strftime("%Y/%m/%d")  # date-partitioned folder path

    json_key = f"reports/{date_prefix}/compliance-report-{timestamp}.json"
    csv_key = f"reports/{date_prefix}/compliance-report-{timestamp}.csv"

    # Upload the JSON report.
    # WHY: ContentType lets browsers/S3 console preview it correctly.
    s3_client.put_object(
        Bucket=bucket,
        Key=json_key,
        Body=report_json.encode("utf-8"),
        ContentType="application/json",
    )

    # Upload the CSV report.
    s3_client.put_object(
        Bucket=bucket,
        Key=csv_key,
        Body=report_csv.encode("utf-8"),
        ContentType="text/csv",
    )

    logger.info("Uploaded reports to s3://%s/%s and .csv", bucket, json_key)
    return json_key, csv_key


# ======================================================================
# SECTION 9: SEND THE EMAIL NOTIFICATION VIA AMAZON SNS
# ======================================================================
def _send_notification(sns_client, topic_arn, report, bucket, json_key):
    """
    WHAT: Publish a concise email summary to the SNS topic. Everyone
          subscribed to the topic (i.e. the admin email) receives it.
    WHY : People should not have to open S3 to know the result. The email
          gives the headline numbers and points to the full report in S3.
    """
    meta = report["report_metadata"]

    # Build a clear subject line so the result is visible without opening
    # the email. e.g. "[NON_COMPLIANT] SG Compliance - 3 group(s) affected".
    if meta["compliance_status"] == "NON_COMPLIANT":
        subject = (f"[NON_COMPLIANT] SG Compliance - "
                   f"{meta['total_non_compliant_groups']} group(s) affected")
    else:
        subject = "[COMPLIANT] SG Compliance - all clear"
    # SNS email subjects have a 100-character hard limit; trim to be safe.
    subject = subject[:100]

    # ---- Build the plain-text email body ----
    # WHY: Plain text is universally readable in every email client.
    lines = []
    lines.append("AWS Security Group Compliance Report")
    lines.append("=" * 40)
    lines.append(f"Generated (UTC) : {meta['generated_at_utc']}")
    lines.append(f"AWS Account     : {meta['aws_account_id']}")
    lines.append(f"Regions scanned : {', '.join(meta['regions_scanned'])}")
    lines.append(f"Groups scanned  : {meta['total_security_groups_scanned']}")
    lines.append(f"Status          : {meta['compliance_status']}")
    lines.append(f"Findings        : {meta['total_findings']}")
    lines.append(f"Groups affected : {meta['total_non_compliant_groups']}")
    lines.append("")
    lines.append(f"Full report: s3://{bucket}/{json_key}")
    lines.append("")

    if report["findings"]:
        lines.append("Top findings")
        lines.append("-" * 40)
        # Only include the first 20 findings so the email never becomes huge.
        # WHY: The complete list always lives in S3; the email is a summary.
        for f in report["findings"][:20]:
            lines.append(
                f"[{f['severity']}] {f['security_group_id']} "
                f"({f['security_group_name']}) - {f['service']} "
                f"port {f['port_range']} open to {f['source_cidr']}"
            )
        if len(report["findings"]) > 20:
            remaining = len(report["findings"]) - 20
            lines.append(f"...and {remaining} more (see the full report in S3).")
    else:
        lines.append("No non-compliant Security Group rules were found. ")

    message_body = "\n".join(lines)

    # Publish to SNS. SNS then delivers the email to every confirmed
    # subscriber of the topic.
    sns_client.publish(
        TopicArn=topic_arn,
        Subject=subject,
        Message=message_body,
    )
    logger.info("Published SNS notification to %s", topic_arn)


# ======================================================================
# SECTION 10: THE LAMBDA ENTRY POINT
# ======================================================================
def lambda_handler(event, context):
    """
    WHAT: The function AWS Lambda calls on every invocation. It orchestrates
          all the steps above: read config -> scan -> report -> store -> notify.
    WHY : Lambda always calls a single named handler (here
          `lambda_handler`). Keeping orchestration here and logic in small
          helper functions makes the whole thing easy to read and test.

    `event`   = the trigger payload (from EventBridge; we do not need its
                contents, but Lambda always passes it).
    `context` = runtime info from Lambda. We use it to discover the AWS
                account ID WITHOUT needing an extra API call/permission.
    """
    logger.info("Compliance check started. Event: %s", json.dumps(event))

    # ---- STEP 1: Read configuration from environment variables ----
    # WHY: Nothing is hard-coded; the same code works in any account by
    #      simply changing these Lambda environment variables.
    bucket = os.environ.get("REPORT_BUCKET_NAME")
    topic_arn = os.environ.get("SNS_TOPIC_ARN")

    # SCAN_REGIONS: optional comma-separated list, e.g. "us-east-1,eu-west-1".
    # If empty, we default to the region the Lambda itself runs in.
    # WHY: Lets you audit multiple regions without code changes, while
    #      keeping the default simple and permissions minimal.
    scan_regions_env = os.environ.get("SCAN_REGIONS", "").strip()
    default_region = os.environ.get("AWS_REGION", "us-east-1")  # set by Lambda
    if scan_regions_env:
        regions_to_scan = [r.strip() for r in scan_regions_env.split(",") if r.strip()]
    else:
        regions_to_scan = [default_region]

    # STRICT_MODE: "true" flags ANY world-open inbound rule, not just
    # sensitive ports. Anything else (or unset) = normal mode.
    flag_all_world_open = os.environ.get("STRICT_MODE", "false").lower() == "true"

    # Fail fast with a clear message if required config is missing.
    # WHY: A helpful error in CloudWatch beats a confusing crash later.
    if not bucket or not topic_arn:
        error_msg = ("Missing required environment variables. "
                     "REPORT_BUCKET_NAME and SNS_TOPIC_ARN must both be set.")
        logger.error(error_msg)
        raise ValueError(error_msg)

    # ---- STEP 2: Work out the AWS account ID from the Lambda context ----
    # WHAT: context.invoked_function_arn looks like:
    #       arn:aws:lambda:<region>:<ACCOUNT_ID>:function:<name>
    #       so the account id is the 5th ':'-separated field (index 4).
    # WHY : This avoids calling STS, keeping our IAM permissions minimal.
    try:
        account_id = context.invoked_function_arn.split(":")[4]
    except (AttributeError, IndexError):
        account_id = "unknown"  # e.g. when running local unit tests

    # ---- STEP 3: Scan every requested region for Security Groups ----
    all_findings = []
    total_groups_scanned = 0
    for region in regions_to_scan:
        # Create a region-specific EC2 client.
        # WHY: EC2 is a regional service, so we need one client per region.
        ec2_client = boto3.client("ec2", region_name=region)
        try:
            security_groups = _get_all_security_groups(ec2_client)
        except ClientError as err:
            # Log and skip a region we cannot read rather than failing the
            # whole run — the other regions still get audited.
            logger.error("Could not read Security Groups in %s: %s", region, err)
            continue

        total_groups_scanned += len(security_groups)
        logger.info("Region %s: found %d Security Group(s).",
                    region, len(security_groups))

        # Evaluate each Security Group and collect any findings.
        for sg in security_groups:
            all_findings.extend(
                _evaluate_security_group(sg, region, flag_all_world_open)
            )

    # ---- STEP 4: Build the report object ----
    report = _build_report(
        all_findings=all_findings,
        scanned_groups_count=total_groups_scanned,
        regions_scanned=regions_to_scan,
        account_id=account_id,
    )

    # ---- STEP 5: Serialise the report to JSON + CSV ----
    # indent=2 makes the JSON human-readable in the S3 console.
    report_json = json.dumps(report, indent=2)
    report_csv = _report_to_csv(report)

    # ---- STEP 6: Upload both reports to S3 ----
    s3_client = boto3.client("s3")
    json_key, _csv_key = _upload_report_to_s3(
        s3_client, bucket, report_json, report_csv
    )

    # ---- STEP 7: Send the email summary via SNS ----
    sns_client = boto3.client("sns")
    _send_notification(sns_client, topic_arn, report, bucket, json_key)

    logger.info("Compliance check finished. Status=%s Findings=%d",
                report["report_metadata"]["compliance_status"],
                report["report_metadata"]["total_findings"])

    # ---- STEP 8: Return a small summary ----
    # WHY: This value shows up in the Lambda console "Test" output and in
    #      CloudWatch, which is handy for the "successful execution"
    #      screenshot the project requires.
    return {
        "statusCode": 200,
        "body": {
            "compliance_status": report["report_metadata"]["compliance_status"],
            "total_security_groups_scanned": total_groups_scanned,
            "total_findings": report["report_metadata"]["total_findings"],
            "report_location": f"s3://{bucket}/{json_key}",
        },
    }
