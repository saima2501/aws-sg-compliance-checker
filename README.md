# Automated AWS Security Group Compliance Checker using Terraform

![Terraform](https://img.shields.io/badge/Terraform-IaC-623CE4?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-Cloud-FF9900?logo=amazonaws&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)
![License](https://img.shields.io/badge/License-MIT-green)

## Project Highlights

- ✅ Infrastructure as Code using Terraform
- ✅ Fully Serverless Architecture
- ✅ Automated Hourly Compliance Monitoring
- ✅ AWS Lambda + EventBridge + SNS + S3
- ✅ JSON & CSV Compliance Reports
- ✅ Email Notifications
- ✅ Least-Privilege IAM
- ✅ Cloud Security Best Practices

## Tech Stack

Terraform • AWS Lambda • Amazon EC2 • Amazon S3 • Amazon SNS • Amazon EventBridge • AWS IAM • Amazon CloudWatch • Python (Boto3)

A **serverless cloud security monitoring solution** that automatically audits every Amazon EC2 Security Group in your AWS account, detects insecure inbound rules (such as SSH or RDP exposed to the public internet), generates compliance reports, stores them securely in Amazon S3, and sends email notifications through Amazon SNS.

The complete infrastructure is provisioned using **Terraform**, making the deployment reproducible, automated, and easy to manage.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Architecture Diagram](#2-architecture-diagram)
3. [Project Screenshots](#3-project-screenshots)
4. [AWS Services Used](#4-aws-services-used)
5. [IAM Permissions Required](#5-iam-permissions-required)
6. [Repository Structure](#6-repository-structure)
7. [Prerequisites](#7-prerequisites)
8. [Deployment using Terraform](#8-deployment-using-terraform)
9. [Configuration Reference](#9-configuration-reference)
10. [Compliance Rules Implemented](#10-compliance-rules-implemented)
11. [Sample Compliance Report](#11-sample-compliance-report)
12. [Verifying the Project](#12-verifying-the-project)
13. [Running Tests Locally](#13-running-tests-locally)
14. [Cleaning Up](#14-cleaning-up)
15. [Challenges / Issues Encountered](#15-challenges--issues-encountered-during-development)
16. [Future Enhancements](#16-future-enhancements)
17. [Author](#17-author)
18. [License](#18-license)

---

## 1. Project overview

Misconfigured Security Groups are one of the most common causes of AWS security
incidents — a single rule that allows `0.0.0.0/0` (the entire internet) to reach
port 22 (SSH) or 3389 (RDP) can expose a server to the world.

This project continuously guards against that by running an automated audit:

- **Amazon EventBridge** triggers an **AWS Lambda** function every **1 hour**.
- The **Lambda (Python)** reads all Security Groups, checks each inbound rule
  against a defined policy, and identifies non-compliant rules.
- A **compliance report** (JSON **and** CSV) is generated and uploaded to an
  **Amazon S3** bucket, organised by date.
- An **email summary** is sent through **Amazon SNS** so administrators are
  notified after every scan.

The entire workflow is serverless, fully automated using Amazon EventBridge, and the complete AWS infrastructure is provisioned using Terraform following Infrastructure as Code (IaC) best practices.

---

## 2. Architecture diagram

<p align="center">
  <img src="docs/architecture-diagram.png" alt="Architecture Diagram" width="900"/>
</p>

**Flow:** `EventBridge (rate: 1 hour)` → `Lambda (Python compliance check)` →
uses an `IAM Role (least privilege)` to → `write report to S3` **and**
`send email via SNS`.

---
## 3. Project Screenshots

## EventBridge Scheduler

Automatically triggers the compliance scan every hour.

![EventBridge Scheduler](docs/screenshots/eventbridge-rule.png)

---

## AWS Lambda Function

The serverless Python function that scans Security Groups and generates compliance reports.

![Lambda Function](docs/screenshots/lambda-function.png)

---

## IAM Role

Execution role attached to the Lambda function with least-privilege permissions.

![IAM Role](docs/screenshots/iam-role.png)

---

## Security Groups

Sample compliant and non-compliant Security Groups created for testing.

![Security Groups](docs/screenshots/security-groups.png)

---

## S3 Bucket

Compliance reports are automatically stored in Amazon S3.

![S3 Bucket](docs/screenshots/s3-buckets.png)

---

## CSV Compliance Report

Generated CSV report stored in the S3 bucket.

![CSV Report](docs/screenshots/s3-reports-csv.png)

---

## JSON Compliance Report

Generated JSON report stored in the S3 bucket.

![JSON Report](docs/screenshots/s3-reports-json.png)

---

## SNS Email Notification

Email alert sent whenever the compliance scan completes.

![Email Notification](docs/screenshots/email-notification.png)

---

## Successful Lambda Execution

Manual execution of the Lambda function showing a successful run.

![Successful Execution](docs/screenshots/successful-lambda-execution.png)

## 4. AWS services used

| Service | Role in this project | Why it was chosen |
|---|---|---|
| **Amazon EventBridge** | Triggers the Lambda every hour on a schedule | Reliable, fully-managed "cron in the cloud" — no server needed to run a scheduler |
| **AWS Lambda** | Runs the Python audit logic | Serverless; you pay only for the few seconds each scan runs |
| **Amazon EC2 (Security Groups)** | The resource being audited (read-only) | This is what we are checking for compliance |
| **Amazon S3** | Stores the generated compliance reports | Cheap, extremely durable (11 nines), easy to query later |
| **Amazon SNS** | Sends the email notification | Fully-managed email delivery; no SMTP server or mail credentials to manage |
| **Amazon CloudWatch Logs** | Captures Lambda execution logs | Debugging + the audit trail of every run |
| **AWS IAM** | Grants the Lambda least-privilege access | Security best practice — the function can do only what it needs |

---

## 5. IAM permissions required

The Lambda runs under a dedicated IAM role. Its **trust policy** allows only the
Lambda service to assume it, and its **permissions policy** grants the minimum
access needed. Both files live in [`infrastructure/`](infrastructure/).

| Permission | Scope | Why it is needed |
|---|---|---|
| `ec2:DescribeSecurityGroups` | `*` (read-only — see note) | List/read Security Groups to audit them |
| `s3:PutObject` | your reports bucket only | Upload the report files |
| `sns:Publish` | your topic only | Send the email summary |
| `logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents` | this function's log group only | Write execution logs to CloudWatch |

> **Note on the `*` for EC2:** AWS EC2 `Describe*` actions do **not** support
> resource-level restrictions — this is an AWS platform limitation, not an
> over-grant. The action is strictly read-only and cannot modify anything, so
> the policy remains least-privilege.

---

## 6. Repository Structure

```text
aws-sg-compliance-checker/
│
├── README.md
├── LICENSE
├── .gitignore
├── requirements.txt
│
├── terraform/
│   ├── versions.tf
│   ├── provider.tf
│   ├── variables.tf
│   ├── terraform.tfvars.example
│   ├── security_groups.tf
│   ├── s3.tf
│   ├── iam.tf
│   ├── lambda.tf
│   ├── sns.tf
│   ├── eventbridge.tf
│   ├── outputs.tf
│
├── src/
│   └── lambda_function.py
│
├── infrastructure/
│   ├── lambda-trust-policy.json
│   ├── lambda-permissions-policy.json
│   └── POLICIES.md
│
├── samples/
│   ├── sample_report.json
│   └── sample_report.csv
│
├── tests/
│   └── test_lambda_function.py
│
└── docs/
    ├── architecture-diagram.png
    └── screenshots/
```

### Folder Description

| Folder/File | Purpose |
|-------------|---------|
| **terraform/** | Infrastructure as Code (Terraform configuration files) |
| **src/** | Python source code for the AWS Lambda function |
| **infrastructure/** | IAM trust policy and permission policy documents |
| **samples/** | Sample JSON and CSV compliance reports |
| **tests/** | Unit tests for the Lambda function |
| **docs/** | Architecture diagram and project screenshots |
| **requirements.txt** | Python dependencies |
| **README.md** | Project documentation |

---

## 7. Prerequisites

Before deploying the project, ensure the following software is installed.

### Required Software

- AWS Account
- IAM User with Administrator permissions (for deployment)
- AWS CLI v2
- Terraform v1.5 or later
- Python 3.12
- Git

---

### Configure AWS CLI

Run:

```bash
aws configure
```

Enter:

- AWS Access Key ID
- AWS Secret Access Key
- Default Region (example: `ap-south-1`)
- Output Format (`json`)

Verify the configuration:

```bash
aws sts get-caller-identity
```

You should receive your AWS Account ID and IAM User ARN.

---

## 8. Deployment using Terraform

This project uses **Terraform** to provision all AWS infrastructure automatically.

### Step 1 — Clone the Repository

```bash
git clone https://github.com/saima2501/aws-sg-compliance-checker.git
```

Move into the project directory:

```bash
cd aws-sg-compliance-checker/terraform
```

---

### Step 2 — Configure Variables

Create your configuration file:

```bash
Copy-Item terraform.tfvars.example terraform.tfvars
```

Update the following values:

```hcl
aws_region = "ap-south-1"

bucket_name = "your-unique-s3-bucket"

notification_email = "your-email@example.com"
```

---

### Step 3 — Initialize Terraform

```bash
terraform init
```

Terraform downloads the required providers.

---

### Step 4 — Validate the Configuration

```bash
terraform validate
```

This verifies the Terraform configuration before deployment.

---

### Step 5 — Preview Infrastructure

```bash
terraform plan
```

Terraform displays all AWS resources that will be created.

---

### Step 6 — Deploy Infrastructure

```bash
terraform apply
```

Type:

```text
yes
```

Terraform provisions:

- Amazon S3 Bucket
- AWS Lambda Function
- IAM Role & Policies
- Amazon SNS Topic
- EventBridge Scheduler
- Security Groups

---

### Step 7 — Confirm SNS Subscription

AWS sends a confirmation email.

Click **Confirm Subscription**.

Without confirmation, SNS cannot deliver notifications.

---

### Step 8 — Test the Lambda Function

Open:

AWS Console

→ Lambda

→ security-group-compliance-checker

→ Test

Use:

```json
{}
```

The function will:

- Scan Security Groups
- Generate Reports
- Upload Reports to Amazon S3
- Send Email Notification

---

## 9. Configuration Reference

The deployment is configured using **terraform.tfvars**.

| Variable | Description |
|-----------|-------------|
| `aws_region` | AWS Region where resources will be deployed |
| `bucket_name` | Globally unique Amazon S3 bucket name |
| `notification_email` | Email address for SNS notifications |
| `project_name` | Name used for tagging AWS resources |
| `lambda_function_name` | AWS Lambda Function name |

A template configuration is provided in:

```text
terraform/terraform.tfvars.example
```

Never commit your actual `terraform.tfvars` file to GitHub because it contains account-specific configuration.

---

## 10. Compliance rules implemented

The policy is defined in **SECTION 1** of
[`src/lambda_function.py`](src/lambda_function.py) and is easy to edit.

**A Security Group inbound rule is flagged as NON-COMPLIANT when:**

1. Its source is **open to the entire internet** — i.e. `0.0.0.0/0` (IPv4) or
   `::/0` (IPv6) — **AND**
2. It exposes one of the **sensitive ports** below (or opens **all** traffic).

| Port(s) | Service | Severity |
|---|---|---|
| 22 | SSH | CRITICAL |
| 3389 | RDP | CRITICAL |
| 23 | Telnet | CRITICAL |
| 2375 | Docker API | CRITICAL |
| 21 | FTP | HIGH |
| 3306 | MySQL / MariaDB | HIGH |
| 5432 | PostgreSQL | HIGH |
| 1433 | Microsoft SQL Server | HIGH |
| 1521 | Oracle DB | HIGH |
| 27017 | MongoDB | HIGH |
| 6379 | Redis | HIGH |
| 9200 | Elasticsearch | HIGH |
| 11211 | Memcached | HIGH |
| 5601 | Kibana | MEDIUM |
| **any** protocol `-1` (all traffic) | ALL PORTS/PROTOCOLS | CRITICAL |

Additional detection details:
- **Port ranges are handled correctly.** A rule opening `0–65535` to the world
  is caught because it *contains* sensitive ports like 22 and 3389.
- **Protocol is respected.** A UDP rule on port 22 is not flagged as SSH
  (SSH is TCP).
- **Strict mode** (`STRICT_MODE=true`) additionally flags **any** world-open
  inbound rule as a `LOW` finding, even on non-sensitive ports.

To customise: edit `SENSITIVE_PORTS`, `OPEN_TO_WORLD_CIDRS`, or
`DEFAULT_RECOMMENDATION` in the Lambda file — no other code changes needed.

---

## 11. Sample compliance report

Full examples are in [`samples/`](samples/). Reports are produced in **both**
JSON and CSV and stored in S3 under
`reports/YYYY/MM/DD/compliance-report-<timestamp>.json` (and `.csv`).

Abbreviated JSON example:

```json
{
  "report_metadata": {
    "generated_at_utc": "2025-01-09T14:30:00+00:00",
    "aws_account_id": "111122223333",
    "regions_scanned": ["us-east-1", "eu-west-1"],
    "total_security_groups_scanned": 12,
    "total_non_compliant_groups": 3,
    "total_findings": 4,
    "compliance_status": "NON_COMPLIANT"
  },
  "findings": [
    {
      "region": "us-east-1",
      "security_group_id": "sg-0a1b2c3d4e5f",
      "security_group_name": "web-server-sg",
      "severity": "CRITICAL",
      "protocol": "tcp",
      "port_range": "22",
      "service": "SSH",
      "source_cidr": "0.0.0.0/0",
      "issue": "SSH (port 22) is open to the entire internet via 0.0.0.0/0.",
      "recommendation": "Restrict the inbound source to a specific trusted CIDR ..."
    }
  ]
}
```

The matching email looks like:

```
Subject: [NON_COMPLIANT] SG Compliance - 3 group(s) affected

AWS Security Group Compliance Report
========================================
Generated (UTC) : 2025-01-09T14:30:00+00:00
AWS Account     : 111122223333
Regions scanned : us-east-1, eu-west-1
Groups scanned  : 12
Status          : NON_COMPLIANT
Findings        : 4
Groups affected : 3

Full report: s3://<your-bucket>/reports/2025/01/09/compliance-report-...json

Top findings
----------------------------------------
[CRITICAL] sg-0a1b2c3d4e5f (web-server-sg) - SSH port 22 open to 0.0.0.0/0
[CRITICAL] sg-0a1b2c3d4e5f (web-server-sg) - RDP port 3389 open to 0.0.0.0/0
[HIGH]     sg-1122334455ff (database-sg) - MySQL/MariaDB port 3306 open to 0.0.0.0/0
[CRITICAL] sg-9988776655aa (legacy-sg) - ALL TRAFFIC port ALL open to 0.0.0.0/0
```

---

## 12. Verifying the Project

After deploying the infrastructure using Terraform, verify that every AWS service is functioning correctly.

### 1. Verify Security Groups

Open:

```
AWS Console
→ EC2
→ Security Groups
```

Confirm that Terraform created:

- SG-Compliant
- SG-Bad-SSH
- SG-Bad-RDP

The two "Bad" Security Groups are intentionally configured with insecure inbound rules to demonstrate the compliance checker.

---

### 2. Verify Lambda

Open:

```
AWS Console
→ Lambda
→ security-group-compliance-checker
```

Create a test event:

```json
{}
```

Run the test.

The execution should complete successfully.

---

### 3. Verify Reports

Open:

```
AWS Console
→ Amazon S3
→ Your Reports Bucket
```

A new JSON and CSV report should appear inside:

```
reports/YYYY/MM/DD/
```

---

### 4. Verify Email Notification

Open your email inbox.

A compliance notification should be received from Amazon SNS summarizing:

- Compliance Status
- Groups Scanned
- Findings
- Affected Security Groups

---

### 5. Verify EventBridge

Open:

```
AWS Console
→ Amazon EventBridge Scheduler
```

Confirm the schedule is enabled.

The Lambda should execute automatically every hour.

---

### 6. Verify CloudWatch Logs

Open:

```
AWS Console
→ CloudWatch
→ Log Groups
→ /aws/lambda/security-group-compliance-checker
```

Verify successful Lambda execution logs.

---

## 13. Running Tests locally

The project includes 14 unit tests that verify the detection logic **without
touching AWS** (all AWS calls are mocked).

```bash
# from the project root
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# run with pytest...
python -m pytest -v
# ...or with the built-in test runner
python -m unittest -v tests.test_lambda_function
```

Expected result: **14 passed**.

---

## 14. Cleaning Up

After completing the project or demonstration, remove all AWS resources to avoid unnecessary charges.

Since the infrastructure was provisioned using Terraform, cleanup is performed with a single command.

```bash
cd terraform

terraform destroy
```

Type:

```text
yes
```

Terraform automatically removes:

- Amazon S3 Bucket
- AWS Lambda Function
- IAM Role & IAM Policies
- Amazon SNS Topic
- EventBridge Scheduler
- Security Groups

This restores the AWS account to its original state.

---

## 15. Challenges / issues encountered during development

These are real gotchas addressed in the code/scripts (useful for your write-up):

1. **Migrating from manual deployment to Infrastructure as Code**
   Initially, the project was designed using manual AWS Console deployment. It was later migrated to Terraform, allowing the complete AWS infrastructure to be deployed automatically. This improved reproducibility, version control, and simplified future deployments.
2. **Port ranges hiding sensitive ports.** A rule opening `0–65535` technically
   exposes SSH/RDP. The checker tests whether each sensitive port *falls within
   the range* rather than looking for exact single-port matches.
3. **The `-1` "all traffic" protocol.** Such rules have no `FromPort`/`ToPort`.
   Naive code crashes on the missing fields; the checker guards against `None`
   and treats all-traffic-to-world as a single CRITICAL finding.
4. **IPv6 blind spots.** `0.0.0.0/0` is only IPv4. The checker also inspects
   `Ipv6Ranges` for `::/0` so IPv6 exposure is not missed.
5. **IAM eventual consistency.** Immediately creating a Lambda after creating
   its role sometimes fails with "cannot assume role". Terraform deployment may require a short propagation delay before newly created IAM roles can be assumed by AWS Lambda.
6. **S3 `us-east-1` quirk.** Creating a bucket in `us-east-1` must **not**
   include a `LocationConstraint`, unlike every other region. The script
   handles both cases.
7. **SNS email requires confirmation.** No emails arrive until the recipient
   clicks the one-time confirmation link — an easy step to forget, so it is
   called out prominently in the deploy output and the README.
8. **Least privilege vs. EC2 `Describe*`.** EC2 describe actions cannot be
   scoped to specific resources, so the policy uses `Resource: "*"` for that one
   read-only action while keeping S3/SNS/logs tightly scoped.
9. **No local disk needed.** Lambda's only writable path is `/tmp`. The report
   is built entirely in memory (`io.StringIO`) and streamed straight to S3.

---

## 16. Future Enhancements

The current implementation focuses on detecting publicly exposed Security Groups. Future improvements could include:

- Multi-region Security Group scanning
- Slack and Microsoft Teams notifications
- PDF compliance report generation
- Integration with AWS Security Hub
- Integration with AWS Config Rules
- Real-time monitoring using EventBridge Events
- Compliance dashboard using Amazon QuickSight
- Automatic remediation of insecure Security Groups

## 17. Author

**Saima Sheikh**

B.Tech Computer Science Engineering Student

Project developed as part of cloud and DevOps learning using AWS and Terraform.

GitHub: https://github.com/saima2501

## 18. License

This project is licensed under the MIT License.

Copyright (c) 2026 Saima Sheikh
