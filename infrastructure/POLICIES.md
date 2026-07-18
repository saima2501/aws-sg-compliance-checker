# IAM policies explained

JSON does not allow comments, and AWS IAM **rejects** any policy document that
contains extra keys (you would get a `MalformedPolicyDocument` error). So the
policy files in this folder are kept as clean, valid JSON, and every statement
is explained here instead.

---

## `lambda-trust-policy.json` — the trust policy

**What it is:** the "who is allowed to *assume* (wear) this role" policy.

**Why it exists:** an IAM role does nothing until some principal is allowed to
assume it. This policy allows **only the AWS Lambda service**
(`lambda.amazonaws.com`) to assume the role via `sts:AssumeRole`. No human user
and no other service can borrow these permissions — which is exactly what we
want for a role that only the Lambda function should use.

---

## `lambda-permissions-policy.json` — the permissions policy

**What it is:** the exact set of actions the Lambda is allowed to perform.
**Why it matters:** this is the *least-privilege* boundary. If the function (or
its code) were ever compromised, the damage is limited to what these four
statements allow — nothing else.

Before use, three tokens must be replaced with your real ARNs
(`deploy.sh` does this automatically; for the console you do it by hand):

| Token | Replace with |
|---|---|
| `REPLACE_WITH_S3_BUCKET_ARN` | `arn:aws:s3:::<your-bucket-name>` |
| `REPLACE_WITH_SNS_TOPIC_ARN` | your SNS topic ARN |
| `REPLACE_WITH_LOG_GROUP_ARN` | `arn:aws:logs:<region>:<account-id>:log-group:/aws/lambda/<function-name>:*` |

### Statement `ReadSecurityGroupsOnly`
- **What:** allows `ec2:DescribeSecurityGroups`.
- **Why:** the checker must list/read Security Groups in order to audit them.
- **Why `Resource: "*"`:** EC2 `Describe*` actions do **not** support
  resource-level permissions (an AWS platform limitation). The action is
  strictly **read-only** and cannot change anything, so this is still
  least-privilege.

### Statement `WriteComplianceReportsToS3`
- **What:** allows `s3:PutObject`, scoped to `<bucket-arn>/*` only.
- **Why:** the function needs to upload the JSON and CSV reports. Scoping to
  this one bucket means it can never write anywhere else.

### Statement `PublishEmailViaSNS`
- **What:** allows `sns:Publish`, scoped to your topic ARN only.
- **Why:** the function needs to send the email summary. Scoping to this one
  topic means it cannot publish to any other topic.

### Statement `WriteOwnCloudWatchLogs`
- **What:** allows `logs:CreateLogGroup`, `logs:CreateLogStream`,
  `logs:PutLogEvents`, scoped to this function's log group only.
- **Why:** this is what lets the function write execution logs to CloudWatch
  (used for debugging and the "successful run" evidence). Scoping to the
  function's own log group prevents it from touching other log groups.
