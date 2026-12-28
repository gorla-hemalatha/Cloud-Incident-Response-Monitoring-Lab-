# AWS Cloud Incident Response

> Note 1: This project is currently validated locally (syntax, template references, and mocked unit tests). Live AWS deployment and end-to-end testing have not been run yet.

> Note 2: Deploying this stack creates real AWS resources (`t3.micro` EC2, 8 GB `gp3` EBS volume, and a public IPv4 address) that may incur charges depending on your Free Tier eligibility, region, and current AWS offer. Delete the stack with `sam delete` when you finish testing.

### Project Summary

When a small web app running on EC2 hits a CPU spike, someone usually has to notice the slowdown, check metrics, log in, figure out what happened, and restart the service. Blindly rebooting the entire EC2 instance drops active connections and hides what caused the spike.

This project automates that first-response loop using AWS SAM and Python. A CloudWatch alarm triggers when CPU stays high, EventBridge hands the event to a Lambda function, and Lambda handles duplicate suppression, DynamoDB logging, SNS email alerts, and a targeted service restart over AWS Systems Manager — no SSH port 22 needed.

The repo is built with three main pieces: `template.yaml` (infrastructure), `lambda_function.py` (incident handler), and `sample-event.json` (local test payload).

### Features

- Monitors EC2 `CPUUtilization` on basic 5-minute CloudWatch metrics (no detailed monitoring cost).
- Routes `ALARM` and `OK` state changes through EventBridge to a Python 3.12 Lambda function.
- Logs every incident in an on-demand (`PAY_PER_REQUEST`) DynamoDB table.
- Prevents duplicate events and restart loops with a configurable cooldown window.
- Sends SNS email alerts for new incidents, cooldown skips, remediation outcomes, and `OK` recovery.
- Runs diagnostics (`uptime`, `free -m`, top CPU processes) and restarts only the target service (`httpd`) via SSM instead of rebooting EC2.
- Verifies recovery locally (`systemctl is-active` and HTTP `200` on `http://127.0.0.1`).
- Keeps instance security tight: IMDSv2 enforced, encrypted EBS root volume, no inbound SSH, and least-privilege IAM roles.

### Tech Stack

AWS SAM / CloudFormation, Python 3.12 (`boto3`), Amazon EC2 (Amazon Linux 2023 + `httpd`), CloudWatch, EventBridge, Lambda, DynamoDB, SNS, Systems Manager (SSM), and IAM.

### Getting Started

#### Prerequisites

- An AWS account with permissions to create CloudFormation/SAM stacks and IAM roles
- AWS CLI v2 (`aws configure`)
- [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html)
- Python 3.12+ (for local checks)
- Your default VPC ID and a public subnet ID with auto-assign public IPv4 enabled (avoids needing a NAT Gateway)

You can grab the VPC and subnet IDs with:

```bash
aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query "Vpcs[0].VpcId" --output text
aws ec2 describe-subnets --filters Name=default-for-az,Values=true --query "Subnets[].{SubnetId:SubnetId,AZ:AvailabilityZone,PublicIP:MapPublicIpOnLaunch}" --output table
```

#### Build and Deploy

```bash
sam validate --template template.yaml --lint
sam build
sam deploy --guided
```

During the guided setup, fill in your `NotificationEmail`, `VpcId`, and `SubnetId`, and allow SAM CLI to create IAM roles. Check your inbox afterward and click **Confirm subscription** on the AWS Notifications email — SNS won't deliver alerts until you confirm.

#### Config Parameters

Useful parameters you can override in `template.yaml` or during `sam deploy --guided`:

```text
InstanceType=t3.micro          # t3.micro, t2.micro, or t3.small
HttpIngressCidr=0.0.0.0/0      # Restrict to <YOUR_IP>/32 for tighter access
CpuAlarmThreshold=70           # CPU percentage that triggers the alarm
AlarmEvaluationPeriods=2       # Number of 5-minute periods before ALARM fires
CooldownMinutes=15             # Wait window before remediating the same alarm again
EnableRemediation=true         # Set to false to test alerting without running SSM
RemediationServiceName=httpd   # systemd service restarted during remediation
```

### Testing and How It Works

After deploying, there is no separate dashboard UI — open the `WebAppUrl` stack output to see the Apache test page, and inspect activity in CloudWatch, DynamoDB, SSM Run Command, and your email inbox.

To force a quick alarm test (replace placeholders with your CloudFormation stack outputs):

```bash
aws cloudwatch set-alarm-state \
  --alarm-name <ALARM_NAME> \
  --state-value ALARM \
  --state-reason "Manual test"
```

If you want to generate real CPU load instead, run this on the EC2 instance through SSM Session Manager or Run Command:

```bash
systemd-run --unit=cloudops-demo-load /bin/sh -c 'while :; do :; done'
```

When the alarm enters `ALARM`, EventBridge invokes Lambda. Lambda checks DynamoDB for the last 5 records of that alarm, skips exact duplicate `event_id`s (`SKIPPED_DUPLICATE`) or repeats inside the cooldown window (`SKIPPED_COOLDOWN`), writes an `IN_PROGRESS` record, and sends an initial SNS alert. It then triggers `AWS-RunShellScript` on the EC2 instance to capture basic diagnostics, stop `cloudops-demo-load` if it's running, restart `httpd`, and check for HTTP `200`. Finally, Lambda polls the command result, updates DynamoDB to `REMEDIATED` or `REMEDIATION_FAILED`, and emails the outcome. When CloudWatch later flips back to `OK`, Lambda logs `RESOLVED` and sends a recovery email without touching EC2.

Check recorded incidents anytime with:

```bash
aws dynamodb scan --table-name <TABLE_NAME>
```

To test failure handling, temporarily redeploy with `RemediationServiceName=nonexistent-service`, trigger `ALARM`, confirm `REMEDIATION_FAILED` appears in DynamoDB and email, then switch it back to `httpd`.

For quick offline checks without AWS:

```bash
python -m py_compile lambda_function.py
python -m json.tool sample-event.json > /dev/null
```

### Project Files

- `template.yaml` — SAM / CloudFormation template (`11` parameters, `13` resources, `7` outputs)
- `lambda_function.py` — EventBridge handler for logging, cooldown checks, SNS alerts, and SSM remediation
- `sample-event.json` — sample CloudWatch alarm EventBridge payload with placeholder IDs
- `.gitignore` — excludes `.aws-sam/`, `samconfig.toml`, Python caches, `.env`, and key files

### Cleanup

When you're done testing, delete the stack so EC2, EBS, and public IPv4 resources stop billing:

```bash
sam delete --stack-name aws-cloud-incident-response
```

### Current Limitations

- **Local validation only so far:** `lambda_function.py` syntax, `sample-event.json` JSON validity, `template.yaml` YAML/reference checks, and 10 mocked unit tests (stubbed `boto3`/`botocore`) have passed. Live AWS deployment and real alarm/SSM runs are still pending (AWS SAM CLI is not installed in this environment).
- **Remediation scope:** restarting `httpd` fixes a stuck service or stops the `cloudops-demo-load` unit, not genuine high traffic (which needs scaling) or recurring code bugs.
- **Async recovery:** SSM verifies HTTP `200` immediately, while CloudWatch returns to `OK` on the next 5-minute evaluation period.
- **IAM & network notes:** `ssm:GetCommandInvocation` uses `Resource: "*"` because AWS IAM doesn't support resource-level ARNs for it, and `HttpIngressCidr` defaults to `0.0.0.0/0` unless you restrict it.
