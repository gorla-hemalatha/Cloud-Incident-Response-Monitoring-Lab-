"""
AWS Cloud Incident Detection, Response & Automated Remediation Handler.

Triggered by Amazon EventBridge when a CloudWatch CPU alarm changes state.
Workflow:
  1. Parse and validate the EventBridge CloudWatch Alarm event.
  2. Check DynamoDB for duplicate event IDs or recent remediation cooldowns.
  3. Record the incident in DynamoDB.
  4. Send an initial email alert via Amazon SNS.
  5. Run a safe, targeted remediation command via AWS Systems Manager (SSM).
  6. Poll SSM to verify command execution status and local web service health.
  7. Update the DynamoDB incident record with the final outcome.
  8. Send a follow-up SNS notification summarizing the result.

Uses only the Python standard library and boto3 (preinstalled in AWS Lambda).
"""

from datetime import datetime, timedelta, timezone
import json
import logging
import os
import re
import time
import uuid

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Safe allowlist pattern for systemd service names passed to SSM commands.
SERVICE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9._@-]+$")
TERMINAL_SSM_STATUSES = {
    "Success",
    "Failed",
    "Cancelled",
    "TimedOut",
    "Undeliverable",
    "Terminated",
}
DEMO_LOAD_UNIT = "cloudops-demo-load"
MAX_OUTPUT_CHARS = 1500

# Cached AWS clients for container reuse across warm Lambda invocations.
_clients = {}


def get_config():
    """Read runtime configuration from Lambda environment variables."""
    return {
        "table_name": os.environ.get("INCIDENTS_TABLE_NAME", ""),
        "sns_topic_arn": os.environ.get("SNS_TOPIC_ARN", ""),
        "target_instance_id": os.environ.get("TARGET_INSTANCE_ID", ""),
        "remediation_service": os.environ.get("REMEDIATION_SERVICE", "httpd"),
        "cooldown_minutes": int(os.environ.get("COOLDOWN_MINUTES", "15")),
        "poll_interval_seconds": int(os.environ.get("SSM_POLL_INTERVAL_SECONDS", "3")),
        "max_poll_attempts": int(os.environ.get("SSM_MAX_POLL_ATTEMPTS", "10")),
        "enable_remediation": os.environ.get("ENABLE_REMEDIATION", "true").lower() == "true",
    }


def get_aws_clients():
    """Lazily initialize AWS SDK clients so local imports work without credentials."""
    if not _clients:
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
        kwargs = {"region_name": region} if region else {}
        _clients["dynamodb"] = boto3.resource("dynamodb", **kwargs)
        _clients["sns"] = boto3.client("sns", **kwargs)
        _clients["ssm"] = boto3.client("ssm", **kwargs)
    return _clients


def utc_now_iso():
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_timestamp(value):
    """Parse an ISO-8601 UTC timestamp string safely."""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None


def extract_instance_id(detail, fallback_instance_id):
    """Extract the EC2 InstanceId from CloudWatch alarm metric configuration."""
    metrics = detail.get("configuration", {}).get("metrics", [])
    for metric in metrics:
        dimensions = (
            metric.get("metricStat", {})
            .get("metric", {})
            .get("dimensions", {})
        )
        instance_id = dimensions.get("InstanceId")
        if instance_id:
            return instance_id
    return fallback_instance_id


def parse_alarm_event(event, fallback_instance_id):
    """Validate and extract required fields from an EventBridge alarm event."""
    if not isinstance(event, dict):
        raise ValueError("Event payload must be a JSON object.")

    source = event.get("source")
    detail_type = event.get("detail-type")
    if source != "aws.cloudwatch" or detail_type != "CloudWatch Alarm State Change":
        raise ValueError(
            f"Unsupported event source/type: source={source}, detail-type={detail_type}"
        )

    detail = event.get("detail") or {}
    alarm_name = detail.get("alarmName")
    state = detail.get("state") or {}
    new_state = state.get("value")
    if not alarm_name or not new_state:
        raise ValueError("Missing required fields: detail.alarmName or detail.state.value")

    previous_state = (detail.get("previousState") or {}).get("value", "UNKNOWN")
    instance_id = extract_instance_id(detail, fallback_instance_id)

    return {
        "event_id": event.get("id", str(uuid.uuid4())),
        "event_time": event.get("time", utc_now_iso()),
        "region": event.get("region", os.environ.get("AWS_REGION", "unknown")),
        "alarm_name": alarm_name,
        "alarm_state": new_state,
        "previous_state": previous_state,
        "reason": state.get("reason", "No reason provided."),
        "instance_id": instance_id,
    }


def check_duplicate_or_cooldown(table, alarm_id, event_id, cooldown_minutes):
    """
    Query the most recent records for this alarm to prevent duplicate handling.

    Returns a tuple: (skip_reason_or_none, prior_incident_id_or_none).
    Uses a DynamoDB Query on the partition key (no table scan).
    """
    response = table.query(
        KeyConditionExpression=Key("alarm_id").eq(alarm_id),
        ScanIndexForward=False,
        Limit=5,
    )
    items = response.get("Items", [])
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=cooldown_minutes)

    for item in items:
        if item.get("event_id") == event_id:
            return "DUPLICATE_EVENT", item.get("incident_id")

    for item in items:
        if item.get("remediation_attempted"):
            item_ts = parse_iso_timestamp(item.get("timestamp", ""))
            if item_ts and item_ts >= cutoff:
                return "SKIPPED_COOLDOWN", item.get("incident_id")
            break

    return None, None


def create_incident_record(table, incident_data):
    """Write a new incident item to DynamoDB."""
    table.put_item(Item=incident_data)
    logger.info(
        "Recorded incident %s with status %s for alarm %s",
        incident_data["incident_id"],
        incident_data["status"],
        incident_data["alarm_id"],
    )


def update_incident_record(table, alarm_id, timestamp, updates):
    """Update an existing incident record with remediation outcome details."""
    update_parts = []
    expression_names = {}
    expression_values = {}

    for idx, (key, value) in enumerate(updates.items()):
        name_placeholder = f"#k{idx}"
        value_placeholder = f":v{idx}"
        update_parts.append(f"{name_placeholder} = {value_placeholder}")
        expression_names[name_placeholder] = key
        expression_values[value_placeholder] = value

    table.update_item(
        Key={"alarm_id": alarm_id, "timestamp": timestamp},
        UpdateExpression="SET " + ", ".join(update_parts),
        ExpressionAttributeNames=expression_names,
        ExpressionAttributeValues=expression_values,
    )
    logger.info("Updated incident at %s/%s with status %s", alarm_id, timestamp, updates.get("status"))


def send_notification(sns_client, topic_arn, subject, message):
    """Publish a notification message to Amazon SNS (subject capped at 100 chars)."""
    if not topic_arn:
        logger.warning("SNS_TOPIC_ARN is not configured; skipping notification.")
        return

    safe_subject = subject[:100]
    try:
        sns_client.publish(
            TopicArn=topic_arn,
            Subject=safe_subject,
            Message=message,
        )
        logger.info("Sent SNS notification: %s", safe_subject)
    except ClientError:
        logger.exception("Failed to send SNS notification.")


def build_remediation_commands(service_name):
    """
    Build a safe, non-destructive shell script for AWS-RunShellScript.

    Steps:
      1. Capture lightweight diagnostic snapshot (uptime, memory, top CPU processes).
      2. Stop only the dedicated demo CPU load systemd unit if it is running.
      3. Restart the target web application service (never reboot the whole EC2 instance).
      4. Verify the service is active and returns HTTP 200 locally.
    """
    if not SERVICE_NAME_PATTERN.match(service_name):
        raise ValueError(f"Invalid REMEDIATION_SERVICE name: {service_name}")

    return [
        "set -u",
        "echo '=== DIAGNOSTICS BEFORE REMEDIATION ==='",
        "uptime",
        "free -m",
        "ps -eo pid,comm,%cpu,%mem --sort=-%cpu | head -n 6",
        f"if systemctl is-active --quiet {DEMO_LOAD_UNIT}; then",
        f"  echo 'Stopping controlled demo load unit: {DEMO_LOAD_UNIT}'",
        f"  systemctl stop {DEMO_LOAD_UNIT}",
        "fi",
        f"echo 'Restarting target service: {service_name}'",
        f"systemctl restart {service_name}",
        "sleep 2",
        f"if ! systemctl is-active --quiet {service_name}; then",
        f"  echo 'VERIFICATION: FAILED - {service_name} is not active'",
        "  exit 1",
        "fi",
        "HTTP_CODE=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1 || echo '000')",
        "echo \"HTTP_STATUS=${HTTP_CODE}\"",
        "if [ \"${HTTP_CODE}\" != \"200\" ]; then",
        "  echo 'VERIFICATION: FAILED - unexpected HTTP status'",
        "  exit 1",
        "fi",
        "echo '=== DIAGNOSTICS AFTER REMEDIATION ==='",
        "uptime",
        f"echo 'VERIFICATION: HEALTHY - {service_name} active and HTTP 200'",
    ]


def truncate_text(text, max_chars=MAX_OUTPUT_CHARS):
    """Trim long command output so DynamoDB items and emails stay concise."""
    cleaned = (text or "").strip()
    if len(cleaned) <= max_chars:
        return cleaned
    return "...(truncated)...\n" + cleaned[-max_chars:]


def run_ssm_remediation(ssm_client, instance_id, service_name, incident_id):
    """Trigger controlled remediation on the target EC2 instance via SSM."""
    commands = build_remediation_commands(service_name)
    response = ssm_client.send_command(
        InstanceIds=[instance_id],
        DocumentName="AWS-RunShellScript",
        TimeoutSeconds=60,
        Comment=f"Automated CloudOps remediation for incident {incident_id}",
        Parameters={"commands": commands},
    )
    command_id = response["Command"]["CommandId"]
    logger.info("Dispatched SSM command %s to instance %s", command_id, instance_id)
    return command_id


def verify_ssm_command(ssm_client, command_id, instance_id, poll_interval, max_attempts):
    """Poll SSM GetCommandInvocation until completion or polling limit."""
    last_status = "Pending"
    for attempt in range(1, max_attempts + 1):
        try:
            invocation = ssm_client.get_command_invocation(
                CommandId=command_id,
                InstanceId=instance_id,
            )
            last_status = invocation.get("Status", "Unknown")
            if last_status in TERMINAL_SSM_STATUSES:
                return {
                    "ssm_status": last_status,
                    "stdout": truncate_text(invocation.get("StandardOutputContent", "")),
                    "stderr": truncate_text(invocation.get("StandardErrorContent", "")),
                }
        except ClientError as exc:
            # SSM can briefly return InvocationDoesNotExist right after SendCommand.
            error_code = exc.response.get("Error", {}).get("Code", "")
            if error_code != "InvocationDoesNotExist":
                raise

        logger.info(
            "SSM command %s status=%s (attempt %d/%d)",
            command_id,
            last_status,
            attempt,
            max_attempts,
        )
        time.sleep(poll_interval)

    return {
        "ssm_status": "VerificationTimedOut",
        "stdout": "",
        "stderr": f"Command still in status '{last_status}' after {max_attempts} polls.",
    }


def format_response(status_code, incident_id, action, status, details=None):
    """Build a consistent JSON return payload for Lambda."""
    body = {
        "incident_id": incident_id,
        "action": action,
        "status": status,
    }
    if details:
        body["details"] = details
    return {"statusCode": status_code, "body": json.dumps(body)}


def lambda_handler(event, context):
    """Main AWS Lambda entry point for EventBridge CloudWatch Alarm events."""
    config = get_config()
    logger.info("Received event: %s", json.dumps(event))

    try:
        parsed = parse_alarm_event(event, config["target_instance_id"])
    except ValueError as exc:
        logger.error("Invalid event payload: %s", exc)
        return format_response(400, None, "INVALID_EVENT", "REJECTED", str(exc))

    if not config["table_name"]:
        raise RuntimeError("INCIDENTS_TABLE_NAME environment variable is required.")

    clients = get_aws_clients()
    table = clients["dynamodb"].Table(config["table_name"])
    sns_client = clients["sns"]
    ssm_client = clients["ssm"]

    alarm_name = parsed["alarm_name"]
    instance_id = parsed["instance_id"]
    alarm_state = parsed["alarm_state"]
    now_ts = utc_now_iso()
    incident_id = f"INC-{uuid.uuid4().hex[:10].upper()}"

    # Handle alarm recovery notifications without running remediation.
    if alarm_state == "OK":
        record = {
            "alarm_id": alarm_name,
            "timestamp": now_ts,
            "incident_id": incident_id,
            "event_id": parsed["event_id"],
            "instance_id": instance_id,
            "alarm_state": alarm_state,
            "previous_state": parsed["previous_state"],
            "reason": parsed["reason"],
            "status": "RESOLVED",
            "remediation_attempted": False,
            "remediation_action": "none",
            "created_at": now_ts,
            "updated_at": now_ts,
        }
        create_incident_record(table, record)
        send_notification(
            sns_client,
            config["sns_topic_arn"],
            f"[RESOLVED] CloudWatch Alarm OK: {alarm_name}",
            (
                f"Incident ID: {incident_id}\n"
                f"Alarm: {alarm_name}\n"
                f"Instance: {instance_id}\n"
                f"Region: {parsed['region']}\n"
                f"Transition: {parsed['previous_state']} -> {alarm_state}\n"
                f"Reason: {parsed['reason']}\n\n"
                "CloudWatch reports normal CPU levels again. No remediation was executed."
            ),
        )
        return format_response(200, incident_id, "LOGGED_RECOVERY", "RESOLVED")

    # Ignore non-ALARM states such as INSUFFICIENT_DATA safely.
    if alarm_state != "ALARM":
        logger.info("Ignoring alarm state '%s' for %s.", alarm_state, alarm_name)
        return format_response(200, None, "IGNORED_STATE", alarm_state)

    # Deduplication and cooldown protection against flapping alarms.
    skip_reason, prior_incident_id = check_duplicate_or_cooldown(
        table, alarm_name, parsed["event_id"], config["cooldown_minutes"]
    )
    if skip_reason == "DUPLICATE_EVENT":
        logger.info("Duplicate event %s already processed (%s).", parsed["event_id"], prior_incident_id)
        return format_response(200, prior_incident_id, "DUPLICATE_IGNORED", "SKIPPED_DUPLICATE")

    if skip_reason == "SKIPPED_COOLDOWN":
        cooldown_record = {
            "alarm_id": alarm_name,
            "timestamp": now_ts,
            "incident_id": incident_id,
            "event_id": parsed["event_id"],
            "instance_id": instance_id,
            "alarm_state": alarm_state,
            "previous_state": parsed["previous_state"],
            "reason": parsed["reason"],
            "status": "SKIPPED_COOLDOWN",
            "remediation_attempted": False,
            "remediation_action": f"skipped_within_{config['cooldown_minutes']}m_cooldown",
            "related_incident_id": prior_incident_id or "",
            "created_at": now_ts,
            "updated_at": now_ts,
        }
        create_incident_record(table, cooldown_record)
        send_notification(
            sns_client,
            config["sns_topic_arn"],
            f"[COOLDOWN] Repeated High CPU Alarm: {alarm_name}",
            (
                f"Incident ID: {incident_id}\n"
                f"Prior Incident: {prior_incident_id}\n"
                f"Alarm: {alarm_name}\n"
                f"Instance: {instance_id}\n"
                f"Reason: {parsed['reason']}\n\n"
                f"Automated remediation was skipped because another action ran within "
                f"the last {config['cooldown_minutes']} minutes. Manual investigation recommended."
            ),
        )
        return format_response(200, incident_id, "COOLDOWN_ACTIVE", "SKIPPED_COOLDOWN")

    # Determine whether remediation is safe and permitted to execute.
    instance_allowed = bool(instance_id) and (
        not config["target_instance_id"] or instance_id == config["target_instance_id"]
    )
    should_remediate = config["enable_remediation"] and instance_allowed

    initial_record = {
        "alarm_id": alarm_name,
        "timestamp": now_ts,
        "incident_id": incident_id,
        "event_id": parsed["event_id"],
        "instance_id": instance_id or "unknown",
        "alarm_state": alarm_state,
        "previous_state": parsed["previous_state"],
        "reason": parsed["reason"],
        "status": "IN_PROGRESS" if should_remediate else "NOTIFICATION_ONLY",
        "remediation_attempted": should_remediate,
        "remediation_action": (
            f"ssm_restart_{config['remediation_service']}" if should_remediate else "none"
        ),
        "created_at": now_ts,
        "updated_at": now_ts,
    }
    create_incident_record(table, initial_record)

    send_notification(
        sns_client,
        config["sns_topic_arn"],
        f"[ALERT] High CPU Incident {incident_id}: {alarm_name}",
        (
            f"Incident ID: {incident_id}\n"
            f"Alarm: {alarm_name}\n"
            f"Instance: {instance_id}\n"
            f"Region: {parsed['region']}\n"
            f"Transition: {parsed['previous_state']} -> {alarm_state}\n"
            f"Reason: {parsed['reason']}\n\n"
            + (
                f"Action: Running controlled SSM remediation on service '{config['remediation_service']}'."
                if should_remediate
                else "Action: Notification only (remediation disabled or instance not allowlisted)."
            )
        ),
    )

    if not should_remediate:
        reason_detail = (
            "ENABLE_REMEDIATION is false"
            if not config["enable_remediation"]
            else f"Instance '{instance_id}' does not match TARGET_INSTANCE_ID"
        )
        return format_response(200, incident_id, "ALERTED_ONLY", "NOTIFICATION_ONLY", reason_detail)

    # Execute and verify controlled SSM remediation.
    try:
        command_id = run_ssm_remediation(
            ssm_client,
            instance_id,
            config["remediation_service"],
            incident_id,
        )
        verification = verify_ssm_command(
            ssm_client,
            command_id,
            instance_id,
            config["poll_interval_seconds"],
            config["max_poll_attempts"],
        )
        ssm_status = verification["ssm_status"]
        final_status = "REMEDIATED" if ssm_status == "Success" else "REMEDIATION_FAILED"
        output_summary = verification["stdout"] or verification["stderr"] or "No output returned."

        update_incident_record(
            table,
            alarm_name,
            now_ts,
            {
                "status": final_status,
                "remediation_command_id": command_id,
                "remediation_status": ssm_status,
                "remediation_output": output_summary,
                "updated_at": utc_now_iso(),
            },
        )

        send_notification(
            sns_client,
            config["sns_topic_arn"],
            f"[{final_status}] Incident {incident_id}: {alarm_name}",
            (
                f"Incident ID: {incident_id}\n"
                f"Instance: {instance_id}\n"
                f"SSM Command ID: {command_id}\n"
                f"SSM Execution Status: {ssm_status}\n"
                f"Final Incident Status: {final_status}\n\n"
                f"Output:\n{output_summary}\n\n"
                "Note: CloudWatch alarm will return to OK after the next healthy evaluation period."
            ),
        )
        return format_response(200, incident_id, f"SSM_{ssm_status.upper()}", final_status)

    except (ClientError, ValueError) as exc:
        logger.exception("Remediation failed for incident %s.", incident_id)
        error_msg = truncate_text(str(exc))
        update_incident_record(
            table,
            alarm_name,
            now_ts,
            {
                "status": "REMEDIATION_FAILED",
                "remediation_status": "ERROR",
                "remediation_output": error_msg,
                "updated_at": utc_now_iso(),
            },
        )
        send_notification(
            sns_client,
            config["sns_topic_arn"],
            f"[REMEDIATION_FAILED] Incident {incident_id}: {alarm_name}",
            (
                f"Incident ID: {incident_id}\n"
                f"Instance: {instance_id}\n"
                f"Final Incident Status: REMEDIATION_FAILED\n"
                f"Error: {error_msg}\n\n"
                "Manual investigation is required."
            ),
        )
        return format_response(500, incident_id, "SSM_ERROR", "REMEDIATION_FAILED", error_msg)
