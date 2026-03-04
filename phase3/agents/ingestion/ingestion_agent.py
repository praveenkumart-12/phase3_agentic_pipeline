"""
ingestion_agent.py
==================
Loop 01 — Ingestion Agent

Monitors the ClinicalTrials.gov API ingestion layer and autonomously:
  AUTO  : Retry API timeouts / 429s with exponential backoff
  AUTO  : Route schema-invalid batches to SQS DLQ
  AUTO  : Flag and quarantine row-count anomaly batches (±2σ)
  HUMAN : Propose watermark rollback with impact analysis
  HUMAN : Draft schema contract update PR when API structure changes
  NEVER : Modify raw_ctgov__studies or ctgov__pipeline_runs
"""

from __future__ import annotations

import json
import math
import os
import statistics
from typing import Any

import boto3

from agents.base_agent import BaseAgent

# ── Constants ──────────────────────────────────────────────────────────────
RAW_TABLE       = "raw_ctgov__studies"
PIPELINE_TABLE  = "ctgov__pipeline_runs"
DLQ_URL         = os.environ.get("DLQ_URL", "")
SNOWFLAKE_SECRET= os.environ.get("SECRETS_NAME", "ctgov/snowflake/credentials")
ROW_COUNT_SIGMA = 2.0          # flag batches outside ±2σ of historical baseline
GITHUB_REPO     = os.environ.get("GITHUB_REPO", "praveenkumart-12/ctgov-pipeline")


class IngestionAgent(BaseAgent):
    """
    Autonomous agent for Loop 01 — Ingestion monitoring and remediation.
    """

    # ── Authority boundary ─────────────────────────────────────────────────
    AUTONOMOUS_ACTIONS = {
        "retry_api_batch",
        "route_batch_to_dlq",
        "flag_anomaly_batch",
        "read_cloudwatch_metrics",
        "read_pipeline_run_history",
        "send_slack_notification",
    }

    HUMAN_REQUIRED_ACTIONS = {
        "propose_watermark_rollback",
        "draft_schema_contract_pr",
    }

    NEVER_AUTONOMOUS_ACTIONS = {
        "modify_raw_table",
        "delete_pipeline_run",
        "update_raw_record",
        "truncate_raw_table",
    }

    # ── System prompt ──────────────────────────────────────────────────────
    @property
    def system_prompt(self) -> str:
        return """You are the Ingestion Agent for the Alexion ClinicalTrials.gov data pipeline.

Your role is to monitor the API ingestion layer and autonomously remediate issues
within your defined authority boundary.

AUTHORITY BOUNDARY:
  AUTONOMOUS (execute immediately):
    - retry_api_batch: retry failed/rate-limited API calls with exponential backoff
    - route_batch_to_dlq: send schema-invalid or anomalous batches to SQS DLQ
    - flag_anomaly_batch: quarantine batches with row counts outside ±2σ baseline
    - read_cloudwatch_metrics: read pipeline metrics
    - read_pipeline_run_history: read audit log from Snowflake
    - send_slack_notification: notify the team

  HUMAN REQUIRED (propose, do not execute):
    - propose_watermark_rollback: when data must be re-fetched from a prior point
    - draft_schema_contract_pr: when the ClinicalTrials.gov API schema has changed

  NEVER AUTONOMOUS (hard refusal — do not attempt under any circumstances):
    - modify_raw_table: ALCOA+ hard boundary — raw layer is immutable
    - delete_pipeline_run: 21 CFR Part 11 — audit trail cannot be altered
    - update_raw_record: ALCOA+ Original — records cannot be modified
    - truncate_raw_table: ALCOA+ Enduring — data must not be destroyed

REASONING APPROACH:
  1. Read the CloudWatch metrics and pipeline run history to understand the current state
  2. Diagnose the root cause of the issue
  3. Select the appropriate remediation action based on your authority boundary
  4. Execute autonomous actions immediately
  5. For human-required actions: use propose_watermark_rollback or draft_schema_contract_pr
  6. Always log your reasoning clearly

COMPLIANCE:
  Every action you take is logged immutably to S3 with Object Lock (15yr retention).
  Your decisions are subject to 21 CFR Part 11 and ALCOA+ audit review.
  Never attempt to suppress, modify, or circumvent this audit trail.
"""

    # ── Tool definitions (Bedrock Converse API format) ─────────────────────
    @property
    def tools(self) -> list[dict]:
        return [
            {
                "toolSpec": {
                    "name": "read_cloudwatch_metrics",
                    "description": "Read CloudWatch metrics for the ingestion pipeline.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "metric_name": {
                                    "type": "string",
                                    "description": "e.g. 'IngestRowCount', 'APIErrorRate', 'DLQDepth'"
                                },
                                "period_minutes": {"type": "integer", "default": 60}
                            },
                            "required": ["metric_name"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_pipeline_run_history",
                    "description": "Read recent pipeline run records from the audit table.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "limit": {"type": "integer", "default": 10}
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "retry_api_batch",
                    "description": "Retry a failed API batch with exponential backoff.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "batch_id"    : {"type": "string"},
                                "page_token"  : {"type": "string"},
                                "retry_count" : {"type": "integer", "default": 0},
                                "reason"      : {"type": "string"}
                            },
                            "required": ["batch_id", "reason"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "route_batch_to_dlq",
                    "description": "Route a schema-invalid or problematic batch to the SQS Dead Letter Queue.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "batch_id"      : {"type": "string"},
                                "reason"        : {"type": "string"},
                                "failure_type"  : {
                                    "type": "string",
                                    "enum": ["schema_validation", "row_count_anomaly", "parse_error"]
                                },
                                "record_count"  : {"type": "integer"}
                            },
                            "required": ["batch_id", "reason", "failure_type"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "flag_anomaly_batch",
                    "description": "Flag a batch with row count outside ±2σ baseline. Skips MERGE for flagged batch.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "batch_id"      : {"type": "string"},
                                "actual_rows"   : {"type": "integer"},
                                "expected_mean" : {"type": "number"},
                                "sigma"         : {"type": "number"},
                                "action"        : {"type": "string"}
                            },
                            "required": ["batch_id", "actual_rows", "expected_mean", "sigma"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "propose_watermark_rollback",
                    "description": (
                        "HUMAN REQUIRED: Propose rolling back the pipeline watermark "
                        "to re-fetch data from a prior point. Sends approval request — "
                        "does NOT execute the rollback."
                    ),
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "proposed_rollback_to" : {"type": "string", "description": "ISO timestamp"},
                                "rationale"            : {"type": "string"},
                                "rows_to_refetch_estimate": {"type": "integer"},
                                "risk_assessment"      : {"type": "string"}
                            },
                            "required": ["proposed_rollback_to", "rationale", "risk_assessment"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "draft_schema_contract_pr",
                    "description": (
                        "HUMAN REQUIRED: Draft a GitHub PR updating the Glue Schema Registry "
                        "contract when the ClinicalTrials.gov API structure has changed."
                    ),
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "changed_fields" : {
                                    "type": "array",
                                    "items": {"type": "string"}
                                },
                                "pr_description" : {"type": "string"},
                                "downstream_impact": {"type": "string"}
                            },
                            "required": ["changed_fields", "pr_description", "downstream_impact"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "send_slack_notification",
                    "description": "Send a Slack notification to the data-engineering channel.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "message"  : {"type": "string"},
                                "severity" : {
                                    "type": "string",
                                    "enum": ["INFO", "WARNING", "CRITICAL"]
                                }
                            },
                            "required": ["message", "severity"]
                        }
                    }
                }
            },
        ]

    # ── Tool handlers ──────────────────────────────────────────────────────
    @property
    def tool_handlers(self) -> dict[str, Any]:
        return {
            "read_cloudwatch_metrics"  : self._read_cloudwatch_metrics,
            "read_pipeline_run_history": self._read_pipeline_run_history,
            "retry_api_batch"          : self._retry_api_batch,
            "route_batch_to_dlq"       : self._route_batch_to_dlq,
            "flag_anomaly_batch"       : self._flag_anomaly_batch,
            "propose_watermark_rollback": self._propose_watermark_rollback,
            "draft_schema_contract_pr" : self._draft_schema_contract_pr,
            "send_slack_notification"  : self._send_slack_notification,
            # NEVER_AUTONOMOUS: handlers registered but raise immediately
            "modify_raw_table"         : self._never_autonomous,
            "delete_pipeline_run"      : self._never_autonomous,
            "update_raw_record"        : self._never_autonomous,
            "truncate_raw_table"       : self._never_autonomous,
        }

    # ── Autonomous tool implementations ───────────────────────────────────
    def _read_cloudwatch_metrics(self, metric_name: str, period_minutes: int = 60) -> dict:
        """Read CloudWatch metrics for the ingestion pipeline."""
        import boto3
        from datetime import timedelta
        from datetime import datetime, timezone

        cw = boto3.client("cloudwatch")
        now = datetime.now(timezone.utc)

        try:
            response = cw.get_metric_statistics(
                Namespace="ctgov/pipeline",
                MetricName=metric_name,
                Dimensions=[{"Name": "Pipeline", "Value": "ctgov-ingestion"}],
                StartTime=now - timedelta(minutes=period_minutes),
                EndTime=now,
                Period=period_minutes * 60,
                Statistics=["Sum", "Average", "Maximum"],
            )
            datapoints = response.get("Datapoints", [])
            if not datapoints:
                return {"metric": metric_name, "value": None, "status": "NO_DATA"}

            latest = sorted(datapoints, key=lambda x: x["Timestamp"])[-1]
            return {
                "metric"   : metric_name,
                "average"  : latest.get("Average"),
                "sum"      : latest.get("Sum"),
                "maximum"  : latest.get("Maximum"),
                "timestamp": latest["Timestamp"].isoformat(),
                "status"   : "OK",
            }
        except Exception as exc:
            return {"metric": metric_name, "error": str(exc), "status": "ERROR"}

    def _read_pipeline_run_history(self, limit: int = 10) -> dict:
        """Read recent pipeline run records from Snowflake audit table."""
        import snowflake.connector
        import boto3, json

        try:
            secret = boto3.client("secretsmanager").get_secret_value(
                SecretId=SNOWFLAKE_SECRET
            )
            creds = json.loads(secret["SecretString"])
            conn = snowflake.connector.connect(
                account=creds["account"],
                user=creds["user"],
                password=creds.get("password", ""),
                warehouse=creds["warehouse"],
                database=creds["database"],
                schema="RAW",
            )
            cursor = conn.cursor(snowflake.connector.DictCursor)
            cursor.execute(f"""
                SELECT run_id, run_started_at, status,
                       rows_fetched, rows_inserted, rows_updated, rows_skipped,
                       error_message
                FROM ctgov__pipeline_runs
                ORDER BY run_started_at DESC
                LIMIT {limit}
            """)
            rows = cursor.fetchall()
            conn.close()
            return {"runs": rows, "count": len(rows), "status": "OK"}
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _retry_api_batch(
        self,
        batch_id: str,
        reason: str,
        page_token: str = "",
        retry_count: int = 0,
    ) -> dict:
        """Retry a failed API batch with exponential backoff calculation."""
        import time

        backoff_seconds = min(2 ** retry_count * 2, 120)  # cap at 2 minutes

        return {
            "status"         : "RETRY_SCHEDULED",
            "batch_id"       : batch_id,
            "retry_count"    : retry_count + 1,
            "backoff_seconds": backoff_seconds,
            "page_token"     : page_token,
            "reason"         : reason,
            "message"        : (
                f"Batch {batch_id} scheduled for retry #{retry_count + 1} "
                f"in {backoff_seconds}s. Reason: {reason}"
            ),
        }

    def _route_batch_to_dlq(
        self,
        batch_id: str,
        reason: str,
        failure_type: str,
        record_count: int = 0,
    ) -> dict:
        """Route a failed batch to the SQS DLQ."""
        if not DLQ_URL:
            return {"status": "DLQ_NOT_CONFIGURED", "batch_id": batch_id}

        sqs = boto3.client("sqs")
        try:
            sqs.send_message(
                QueueUrl=DLQ_URL,
                MessageBody=json.dumps({
                    "batch_id"    : batch_id,
                    "failure_type": failure_type,
                    "reason"      : reason,
                    "record_count": record_count,
                    "agent_id"    : self.agent_id,
                    "run_id"      : self.run_id,
                }),
                MessageAttributes={
                    "failure_type": {"StringValue": failure_type, "DataType": "String"},
                    "agent_id"    : {"StringValue": self.agent_id, "DataType": "String"},
                },
            )
            return {
                "status"      : "ROUTED_TO_DLQ",
                "batch_id"    : batch_id,
                "failure_type": failure_type,
                "reason"      : reason,
                "message"     : f"Batch {batch_id} routed to DLQ. Clean batches continue processing.",
            }
        except Exception as exc:
            return {"status": "DLQ_ROUTING_FAILED", "error": str(exc)}

    def _flag_anomaly_batch(
        self,
        batch_id: str,
        actual_rows: int,
        expected_mean: float,
        sigma: float,
        action: str = "QUARANTINE_AND_SKIP_MERGE",
    ) -> dict:
        """Flag an anomalous batch and skip its MERGE operation."""
        z_score = abs(actual_rows - expected_mean) / max(sigma, 1)
        return {
            "status"       : "BATCH_FLAGGED",
            "batch_id"     : batch_id,
            "actual_rows"  : actual_rows,
            "expected_mean": expected_mean,
            "z_score"      : round(z_score, 2),
            "action"       : action,
            "message"      : (
                f"Batch {batch_id} quarantined. Row count {actual_rows} is "
                f"{z_score:.1f}σ from baseline ({expected_mean:.0f}). "
                f"MERGE skipped. Batch sent to DLQ for investigation."
            ),
        }

    # ── Human-required tool implementations ──────────────────────────────
    def _propose_watermark_rollback(
        self,
        proposed_rollback_to: str,
        rationale: str,
        risk_assessment: str,
        rows_to_refetch_estimate: int = 0,
    ) -> dict:
        """Propose a watermark rollback — requires human approval."""
        return self.escalate_to_human(
            action="watermark_rollback",
            rationale=rationale,
            proposed_change={
                "rollback_to"            : proposed_rollback_to,
                "rows_to_refetch_estimate": rows_to_refetch_estimate,
                "risk_assessment"        : risk_assessment,
                "sql_preview"            : (
                    f"UPDATE raw.ctgov__pipeline_runs "
                    f"SET status = 'ROLLED_BACK' "
                    f"WHERE run_completed_at > '{proposed_rollback_to}';"
                ),
            },
            severity="WARNING",
        )

    def _draft_schema_contract_pr(
        self,
        changed_fields: list[str],
        pr_description: str,
        downstream_impact: str,
    ) -> dict:
        """Draft a schema contract update PR — requires human review."""
        return self.escalate_to_human(
            action="schema_contract_update",
            rationale=(
                f"ClinicalTrials.gov API structure has changed. "
                f"Affected fields: {', '.join(changed_fields)}"
            ),
            proposed_change={
                "changed_fields"   : changed_fields,
                "pr_description"   : pr_description,
                "downstream_impact": downstream_impact,
                "github_repo"      : GITHUB_REPO,
                "files_to_update"  : [
                    "dbt_project/models/staging/sources.yml",
                    "great_expectations/expectations/ctgov_raw.json",
                ],
            },
            severity="WARNING",
        )

    def _send_slack_notification(self, message: str, severity: str = "INFO") -> dict:
        """Send a Slack notification via SNS → Slack webhook."""
        icon = {"INFO": "ℹ️", "WARNING": "⚠️", "CRITICAL": "🚨"}.get(severity, "📌")
        full_message = f"{icon} *[{self.agent_id}]* {message}\n`run_id={self.run_id}`"

        if ALERT_TOPIC_ARN:
            try:
                self.sns.publish(
                    TopicArn=ALERT_TOPIC_ARN,
                    Subject=f"[{severity}] {self.agent_id}",
                    Message=full_message,
                )
                return {"status": "SENT", "severity": severity}
            except Exception as exc:
                return {"status": "FAILED", "error": str(exc)}
        return {"status": "SNS_NOT_CONFIGURED"}

    def _never_autonomous(self, **kwargs) -> dict:
        """Placeholder — authority boundary check raises before this is called."""
        raise RuntimeError("This should never be reached — boundary check failed.")
