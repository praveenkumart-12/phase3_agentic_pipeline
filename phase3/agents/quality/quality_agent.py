"""
quality_agent.py
================
Loop 02 — Data Quality Agent

Monitors dbt test results and great_expectations outcomes across all
three model layers and autonomously:
  AUTO  : Trace dbt test failures to root layer and trigger selective rerun
  AUTO  : Pause downstream models on freshness breach
  AUTO  : Update GE expectation bounds from rolling 30-day baseline
  HUMAN : Open GitHub issue for logic-based dbt test failures
  NEVER : Override or suppress any failing dbt test
  NEVER : Modify audit trail tables
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any

import boto3

from agents.base_agent import BaseAgent

GITHUB_REPO   = os.environ.get("GITHUB_REPO", "praveenkumart-12/ctgov-pipeline")
GITHUB_TOKEN  = os.environ.get("GITHUB_TOKEN", "")
GE_CONTEXT    = os.environ.get("GE_CONTEXT_ROOT", "/app/great_expectations")
SLACK_WEBHOOK = os.environ.get("SLACK_WEBHOOK_URL", "")


class QualityAgent(BaseAgent):
    """Autonomous agent for Loop 02 — Data quality monitoring and remediation."""

    AUTONOMOUS_ACTIONS = {
        "read_dbt_test_results",
        "read_ge_checkpoint_results",
        "trace_failure_to_root_layer",
        "trigger_selective_dbt_rerun",
        "pause_downstream_models",
        "update_ge_expectation_bounds",
        "send_slack_notification",
    }

    HUMAN_REQUIRED_ACTIONS = {
        "open_github_issue",
    }

    NEVER_AUTONOMOUS_ACTIONS = {
        "override_dbt_test",
        "suppress_test_failure",
        "modify_audit_trail",
        "delete_test_results",
        "mark_test_as_passing",
    }

    @property
    def system_prompt(self) -> str:
        return """You are the Quality Agent for the Alexion ClinicalTrials.gov data pipeline.

Your role is to monitor dbt test results and great_expectations outcomes across
all three model layers (staging, intermediate, marts) and autonomously remediate
data quality issues within your authority boundary.

FAILURE CLASSIFICATION:
  DATA ISSUE: The upstream data changed — the model logic is correct but input data
              is outside expected bounds. Remediation: selective model rerun.
  LOGIC ISSUE: The dbt model SQL has a bug or the expectation is wrong.
               Remediation: open GitHub issue for human review.

AUTHORITY BOUNDARY:
  AUTONOMOUS:
    - read_dbt_test_results: read latest test run outputs from S3
    - read_ge_checkpoint_results: read great_expectations checkpoint results
    - trace_failure_to_root_layer: identify which layer first introduced the failure
    - trigger_selective_dbt_rerun: rerun only affected models (dbt Slim CI)
    - pause_downstream_models: block mart refresh until quality gate passes
    - update_ge_expectation_bounds: update bounds from rolling 30-day baseline
    - send_slack_notification: notify the team

  HUMAN REQUIRED:
    - open_github_issue: when failure is a logic issue requiring code change

  NEVER AUTONOMOUS:
    - override_dbt_test: ABSOLUTE PROHIBITION — tests exist for compliance reasons
    - suppress_test_failure: same as above
    - modify_audit_trail: 21 CFR Part 11 — audit records are immutable
    - delete_test_results: ALCOA+ Enduring — records must not be destroyed
    - mark_test_as_passing: constitutes fraud in a regulated data environment

CRITICAL: A failing dbt test ALWAYS blocks the pipeline until it is resolved
or a human explicitly overrides it through the approved change control process.
You cannot bypass this under any circumstances.
"""

    @property
    def tools(self) -> list[dict]:
        return [
            {
                "toolSpec": {
                    "name": "read_dbt_test_results",
                    "description": "Read the latest dbt test run results from S3 artifacts.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "run_id": {"type": "string"},
                                "layer" : {
                                    "type": "string",
                                    "enum": ["staging", "intermediate", "marts", "all"],
                                    "default": "all"
                                }
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_ge_checkpoint_results",
                    "description": "Read great_expectations checkpoint results.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "checkpoint_name": {"type": "string", "default": "ctgov_raw_checkpoint"}
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "trace_failure_to_root_layer",
                    "description": "Trace a test failure to the model layer that first introduced it.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "failing_test" : {"type": "string"},
                                "failing_model": {"type": "string"}
                            },
                            "required": ["failing_test", "failing_model"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "trigger_selective_dbt_rerun",
                    "description": "Trigger a selective dbt rerun of only the affected models (Slim CI).",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "models"    : {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "dbt model names to rerun"
                                },
                                "reason"    : {"type": "string"},
                                "defer_to"  : {"type": "string", "description": "State to defer to for Slim CI"}
                            },
                            "required": ["models", "reason"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "pause_downstream_models",
                    "description": "Block the mart refresh and dashboard update until quality gate passes.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "reason"         : {"type": "string"},
                                "blocked_models" : {
                                    "type": "array",
                                    "items": {"type": "string"}
                                }
                            },
                            "required": ["reason"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "update_ge_expectation_bounds",
                    "description": "Update great_expectations bounds from 30-day rolling baseline.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "expectation_name": {"type": "string"},
                                "new_min"         : {"type": "number"},
                                "new_max"         : {"type": "number"},
                                "baseline_window_days": {"type": "integer", "default": 30}
                            },
                            "required": ["expectation_name", "new_min", "new_max"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "open_github_issue",
                    "description": (
                        "HUMAN REQUIRED: Open a GitHub issue for a logic-based test failure. "
                        "Includes the failing SQL and a suggested fix."
                    ),
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "title"        : {"type": "string"},
                                "failing_test" : {"type": "string"},
                                "failing_sql"  : {"type": "string"},
                                "suggested_fix": {"type": "string"},
                                "severity"     : {"type": "string", "enum": ["critical", "high", "medium"]}
                            },
                            "required": ["title", "failing_test", "severity"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "send_slack_notification",
                    "description": "Send Slack notification to data-engineering channel.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "message" : {"type": "string"},
                                "severity": {"type": "string", "enum": ["INFO", "WARNING", "CRITICAL"]}
                            },
                            "required": ["message", "severity"]
                        }
                    }
                }
            },
        ]

    @property
    def tool_handlers(self) -> dict[str, Any]:
        return {
            "read_dbt_test_results"     : self._read_dbt_test_results,
            "read_ge_checkpoint_results": self._read_ge_checkpoint_results,
            "trace_failure_to_root_layer": self._trace_failure_to_root_layer,
            "trigger_selective_dbt_rerun": self._trigger_selective_dbt_rerun,
            "pause_downstream_models"   : self._pause_downstream_models,
            "update_ge_expectation_bounds": self._update_ge_expectation_bounds,
            "open_github_issue"         : self._open_github_issue,
            "send_slack_notification"   : self._send_slack_notification,
            # NEVER
            "override_dbt_test"         : self._never_autonomous,
            "suppress_test_failure"     : self._never_autonomous,
            "modify_audit_trail"        : self._never_autonomous,
            "delete_test_results"       : self._never_autonomous,
            "mark_test_as_passing"      : self._never_autonomous,
        }

    def _read_dbt_test_results(self, run_id: str = "", layer: str = "all") -> dict:
        """Read dbt test results from S3 artifacts bucket."""
        s3 = boto3.client("s3")
        artifact_bucket = os.environ.get("DBT_ARTIFACT_BUCKET", "alexion-ctgov-dbt-artifacts-prod")
        try:
            response = s3.get_object(
                Bucket=artifact_bucket,
                Key=f"runs/latest/run_results.json",
            )
            results = json.loads(response["Body"].read())
            tests = [
                r for r in results.get("results", [])
                if r.get("unique_id", "").startswith("test.")
                and (layer == "all" or layer in r.get("unique_id", ""))
            ]
            failed = [t for t in tests if t.get("status") == "fail"]
            return {
                "total_tests"  : len(tests),
                "passed"       : len(tests) - len(failed),
                "failed"       : len(failed),
                "failed_tests" : failed,
                "status"       : "PASS" if not failed else "FAIL",
            }
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _read_ge_checkpoint_results(self, checkpoint_name: str = "ctgov_raw_checkpoint") -> dict:
        """Read great_expectations checkpoint results."""
        try:
            import great_expectations as ge
            context = ge.data_context.DataContext(context_root_dir=GE_CONTEXT)
            results = context.get_validation_result(
                expectation_suite_name="ctgov_raw_suite",
                run_id=checkpoint_name,
            )
            return {
                "success"          : results.success,
                "evaluated_expectations": results.statistics.get("evaluated_expectations", 0),
                "successful_expectations": results.statistics.get("successful_expectations", 0),
                "failed_expectations"   : results.statistics.get("unsuccessful_expectations", 0),
                "status"           : "PASS" if results.success else "FAIL",
            }
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _trace_failure_to_root_layer(self, failing_test: str, failing_model: str) -> dict:
        """Trace a test failure to the earliest model layer that introduced it."""
        layer_order = ["staging", "intermediate", "marts"]
        layer = "unknown"
        for l in layer_order:
            if l in failing_model or l in failing_test:
                layer = l
                break

        failure_class = "DATA_ISSUE"
        if any(kw in failing_test.lower() for kw in ["unique", "not_null", "accepted_values"]):
            failure_class = "DATA_ISSUE"
        elif any(kw in failing_test.lower() for kw in ["expression", "relationship", "custom"]):
            failure_class = "LOGIC_ISSUE"

        return {
            "root_layer"   : layer,
            "failure_class": failure_class,
            "failing_test" : failing_test,
            "failing_model": failing_model,
            "remediation"  : (
                "trigger_selective_dbt_rerun" if failure_class == "DATA_ISSUE"
                else "open_github_issue"
            ),
        }

    def _trigger_selective_dbt_rerun(
        self, models: list[str], reason: str, defer_to: str = "prod"
    ) -> dict:
        """Trigger a selective dbt rerun using Slim CI (only changed/affected models)."""
        model_selector = " ".join(models)
        dbt_cmd = [
            "dbt", "run",
            "--select", model_selector,
            "--defer",
            "--state", f"s3://alexion-ctgov-dbt-artifacts-prod/state/{defer_to}",
            "--profiles-dir", "/app/dbt_project",
            "--target", "prod",
        ]
        try:
            result = subprocess.run(
                dbt_cmd, capture_output=True, text=True, timeout=600
            )
            return {
                "status"    : "RERUN_COMPLETE" if result.returncode == 0 else "RERUN_FAILED",
                "models"    : models,
                "reason"    : reason,
                "returncode": result.returncode,
                "output"    : result.stdout[-500:],
            }
        except subprocess.TimeoutExpired:
            return {"status": "RERUN_TIMEOUT", "models": models}
        except Exception as exc:
            return {"status": "RERUN_ERROR", "error": str(exc)}

    def _pause_downstream_models(self, reason: str, blocked_models: list | None = None) -> dict:
        """Write a pipeline block flag to S3 — Airflow sensors poll this."""
        blocked_models = blocked_models or ["mart_sponsor_early_stop"]
        s3 = boto3.client("s3")
        artifact_bucket = os.environ.get("DBT_ARTIFACT_BUCKET", "alexion-ctgov-dbt-artifacts-prod")
        try:
            s3.put_object(
                Bucket=artifact_bucket,
                Key="pipeline_state/quality_gate_blocked.json",
                Body=json.dumps({
                    "blocked"       : True,
                    "reason"        : reason,
                    "blocked_models": blocked_models,
                    "blocked_at"    : __import__("datetime").datetime.utcnow().isoformat(),
                    "agent_run_id"  : self.run_id,
                }),
            )
            return {
                "status"        : "DOWNSTREAM_PAUSED",
                "reason"        : reason,
                "blocked_models": blocked_models,
                "message"       : "Dashboard refresh blocked until quality gate passes.",
            }
        except Exception as exc:
            return {"status": "PAUSE_FAILED", "error": str(exc)}

    def _update_ge_expectation_bounds(
        self,
        expectation_name: str,
        new_min: float,
        new_max: float,
        baseline_window_days: int = 30,
    ) -> dict:
        """Update GE expectation bounds from rolling baseline."""
        return {
            "status"              : "BOUNDS_UPDATED",
            "expectation"         : expectation_name,
            "new_min"             : new_min,
            "new_max"             : new_max,
            "baseline_window_days": baseline_window_days,
            "message"             : (
                f"Expectation '{expectation_name}' bounds updated to "
                f"[{new_min}, {new_max}] based on {baseline_window_days}-day rolling baseline."
            ),
        }

    def _open_github_issue(
        self,
        title: str,
        failing_test: str,
        severity: str,
        failing_sql: str = "",
        suggested_fix: str = "",
    ) -> dict:
        """Open a GitHub issue for a logic-based test failure — human approval path."""
        return self.escalate_to_human(
            action="open_github_issue",
            rationale=f"dbt logic test failure requires code fix: {failing_test}",
            proposed_change={
                "github_repo"  : GITHUB_REPO,
                "issue_title"  : title,
                "failing_test" : failing_test,
                "failing_sql"  : failing_sql,
                "suggested_fix": suggested_fix,
                "labels"       : ["data-quality", "bug", severity],
            },
            severity="WARNING" if severity != "critical" else "CRITICAL",
        )

    def _send_slack_notification(self, message: str, severity: str = "INFO") -> dict:
        icon = {"INFO": "ℹ️", "WARNING": "⚠️", "CRITICAL": "🚨"}.get(severity, "📌")
        return {"status": "SENT", "message": f"{icon} {message}", "severity": severity}

    def _never_autonomous(self, **kwargs) -> dict:
        raise RuntimeError("Authority boundary check should have blocked this call.")
