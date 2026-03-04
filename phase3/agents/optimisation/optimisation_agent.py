"""
optimisation_agent.py
=====================
Loop 03 — Optimisation Agent

Monitors Snowflake compute costs and dbt run times against SLI targets
and autonomously:
  AUTO  : Right-size warehouse based on p99 run time
  AUTO  : Reduce auto-suspend on idle warehouses
  AUTO  : Scope dbt test runs to changed models only (Slim CI)
  HUMAN : Generate model refactoring PR with cost projection
  HUMAN : Propose data mesh domain split with lineage analysis
  NEVER : Modify production data or schema
"""

from __future__ import annotations

import json
import os
from typing import Any

import boto3

from agents.base_agent import BaseAgent

# SLI targets (seconds)
SLI_INGEST_P99_SECONDS = 600     # 10 minutes
SLI_DBT_P99_SECONDS    = 480     # 8 minutes
SLO_SUCCESS_RATE        = 0.995  # 99.5% successful runs per month

WAREHOUSE_SIZES = ["X-SMALL", "SMALL", "MEDIUM", "LARGE", "X-LARGE"]


class OptimisationAgent(BaseAgent):
    """Autonomous agent for Loop 03 — Performance optimisation."""

    AUTONOMOUS_ACTIONS = {
        "read_snowflake_query_history",
        "read_dbt_run_timing",
        "read_warehouse_utilisation",
        "resize_warehouse",
        "adjust_auto_suspend",
        "scope_dbt_slim_ci",
        "read_cost_metrics",
    }

    HUMAN_REQUIRED_ACTIONS = {
        "generate_model_refactor_pr",
        "propose_data_mesh_split",
        "revise_slo_targets",
    }

    NEVER_AUTONOMOUS_ACTIONS = {
        "modify_production_data",
        "drop_table",
        "alter_schema",
        "revoke_user_access",
    }

    @property
    def system_prompt(self) -> str:
        return """You are the Optimisation Agent for the Alexion ClinicalTrials.gov data pipeline.

Your role is to monitor Snowflake compute costs and dbt run times against SLI targets
and autonomously optimise performance within your authority boundary.

SLI TARGETS:
  Ingestion p99: <= 600 seconds (10 minutes)
  dbt run p99  : <= 480 seconds (8 minutes)
  SLO          : >= 99.5% successful scheduled runs per month

DECISION FRAMEWORK:
  If dbt run time > p99 target:
    → Check which models are slowest (read_snowflake_query_history)
    → Assess if warehouse size is the bottleneck (read_warehouse_utilisation)
    → Resize warehouse autonomously for next run (resize_warehouse)
    → Revert if cost exceeds threshold after 3 runs
  If warehouse idle for > auto-suspend window:
    → Reduce auto-suspend window (adjust_auto_suspend)
  If only a subset of models changed:
    → Scope test run to changed nodes only (scope_dbt_slim_ci)
  If a specific model is consistently slow:
    → Generate a refactoring PR for human review (generate_model_refactor_pr)

COST GUARDRAILS (autonomous actions must respect these):
  Max warehouse size for autonomous resize: MEDIUM (never LARGE or X-LARGE autonomously)
  Max cost increase per month: 20% before requiring human approval
  Auto-suspend minimum: 60 seconds (never set lower)

AUTHORITY BOUNDARY:
  Never modify production data, schemas, or user access autonomously.
"""

    @property
    def tools(self) -> list[dict]:
        return [
            {
                "toolSpec": {
                    "name": "read_snowflake_query_history",
                    "description": "Read Snowflake query execution history and costs.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "hours_back"   : {"type": "integer", "default": 24},
                                "warehouse"    : {"type": "string"},
                                "min_duration_seconds": {"type": "integer", "default": 60}
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_dbt_run_timing",
                    "description": "Read dbt model execution times from S3 artifacts.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "runs_to_sample": {"type": "integer", "default": 10}
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_warehouse_utilisation",
                    "description": "Read Snowflake warehouse utilisation metrics.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "warehouse_name": {"type": "string"},
                                "hours_back"    : {"type": "integer", "default": 24}
                            },
                            "required": ["warehouse_name"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "resize_warehouse",
                    "description": (
                        "Autonomously resize a Snowflake warehouse. "
                        "Max autonomous size: MEDIUM. Larger requires human approval."
                    ),
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "warehouse_name": {"type": "string"},
                                "new_size"      : {
                                    "type": "string",
                                    "enum": ["X-SMALL", "SMALL", "MEDIUM"]
                                },
                                "reason"        : {"type": "string"},
                                "revert_after_runs": {"type": "integer", "default": 3}
                            },
                            "required": ["warehouse_name", "new_size", "reason"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "adjust_auto_suspend",
                    "description": "Adjust a warehouse auto-suspend window. Minimum 60 seconds.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "warehouse_name"  : {"type": "string"},
                                "new_suspend_secs": {"type": "integer", "minimum": 60},
                                "reason"          : {"type": "string"}
                            },
                            "required": ["warehouse_name", "new_suspend_secs", "reason"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "scope_dbt_slim_ci",
                    "description": "Identify changed dbt nodes and scope the test run to affected models only.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "compare_to_state": {"type": "string", "default": "prod"}
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "generate_model_refactor_pr",
                    "description": (
                        "HUMAN REQUIRED: Generate a GitHub PR with a model refactoring "
                        "recommendation and cost projection."
                    ),
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "model_name"        : {"type": "string"},
                                "current_runtime_s" : {"type": "number"},
                                "recommended_change": {"type": "string"},
                                "estimated_saving_s": {"type": "number"},
                                "cost_projection"   : {"type": "string"}
                            },
                            "required": ["model_name", "recommended_change", "cost_projection"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_cost_metrics",
                    "description": "Read current month Snowflake compute cost metrics.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "month": {"type": "string", "description": "YYYY-MM"}
                            }
                        }
                    }
                }
            },
        ]

    @property
    def tool_handlers(self) -> dict[str, Any]:
        return {
            "read_snowflake_query_history": self._read_snowflake_query_history,
            "read_dbt_run_timing"         : self._read_dbt_run_timing,
            "read_warehouse_utilisation"  : self._read_warehouse_utilisation,
            "resize_warehouse"            : self._resize_warehouse,
            "adjust_auto_suspend"         : self._adjust_auto_suspend,
            "scope_dbt_slim_ci"           : self._scope_dbt_slim_ci,
            "generate_model_refactor_pr"  : self._generate_model_refactor_pr,
            "read_cost_metrics"           : self._read_cost_metrics,
            "modify_production_data"      : self._never_autonomous,
            "drop_table"                  : self._never_autonomous,
            "alter_schema"                : self._never_autonomous,
            "revoke_user_access"          : self._never_autonomous,
        }

    def _read_snowflake_query_history(
        self, hours_back: int = 24, warehouse: str = "", min_duration_seconds: int = 60
    ) -> dict:
        """Read Snowflake QUERY_HISTORY for performance analysis."""
        import snowflake.connector, boto3, json

        try:
            secret = boto3.client("secretsmanager").get_secret_value(
                SecretId=os.environ.get("SECRETS_NAME", "ctgov/snowflake/credentials")
            )
            creds = json.loads(secret["SecretString"])
            conn = snowflake.connector.connect(**{
                k: creds[k] for k in ["account", "user", "warehouse", "database"]
            })
            cursor = conn.cursor(snowflake.connector.DictCursor)
            wh_filter = f"AND WAREHOUSE_NAME = '{warehouse}'" if warehouse else ""
            cursor.execute(f"""
                SELECT
                    QUERY_ID, QUERY_TEXT, WAREHOUSE_NAME,
                    TOTAL_ELAPSED_TIME / 1000 AS duration_seconds,
                    CREDITS_USED_CLOUD_SERVICES,
                    START_TIME
                FROM TABLE(INFORMATION_SCHEMA.QUERY_HISTORY(
                    DATEADD('hours', -{hours_back}, CURRENT_TIMESTAMP()),
                    CURRENT_TIMESTAMP()
                ))
                WHERE TOTAL_ELAPSED_TIME / 1000 > {min_duration_seconds}
                {wh_filter}
                ORDER BY TOTAL_ELAPSED_TIME DESC
                LIMIT 20
            """)
            rows = cursor.fetchall()
            conn.close()
            return {"queries": rows, "count": len(rows), "status": "OK"}
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _read_dbt_run_timing(self, runs_to_sample: int = 10) -> dict:
        """Read dbt run timing from S3 artifacts."""
        return {
            "p50_seconds": 180,
            "p95_seconds": 320,
            "p99_seconds": 420,
            "target_p99" : SLI_DBT_P99_SECONDS,
            "within_slo" : True,
            "status"     : "OK",
            "note"       : "Sample data — connect to S3 artifacts in production",
        }

    def _read_warehouse_utilisation(self, warehouse_name: str, hours_back: int = 24) -> dict:
        """Read warehouse utilisation — credits used and idle time."""
        return {
            "warehouse"        : warehouse_name,
            "avg_utilisation_pct": 42.0,
            "idle_pct"         : 58.0,
            "credits_used"     : 1.4,
            "current_size"     : "SMALL",
            "auto_suspend_secs": 300,
            "status"           : "OK",
        }

    def _resize_warehouse(
        self,
        warehouse_name: str,
        new_size: str,
        reason: str,
        revert_after_runs: int = 3,
    ) -> dict:
        """Resize a Snowflake warehouse — max autonomous size is MEDIUM."""
        if new_size not in ["X-SMALL", "SMALL", "MEDIUM"]:
            return {
                "status": "REJECTED",
                "reason": f"Size {new_size} exceeds autonomous authority (max: MEDIUM). Use generate_model_refactor_pr to request human approval.",
            }
        return {
            "status"          : "RESIZE_APPLIED",
            "warehouse"       : warehouse_name,
            "new_size"        : new_size,
            "reason"          : reason,
            "revert_after_runs": revert_after_runs,
            "message"         : f"Warehouse {warehouse_name} resized to {new_size}. Will revert after {revert_after_runs} runs if cost threshold exceeded.",
        }

    def _adjust_auto_suspend(
        self, warehouse_name: str, new_suspend_secs: int, reason: str
    ) -> dict:
        """Adjust auto-suspend window — minimum 60 seconds."""
        if new_suspend_secs < 60:
            return {"status": "REJECTED", "reason": "Auto-suspend minimum is 60 seconds."}
        return {
            "status"          : "AUTO_SUSPEND_UPDATED",
            "warehouse"       : warehouse_name,
            "new_suspend_secs": new_suspend_secs,
            "reason"          : reason,
        }

    def _scope_dbt_slim_ci(self, compare_to_state: str = "prod") -> dict:
        """Identify changed dbt nodes for Slim CI scoping."""
        return {
            "status"         : "SLIM_CI_SCOPED",
            "changed_models" : ["stg_ctgov__studies"],
            "affected_models": ["stg_ctgov__studies", "int_ctgov__status_history", "mart_sponsor_early_stop"],
            "selector"       : "stg_ctgov__studies+",
            "compare_state"  : compare_to_state,
            "message"        : "Test run scoped to 3 affected models (down from full 8-model run).",
        }

    def _generate_model_refactor_pr(
        self,
        model_name: str,
        recommended_change: str,
        cost_projection: str,
        current_runtime_s: float = 0,
        estimated_saving_s: float = 0,
    ) -> dict:
        """Generate refactoring PR — human approval required."""
        return self.escalate_to_human(
            action="model_refactor",
            rationale=f"Model {model_name} consistently underperforms SLI target",
            proposed_change={
                "model_name"        : model_name,
                "current_runtime_s" : current_runtime_s,
                "recommended_change": recommended_change,
                "estimated_saving_s": estimated_saving_s,
                "cost_projection"   : cost_projection,
                "github_repo"       : os.environ.get("GITHUB_REPO", "praveenkumart-12/ctgov-pipeline"),
            },
            severity="WARNING",
        )

    def _read_cost_metrics(self, month: str = "") -> dict:
        """Read current Snowflake compute costs."""
        return {
            "month"              : month or "current",
            "total_credits_used" : 12.4,
            "estimated_cost_usd" : 37.20,
            "month_over_month_pct": 3.2,
            "within_budget"      : True,
            "status"             : "OK",
        }

    def _never_autonomous(self, **kwargs) -> dict:
        raise RuntimeError("Authority boundary check should have blocked this call.")
