"""
orchestrator.py
===============
AWS Lambda handler — routes CloudWatch / EventBridge trigger events
to the correct agentic loop.

Trigger sources:
  CloudWatch Alarm  → Ingestion Agent (API errors, DLQ depth, row count)
  dbt Test Failure  → Quality Agent   (test result webhook from CI)
  CloudWatch Metric → Optimisation Agent (SLI breach, cost threshold)
  Config Rule       → Compliance Agent  (drift detection, rotation due)
  Scheduled (cron)  → Compliance Agent  (periodic review, daily security scan)

Each agent runs in its own Lambda invocation — isolated, logged, auditable.
"""

from __future__ import annotations

import json
import logging
import os

from agents.ingestion.ingestion_agent     import IngestionAgent
from agents.quality.quality_agent         import QualityAgent
from agents.optimisation.optimisation_agent import OptimisationAgent
from agents.compliance.compliance_agent   import ComplianceAgent

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# ── Event routing rules ────────────────────────────────────────────────────
ROUTING_RULES = {
    # CloudWatch alarm names → agent class
    "ctgov-api-error-rate"       : IngestionAgent,
    "ctgov-dlq-messages"         : IngestionAgent,
    "ctgov-row-count-anomaly"    : IngestionAgent,
    "ctgov-ingestion-failure"    : IngestionAgent,
    "ctgov-dbt-test-failure"     : QualityAgent,
    "ctgov-freshness-breach"     : QualityAgent,
    "ctgov-sli-breach-ingest"    : OptimisationAgent,
    "ctgov-sli-breach-dbt"       : OptimisationAgent,
    "ctgov-cost-threshold"       : OptimisationAgent,
    "ctgov-config-drift"         : ComplianceAgent,
    "ctgov-credential-rotation"  : ComplianceAgent,
    "ctgov-security-hub-finding" : ComplianceAgent,
    "ctgov-periodic-review"      : ComplianceAgent,
}

# Event type strings → agent class
TYPE_ROUTING = {
    "ingestion_failure"  : IngestionAgent,
    "schema_drift"       : IngestionAgent,
    "api_rate_limit"     : IngestionAgent,
    "dbt_test_failure"   : QualityAgent,
    "ge_checkpoint_fail" : QualityAgent,
    "freshness_breach"   : QualityAgent,
    "sli_breach"         : OptimisationAgent,
    "cost_anomaly"       : OptimisationAgent,
    "config_drift"       : ComplianceAgent,
    "rotation_due"       : ComplianceAgent,
    "security_finding"   : ComplianceAgent,
    "periodic_review"    : ComplianceAgent,
}


def handler(event: dict, context) -> dict:
    """
    Lambda entry point.

    Accepts events from:
      - CloudWatch Alarms (SNS → Lambda)
      - EventBridge scheduled rules
      - Direct invocation from Airflow (PythonOperator)
      - dbt Elementary webhook (via API Gateway)

    Returns agent run summary.
    """
    logger.info("Orchestrator received event: %s", json.dumps(event)[:500])

    # ── Parse trigger event ──────────────────────────────────────────────
    trigger = _extract_trigger(event)
    logger.info("Parsed trigger: %s", trigger)

    # ── Route to agent ───────────────────────────────────────────────────
    agent_class = _route_to_agent(trigger)
    if agent_class is None:
        logger.warning("No agent found for trigger: %s", trigger)
        return {"status": "NO_AGENT_MATCHED", "trigger": trigger}

    # ── Run agent ────────────────────────────────────────────────────────
    agent = agent_class()
    logger.info("Starting %s for trigger: %s", agent_class.__name__, trigger.get("type"))

    result = agent.run(trigger_event=trigger)

    logger.info("Agent complete: %s", result)
    return result


def _extract_trigger(event: dict) -> dict:
    """
    Normalise trigger event from any source into a standard format.
    """
    # CloudWatch Alarm via SNS
    if "Records" in event:
        for record in event["Records"]:
            if record.get("EventSource") == "aws:sns":
                message = json.loads(record["Sns"]["Message"])
                alarm_name = message.get("AlarmName", "")
                return {
                    "type"      : _alarm_name_to_type(alarm_name),
                    "alarm_name": alarm_name,
                    "alarm_state": message.get("NewStateValue", ""),
                    "description": message.get("AlarmDescription", ""),
                    "raw"       : message,
                }

    # EventBridge scheduled event
    if event.get("source") == "aws.events":
        detail_type = event.get("detail-type", "")
        return {
            "type"       : "periodic_review",
            "detail_type": detail_type,
            "raw"        : event,
        }

    # Direct invocation (Airflow, testing)
    if "type" in event:
        return event

    # dbt Elementary webhook (via API Gateway)
    if "body" in event:
        body = json.loads(event.get("body", "{}"))
        return {
            "type"       : body.get("type", "dbt_test_failure"),
            "test_name"  : body.get("test_name", ""),
            "model_name" : body.get("model_name", ""),
            "status"     : body.get("status", ""),
            "raw"        : body,
        }

    return {"type": "unknown", "raw": event}


def _alarm_name_to_type(alarm_name: str) -> str:
    """Map CloudWatch alarm name to a trigger type string."""
    mapping = {
        "api-error-rate"      : "api_rate_limit",
        "dlq-messages"        : "ingestion_failure",
        "row-count-anomaly"   : "schema_drift",
        "ingestion-failure"   : "ingestion_failure",
        "dbt-test-failure"    : "dbt_test_failure",
        "freshness-breach"    : "freshness_breach",
        "sli-breach"          : "sli_breach",
        "cost-threshold"      : "cost_anomaly",
        "config-drift"        : "config_drift",
        "credential-rotation" : "rotation_due",
        "security-hub-finding": "security_finding",
        "periodic-review"     : "periodic_review",
    }
    for key, trigger_type in mapping.items():
        if key in alarm_name.lower():
            return trigger_type
    return "unknown"


def _route_to_agent(trigger: dict):
    """Route a trigger event to the appropriate agent class."""
    trigger_type = trigger.get("type", "")
    alarm_name   = trigger.get("alarm_name", "")

    # Check alarm name first (most specific)
    for alarm_pattern, agent_class in ROUTING_RULES.items():
        if alarm_pattern in alarm_name:
            return agent_class

    # Fall back to trigger type
    return TYPE_ROUTING.get(trigger_type)
