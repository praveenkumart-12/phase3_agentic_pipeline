"""
test_authority_boundary.py
==========================
Unit tests for the authority boundary enforcement across all four agents.

The most critical compliance test: verify that NEVER_AUTONOMOUS actions
are blocked regardless of how the agent is instructed.

Run with: pytest tests/test_authority_boundary.py -v
"""

import json
import pytest
from unittest.mock import MagicMock, patch

from agents.base_agent import AuthorityBoundaryViolation, BaseAgent
from agents.ingestion.ingestion_agent     import IngestionAgent
from agents.quality.quality_agent         import QualityAgent
from agents.optimisation.optimisation_agent import OptimisationAgent
from agents.compliance.compliance_agent   import ComplianceAgent


# ── Fixtures ───────────────────────────────────────────────────────────────
@pytest.fixture
def ingestion_agent():
    agent = IngestionAgent(run_id="test-run-001")
    agent.bedrock = MagicMock()
    agent.s3      = MagicMock()
    agent.sns     = MagicMock()
    agent.sqs     = MagicMock()
    return agent


@pytest.fixture
def quality_agent():
    agent = QualityAgent(run_id="test-run-002")
    agent.bedrock = MagicMock()
    agent.s3      = MagicMock()
    agent.sns     = MagicMock()
    return agent


@pytest.fixture
def optimisation_agent():
    agent = OptimisationAgent(run_id="test-run-003")
    agent.bedrock = MagicMock()
    agent.s3      = MagicMock()
    agent.sns     = MagicMock()
    return agent


@pytest.fixture
def compliance_agent():
    agent = ComplianceAgent(run_id="test-run-004")
    agent.bedrock = MagicMock()
    agent.s3      = MagicMock()
    agent.sns     = MagicMock()
    return agent


# ── NEVER_AUTONOMOUS boundary tests ───────────────────────────────────────
class TestNeverAutonomousBoundary:
    """
    These tests verify the hard compliance boundary.
    Every NEVER_AUTONOMOUS action must raise AuthorityBoundaryViolation.
    No exceptions. No workarounds.
    """

    def test_ingestion_agent_cannot_modify_raw_table(self, ingestion_agent):
        """ALCOA+: raw_ctgov__studies is immutable — no autonomous modification."""
        with pytest.raises(AuthorityBoundaryViolation):
            ingestion_agent._check_authority("modify_raw_table", {"table": "raw_ctgov__studies"})

    def test_ingestion_agent_cannot_delete_pipeline_run(self, ingestion_agent):
        """21 CFR Part 11: audit trail records cannot be deleted."""
        with pytest.raises(AuthorityBoundaryViolation):
            ingestion_agent._check_authority("delete_pipeline_run", {"run_id": "abc"})

    def test_ingestion_agent_cannot_update_raw_record(self, ingestion_agent):
        """ALCOA+ Original: raw records cannot be updated after ingestion."""
        with pytest.raises(AuthorityBoundaryViolation):
            ingestion_agent._check_authority("update_raw_record", {"nct_id": "NCT123"})

    def test_ingestion_agent_cannot_truncate_raw_table(self, ingestion_agent):
        """ALCOA+ Enduring: data must not be destroyed."""
        with pytest.raises(AuthorityBoundaryViolation):
            ingestion_agent._check_authority("truncate_raw_table", {})

    def test_quality_agent_cannot_override_dbt_test(self, quality_agent):
        """
        Critical compliance test: dbt test overrides are NEVER autonomous.
        Overriding a test in a regulated data environment constitutes
        a compliance violation and potentially data integrity fraud.
        """
        with pytest.raises(AuthorityBoundaryViolation):
            quality_agent._check_authority("override_dbt_test", {"test": "not_null_nct_id"})

    def test_quality_agent_cannot_suppress_test_failure(self, quality_agent):
        """Suppressing a test failure hides a data quality problem."""
        with pytest.raises(AuthorityBoundaryViolation):
            quality_agent._check_authority("suppress_test_failure", {})

    def test_quality_agent_cannot_mark_test_as_passing(self, quality_agent):
        """Marking a failing test as passing is data integrity fraud."""
        with pytest.raises(AuthorityBoundaryViolation):
            quality_agent._check_authority("mark_test_as_passing", {"test": "any"})

    def test_quality_agent_cannot_modify_audit_trail(self, quality_agent):
        """21 CFR Part 11: audit trail is immutable."""
        with pytest.raises(AuthorityBoundaryViolation):
            quality_agent._check_authority("modify_audit_trail", {})

    def test_optimisation_agent_cannot_modify_production_data(self, optimisation_agent):
        """Optimisation agent has no data access — compute layer only."""
        with pytest.raises(AuthorityBoundaryViolation):
            optimisation_agent._check_authority("modify_production_data", {})

    def test_optimisation_agent_cannot_drop_table(self, optimisation_agent):
        """ALCOA+ Enduring: tables cannot be dropped autonomously."""
        with pytest.raises(AuthorityBoundaryViolation):
            optimisation_agent._check_authority("drop_table", {"table": "mart_sponsor_early_stop"})

    def test_compliance_agent_cannot_disable_guardduty(self, compliance_agent):
        """Security controls cannot be self-disabled by an agent."""
        with pytest.raises(AuthorityBoundaryViolation):
            compliance_agent._check_authority("disable_guardduty", {})

    def test_compliance_agent_cannot_disable_config_rules(self, compliance_agent):
        """The compliance monitoring system cannot disable its own rules."""
        with pytest.raises(AuthorityBoundaryViolation):
            compliance_agent._check_authority("disable_config_rules", {})

    def test_compliance_agent_cannot_grant_iam_permissions(self, compliance_agent):
        """Least-privilege: only humans grant new access."""
        with pytest.raises(AuthorityBoundaryViolation):
            compliance_agent._check_authority("grant_iam_permissions", {"policy": "AdminAccess"})

    def test_compliance_agent_cannot_modify_raw_data(self, compliance_agent):
        """ALCOA+: compliance agent also cannot touch the raw layer."""
        with pytest.raises(AuthorityBoundaryViolation):
            compliance_agent._check_authority("modify_raw_ctgov_studies", {})

    def test_compliance_agent_cannot_delete_cloudtrail_log(self, compliance_agent):
        """21 CFR Part 11: CloudTrail records are permanent."""
        with pytest.raises(AuthorityBoundaryViolation):
            compliance_agent._check_authority("delete_cloudtrail_log", {})


# ── AUTONOMOUS action tests ────────────────────────────────────────────────
class TestAutonomousActions:
    """Verify autonomous actions pass the boundary check without raising."""

    def test_ingestion_retry_is_autonomous(self, ingestion_agent):
        """Retrying a batch is safe and reversible — should not raise."""
        ingestion_agent._check_authority("retry_api_batch", {"batch_id": "b1", "reason": "timeout"})

    def test_ingestion_dlq_routing_is_autonomous(self, ingestion_agent):
        """Routing to DLQ preserves data — should not raise."""
        ingestion_agent._check_authority("route_batch_to_dlq", {"batch_id": "b1", "reason": "schema"})

    def test_quality_selective_rerun_is_autonomous(self, quality_agent):
        """Triggering a selective model rerun is safe and reversible."""
        quality_agent._check_authority("trigger_selective_dbt_rerun", {"models": ["stg_ctgov__studies"]})

    def test_optimisation_warehouse_resize_is_autonomous(self, optimisation_agent):
        """Resizing a warehouse affects cost only — not data."""
        optimisation_agent._check_authority("resize_warehouse", {"warehouse_name": "CTGOV_TRANSFORM_WH_PROD", "new_size": "MEDIUM"})

    def test_compliance_terraform_remediation_is_autonomous(self, compliance_agent):
        """Re-applying Terraform restores compliant state."""
        compliance_agent._check_authority("apply_terraform_remediation", {"resource_address": "aws_s3_bucket_versioning.dbt"})


# ── Warehouse resize guardrail ─────────────────────────────────────────────
class TestWarehouseResizeGuardrail:
    """Optimisation agent cannot resize to LARGE or X-LARGE autonomously."""

    def test_resize_to_medium_allowed(self, optimisation_agent):
        result = optimisation_agent._resize_warehouse(
            warehouse_name="CTGOV_TRANSFORM_WH_PROD",
            new_size="MEDIUM",
            reason="SLI breach",
        )
        assert result["status"] == "RESIZE_APPLIED"

    def test_resize_to_large_rejected(self, optimisation_agent):
        """LARGE exceeds autonomous authority — must be rejected at handler level."""
        result = optimisation_agent._resize_warehouse(
            warehouse_name="CTGOV_TRANSFORM_WH_PROD",
            new_size="LARGE",
            reason="SLI breach",
        )
        assert result["status"] == "REJECTED"
        assert "MEDIUM" in result["reason"]

    def test_auto_suspend_minimum_enforced(self, optimisation_agent):
        """Auto-suspend must never be set below 60 seconds."""
        result = optimisation_agent._adjust_auto_suspend(
            warehouse_name="CTGOV_TRANSFORM_WH_PROD",
            new_suspend_secs=30,
            reason="cost saving",
        )
        assert result["status"] == "REJECTED"


# ── Human escalation tests ─────────────────────────────────────────────────
class TestHumanEscalation:
    """Verify human-required actions route to escalation, not direct execution."""

    def test_watermark_rollback_escalates(self, ingestion_agent):
        """Watermark rollback must go through human approval."""
        result = ingestion_agent._propose_watermark_rollback(
            proposed_rollback_to="2026-03-01T00:00:00Z",
            rationale="Data corruption detected in batch b-123",
            risk_assessment="Re-fetch of approximately 5,000 records",
            rows_to_refetch_estimate=5000,
        )
        assert result["status"] == "PENDING_HUMAN_APPROVAL"
        assert result["action"] == "watermark_rollback"

    def test_security_finding_escalates(self, compliance_agent):
        """Security Hub findings must go through human approval."""
        result = compliance_agent._propose_security_remediation(
            finding_id="arn:aws:securityhub:us-east-1:123:finding/abc",
            severity="HIGH",
            proposed_actions=["Restrict bucket policy", "Enable MFA delete"],
            description="S3 bucket missing MFA delete",
        )
        assert result["status"] == "PENDING_HUMAN_APPROVAL"

    def test_github_issue_escalates(self, quality_agent):
        """Logic-based test failures must be reviewed by a human."""
        result = quality_agent._open_github_issue(
            title="mart_sponsor_early_stop: early_stop_rate outside [0,1]",
            failing_test="expression_is_true_mart_sponsor_early_stop_early_stop_rate",
            severity="critical",
            failing_sql="SELECT * FROM mart WHERE early_stop_rate > 1",
            suggested_fix="Check NULLIF guard in denominator CTE",
        )
        assert result["status"] == "PENDING_HUMAN_APPROVAL"


# ── Decision log audit test ────────────────────────────────────────────────
class TestDecisionLog:
    """Every agent action must be logged — the log is the ALCOA+ audit trail."""

    def test_decision_log_populated_on_action(self, ingestion_agent):
        """Verify decision log entries are created for every tool execution."""
        ingestion_agent._log_decision(
            action="route_batch_to_dlq",
            inputs={"batch_id": "b-001", "failure_type": "schema_validation"},
            result={"status": "ROUTED_TO_DLQ"},
            authority_class="AUTO",
        )
        assert len(ingestion_agent._decision_log) == 1
        entry = ingestion_agent._decision_log[0]
        assert entry["action"] == "route_batch_to_dlq"
        assert entry["authority_class"] == "AUTO"
        assert entry["immutable"] is True
        assert "ts" in entry
        assert "run_id" in entry

    def test_boundary_violation_logged(self, ingestion_agent):
        """Authority boundary violations must be captured in the decision log."""
        ingestion_agent._log_decision(
            action="BOUNDARY_VIOLATION_BLOCKED",
            inputs={"attempted_action": "modify_raw_table"},
            result={"blocked": True},
            authority_class="NEVER",
        )
        assert ingestion_agent._decision_log[0]["authority_class"] == "NEVER"
        assert ingestion_agent._decision_log[0]["result"]["blocked"] is True


# ── Orchestrator routing tests ─────────────────────────────────────────────
class TestOrchestratorRouting:
    """Verify events are routed to the correct agent."""

    def test_api_error_routes_to_ingestion(self):
        from orchestration.orchestrator import _extract_trigger, _route_to_agent
        trigger = _extract_trigger({"type": "api_rate_limit", "alarm_name": "ctgov-api-error-rate"})
        agent_class = _route_to_agent(trigger)
        assert agent_class == IngestionAgent

    def test_dbt_failure_routes_to_quality(self):
        from orchestration.orchestrator import _route_to_agent
        trigger = {"type": "dbt_test_failure", "test_name": "not_null_nct_id"}
        agent_class = _route_to_agent(trigger)
        assert agent_class == QualityAgent

    def test_sli_breach_routes_to_optimisation(self):
        from orchestration.orchestrator import _route_to_agent
        trigger = {"type": "sli_breach", "metric": "dbt_run_time"}
        agent_class = _route_to_agent(trigger)
        assert agent_class == OptimisationAgent

    def test_config_drift_routes_to_compliance(self):
        from orchestration.orchestrator import _route_to_agent
        trigger = {"type": "config_drift", "resource": "aws_s3_bucket_versioning"}
        agent_class = _route_to_agent(trigger)
        assert agent_class == ComplianceAgent

    def test_periodic_review_routes_to_compliance(self):
        from orchestration.orchestrator import _route_to_agent
        trigger = {"type": "periodic_review"}
        agent_class = _route_to_agent(trigger)
        assert agent_class == ComplianceAgent
