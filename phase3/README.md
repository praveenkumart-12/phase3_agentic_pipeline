# Phase 3 — Self-Governing Data Pipeline Agent

**Agentic AI layer for the Alexion ClinicalTrials.gov pipeline.**

Four autonomous agents, each governing one operational domain.
Claude (via AWS Bedrock) provides the reasoning. LangGraph / Step Functions
provides the orchestration. Every decision is logged immutably.

---

## Architecture

```
EventBridge / CloudWatch Alarm
         │
         ▼
   Lambda Orchestrator  (orchestration/orchestrator.py)
         │
         ├── IngestionAgent     (Loop 01 — API, DLQ, watermark)
         ├── QualityAgent       (Loop 02 — dbt tests, GE, freshness)
         ├── OptimisationAgent  (Loop 03 — warehouse, SLI, Slim CI)
         └── ComplianceAgent    (Loop 04 — Config, Security Hub, CSV)
         │
         ▼
   BaseAgent reasoning loop
   Plan → Tool call → Observe → Reflect → Act
         │
         ▼
   S3 Decision Log (Object Lock, GOVERNANCE, 15yr)
```

---

## Project Structure

```
phase3/
├── agents/
│   ├── base_agent.py              # Shared reasoning loop, audit log, escalation
│   ├── ingestion/
│   │   └── ingestion_agent.py     # Loop 01
│   ├── quality/
│   │   └── quality_agent.py       # Loop 02
│   ├── optimisation/
│   │   └── optimisation_agent.py  # Loop 03
│   └── compliance/
│       └── compliance_agent.py    # Loop 04
├── orchestration/
│   └── orchestrator.py            # Lambda handler + event router
├── tests/
│   └── test_authority_boundary.py # Compliance boundary unit tests
└── requirements.txt
```

---

## Authority Boundary

| Action Class | Who Decides | Examples |
|---|---|---|
| **AUTO** | Agent acts immediately | Retry API, route to DLQ, resize warehouse, run Terraform |
| **HUMAN** | Agent proposes, human approves | Watermark rollback, schema PR, security remediation |
| **NEVER** | Hard refusal — raises exception | Modify raw data, override dbt test, disable GuardDuty |

---

## Running the Tests

```bash
pip install -r requirements.txt
pytest tests/test_authority_boundary.py -v
```

The boundary tests are the most important. Every NEVER_AUTONOMOUS action
must raise `AuthorityBoundaryViolation` without exception.

---

## Compliance Notes

The agent itself is a computerised system under GCP ICH E6 R3.

- **IQ**: Agent Lambda infrastructure provisioned via Terraform
- **OQ**: `test_authority_boundary.py` is the OQ test script — run against known failure scenarios
- **PQ**: Agent behaviour validated in staging environment before production promotion
- **Periodic review**: Compliance Agent generates CSV evidence package every 3 months
- **Audit trail**: Every agent decision logged to S3 with Object Lock (GOVERNANCE, 15yr)
- **Change control**: Any change to agent playbooks (system prompts, tool definitions) triggers a change control event — requires OQ re-run before production deployment
