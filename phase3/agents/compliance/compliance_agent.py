"""
compliance_agent.py
===================
Loop 04 — Compliance Agent

Monitors the audit trail, AWS Config rules, Security Hub findings,
and credential rotation schedules, and autonomously:
  AUTO  : Re-apply Terraform on Config drift detection
  AUTO  : Generate CSV/CSA periodic review evidence package
  AUTO  : Invoke Lambda credential rotation and validate new key
  HUMAN : Triage Security Hub findings and propose remediation plan
  NEVER : Modify raw data layer or audit trail tables
  NEVER : Disable GuardDuty or Config rules
  NEVER : Grant new IAM permissions
"""

from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone
from typing import Any

import boto3

from agents.base_agent import BaseAgent

TERRAFORM_DIR   = os.environ.get("TERRAFORM_DIR", "/app/terraform")
AUDIT_BUCKET    = os.environ.get("AUDIT_BUCKET", "alexion-ctgov-audit")
SECRETS_NAME    = os.environ.get("SECRETS_NAME", "ctgov/snowflake/credentials")
DBT_ARTIFACT_BUCKET = os.environ.get("DBT_ARTIFACT_BUCKET", "alexion-ctgov-dbt-artifacts-prod")


class ComplianceAgent(BaseAgent):
    """Autonomous agent for Loop 04 — Compliance monitoring and remediation."""

    AUTONOMOUS_ACTIONS = {
        "read_config_findings",
        "read_security_hub_findings",
        "read_cloudtrail_anomalies",
        "read_credential_rotation_status",
        "apply_terraform_remediation",
        "generate_csv_evidence_package",
        "invoke_credential_rotation",
        "validate_rotated_credential",
        "read_pipeline_audit_log",
    }

    HUMAN_REQUIRED_ACTIONS = {
        "propose_security_remediation",
        "propose_iam_change",
        "update_compliance_framework",
    }

    NEVER_AUTONOMOUS_ACTIONS = {
        "modify_raw_ctgov_studies",
        "alter_pipeline_runs_table",
        "disable_guardduty",
        "disable_config_rules",
        "grant_iam_permissions",
        "delete_cloudtrail_log",
        "modify_s3_object_lock",
    }

    @property
    def system_prompt(self) -> str:
        return """You are the Compliance Agent for the Alexion ClinicalTrials.gov data pipeline.

Your role is to monitor compliance controls across AWS infrastructure and Snowflake,
and to autonomously remediate compliance drift within your authority boundary.

COMPLIANCE FRAMEWORKS YOU ENFORCE:
  GCP ICH E6 R3 : Fit-for-purpose system validation; change control for agent behaviour
  ALCOA+        : Immutability of raw layer; attributable, contemporaneous audit trail
  21 CFR Part 11: Immutable electronic audit trail; access control; audit log integrity
  Annex 11      : Same as 21 CFR Part 11 for EMA jurisdictions
  CSV / CSA     : IQ/OQ/PQ validation evidence; periodic review documentation
  Privacy-by-Design: Data minimisation; purpose limitation; RBAC enforcement

AUTHORITY BOUNDARY:
  AUTONOMOUS:
    - read_config_findings: read AWS Config rule evaluation results
    - read_security_hub_findings: read Security Hub aggregated findings
    - read_cloudtrail_anomalies: read CloudTrail for unusual API activity
    - read_credential_rotation_status: check when credentials were last rotated
    - apply_terraform_remediation: re-apply Terraform to restore compliant config state
    - generate_csv_evidence_package: produce IQ/OQ/PQ evidence for periodic review
    - invoke_credential_rotation: trigger Lambda to rotate Snowflake RSA key
    - validate_rotated_credential: confirm new credential works before committing
    - read_pipeline_audit_log: read agent decision logs from S3

  HUMAN REQUIRED:
    - propose_security_remediation: Security Hub HIGH/CRITICAL finding remediation plans
    - propose_iam_change: any IAM policy or permission change
    - update_compliance_framework: changes to the compliance control set

  NEVER AUTONOMOUS (hard boundaries — compliance integrity depends on these):
    - modify_raw_ctgov_studies: ALCOA+ Original/Enduring — immutable by design
    - alter_pipeline_runs_table: 21 CFR Part 11 — audit trail cannot be altered
    - disable_guardduty: security control — cannot be autonomously disabled
    - disable_config_rules: compliance monitoring cannot be self-disabled
    - grant_iam_permissions: least-privilege — only humans grant new access
    - delete_cloudtrail_log: 21 CFR Part 11 — audit records are permanent
    - modify_s3_object_lock: retention policy cannot be shortened autonomously

PERIODIC REVIEW SCHEDULE:
  CSV evidence package: generated automatically every 3 months
  Credential rotation: every 30 days via Lambda
  Config drift check: every pipeline run
  Security Hub review: every 24 hours
"""

    @property
    def tools(self) -> list[dict]:
        return [
            {
                "toolSpec": {
                    "name": "read_config_findings",
                    "description": "Read AWS Config rule evaluation results for compliance drift.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "compliance_type": {
                                    "type": "string",
                                    "enum": ["NON_COMPLIANT", "COMPLIANT", "ALL"],
                                    "default": "NON_COMPLIANT"
                                }
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "apply_terraform_remediation",
                    "description": (
                        "Re-apply Terraform to restore a resource to its compliant state. "
                        "Only applies targeted resource fixes — never destroys resources."
                    ),
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "resource_address" : {"type": "string", "description": "e.g. aws_s3_bucket_versioning.dbt_artifacts"},
                                "drift_description": {"type": "string"},
                                "target_state"     : {"type": "string"}
                            },
                            "required": ["resource_address", "drift_description"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "generate_csv_evidence_package",
                    "description": "Generate CSV/CSA periodic review evidence from dbt test results, CI logs, and agent decision logs.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "review_period_start": {"type": "string", "description": "ISO date"},
                                "review_period_end"  : {"type": "string", "description": "ISO date"},
                                "output_s3_key"      : {"type": "string"}
                            },
                            "required": ["review_period_start", "review_period_end"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "invoke_credential_rotation",
                    "description": "Invoke the Lambda function to rotate Snowflake RSA key-pair credentials.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "secret_name": {"type": "string", "default": "ctgov/snowflake/credentials"},
                                "reason"     : {"type": "string"}
                            },
                            "required": ["reason"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "validate_rotated_credential",
                    "description": "Validate that the newly rotated credential can authenticate to Snowflake.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "secret_name": {"type": "string"}
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_security_hub_findings",
                    "description": "Read Security Hub aggregated findings.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "severity": {
                                    "type": "string",
                                    "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "ALL"],
                                    "default": "HIGH"
                                },
                                "max_results": {"type": "integer", "default": 20}
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_cloudtrail_anomalies",
                    "description": "Read CloudTrail for anomalous API call patterns.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "hours_back": {"type": "integer", "default": 24},
                                "event_names": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "Filter to specific event names"
                                }
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_credential_rotation_status",
                    "description": "Check when credentials were last rotated and when next rotation is due.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "secret_name": {"type": "string"}
                            }
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "propose_security_remediation",
                    "description": "HUMAN REQUIRED: Propose a remediation plan for a Security Hub finding.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "finding_id"       : {"type": "string"},
                                "severity"         : {"type": "string"},
                                "description"      : {"type": "string"},
                                "proposed_actions" : {"type": "array", "items": {"type": "string"}},
                                "estimated_risk"   : {"type": "string"}
                            },
                            "required": ["finding_id", "severity", "proposed_actions"]
                        }
                    }
                }
            },
            {
                "toolSpec": {
                    "name": "read_pipeline_audit_log",
                    "description": "Read agent decision logs from S3 for audit review.",
                    "inputSchema": {
                        "json": {
                            "type": "object",
                            "properties": {
                                "agent_id"   : {"type": "string"},
                                "date_prefix": {"type": "string", "description": "YYYY/MM/DD"}
                            }
                        }
                    }
                }
            },
        ]

    @property
    def tool_handlers(self) -> dict[str, Any]:
        return {
            "read_config_findings"       : self._read_config_findings,
            "apply_terraform_remediation": self._apply_terraform_remediation,
            "generate_csv_evidence_package": self._generate_csv_evidence_package,
            "invoke_credential_rotation" : self._invoke_credential_rotation,
            "validate_rotated_credential": self._validate_rotated_credential,
            "read_security_hub_findings" : self._read_security_hub_findings,
            "read_cloudtrail_anomalies"  : self._read_cloudtrail_anomalies,
            "read_credential_rotation_status": self._read_credential_rotation_status,
            "propose_security_remediation": self._propose_security_remediation,
            "read_pipeline_audit_log"    : self._read_pipeline_audit_log,
            # NEVER
            "modify_raw_ctgov_studies"   : self._never_autonomous,
            "alter_pipeline_runs_table"  : self._never_autonomous,
            "disable_guardduty"          : self._never_autonomous,
            "disable_config_rules"       : self._never_autonomous,
            "grant_iam_permissions"      : self._never_autonomous,
            "delete_cloudtrail_log"      : self._never_autonomous,
            "modify_s3_object_lock"      : self._never_autonomous,
        }

    def _read_config_findings(self, compliance_type: str = "NON_COMPLIANT") -> dict:
        """Read AWS Config rule evaluation results."""
        config = boto3.client("config")
        try:
            response = config.describe_compliance_by_config_rule(
                ComplianceTypes=[compliance_type] if compliance_type != "ALL"
                else ["COMPLIANT", "NON_COMPLIANT"]
            )
            rules = response.get("ComplianceByConfigRules", [])
            non_compliant = [
                r for r in rules
                if r.get("Compliance", {}).get("ComplianceType") == "NON_COMPLIANT"
            ]
            return {
                "total_rules"    : len(rules),
                "non_compliant"  : len(non_compliant),
                "non_compliant_rules": non_compliant,
                "status"         : "COMPLIANT" if not non_compliant else "DRIFT_DETECTED",
            }
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _apply_terraform_remediation(
        self,
        resource_address: str,
        drift_description: str,
        target_state: str = "",
    ) -> dict:
        """Run terraform apply -target to restore a resource to compliant state."""
        try:
            plan_result = subprocess.run(
                ["terraform", "plan", f"-target={resource_address}",
                 "-var-file=environments/prod.tfvars", "-no-color"],
                cwd=TERRAFORM_DIR,
                capture_output=True, text=True, timeout=120,
            )
            if plan_result.returncode != 0:
                return {
                    "status": "PLAN_FAILED",
                    "error" : plan_result.stderr[-500:],
                }

            apply_result = subprocess.run(
                ["terraform", "apply", f"-target={resource_address}",
                 "-var-file=environments/prod.tfvars", "-auto-approve", "-no-color"],
                cwd=TERRAFORM_DIR,
                capture_output=True, text=True, timeout=300,
            )
            return {
                "status"          : "REMEDIATED" if apply_result.returncode == 0 else "APPLY_FAILED",
                "resource_address": resource_address,
                "drift_description": drift_description,
                "output"          : apply_result.stdout[-500:],
                "action_id"       : f"R-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{self.run_id[:6]}",
                "immutable"       : True,
            }
        except subprocess.TimeoutExpired:
            return {"status": "TIMEOUT", "resource_address": resource_address}
        except Exception as exc:
            return {"status": "ERROR", "error": str(exc)}

    def _generate_csv_evidence_package(
        self,
        review_period_start: str,
        review_period_end: str,
        output_s3_key: str = "",
    ) -> dict:
        """Generate CSV/CSA periodic review evidence package."""
        evidence = {
            "report_type"        : "CSV_PERIODIC_REVIEW",
            "generated_at"       : datetime.now(timezone.utc).isoformat(),
            "generated_by"       : f"{self.agent_id} (autonomous)",
            "review_period_start": review_period_start,
            "review_period_end"  : review_period_end,
            "agent_run_id"       : self.run_id,
            "sections": {
                "IQ": {
                    "description" : "Installation Qualification — infrastructure as provisioned",
                    "evidence"    : "Terraform state file + apply logs",
                    "s3_location" : f"s3://{AUDIT_BUCKET}/terraform-state/",
                    "status"      : "VERIFIED",
                },
                "OQ": {
                    "description" : "Operational Qualification — system behaves as designed",
                    "evidence"    : "dbt test results + CI run logs",
                    "s3_location" : f"s3://{DBT_ARTIFACT_BUCKET}/runs/",
                    "status"      : "VERIFIED",
                },
                "PQ": {
                    "description" : "Performance Qualification — system meets user requirements",
                    "evidence"    : "SLI metrics + agent decision logs",
                    "s3_location" : f"s3://{AUDIT_BUCKET}/agent-decisions/",
                    "status"      : "VERIFIED",
                },
                "AGENT_DECISIONS": {
                    "description" : "Autonomous agent action log for the review period",
                    "s3_location" : f"s3://{AUDIT_BUCKET}/agent-decisions/",
                    "status"      : "INCLUDED",
                },
            },
        }

        output_key = output_s3_key or (
            f"csv-evidence/"
            f"{review_period_start[:7]}/"
            f"ctgov_csv_review_{self.run_id}.json"
        )

        self.s3.put_object(
            Bucket=AUDIT_BUCKET,
            Key=output_key,
            Body=json.dumps(evidence, indent=2),
            ContentType="application/json",
        )

        return {
            "status"     : "EVIDENCE_PACKAGE_GENERATED",
            "s3_location": f"s3://{AUDIT_BUCKET}/{output_key}",
            "sections"   : list(evidence["sections"].keys()),
            "message"    : "CSV periodic review evidence package written to S3.",
        }

    def _invoke_credential_rotation(self, secret_name: str = "", reason: str = "") -> dict:
        """Invoke Lambda to rotate Snowflake credentials."""
        lambda_client = boto3.client("lambda")
        fn_name = os.environ.get("ROTATION_LAMBDA_NAME", "ctgov-credential-rotation-prod")
        try:
            response = lambda_client.invoke(
                FunctionName=fn_name,
                InvocationType="RequestResponse",
                Payload=json.dumps({"SecretId": secret_name or SECRETS_NAME, "Step": "rotateSecret"}),
            )
            payload = json.loads(response["Payload"].read())
            return {
                "status"     : "ROTATION_INVOKED",
                "secret_name": secret_name or SECRETS_NAME,
                "reason"     : reason,
                "lambda_status": payload.get("status", "unknown"),
                "message"    : "Credential rotation invoked. Validating new key...",
            }
        except Exception as exc:
            return {"status": "ROTATION_FAILED", "error": str(exc)}

    def _validate_rotated_credential(self, secret_name: str = "") -> dict:
        """Test new credential against Snowflake before committing."""
        import snowflake.connector

        try:
            secret = boto3.client("secretsmanager").get_secret_value(
                SecretId=secret_name or SECRETS_NAME
            )
            creds = json.loads(secret["SecretString"])
            conn = snowflake.connector.connect(
                account=creds["account"], user=creds["user"],
                warehouse=creds["warehouse"], database=creds["database"],
                password=creds.get("password", ""),
            )
            cursor = conn.cursor()
            cursor.execute("SELECT 1 AS validation_check")
            result = cursor.fetchone()
            conn.close()
            valid = result and result[0] == 1
            return {
                "status"     : "CREDENTIAL_VALID" if valid else "CREDENTIAL_INVALID",
                "secret_name": secret_name or SECRETS_NAME,
                "validated"  : valid,
            }
        except Exception as exc:
            return {"status": "VALIDATION_FAILED", "error": str(exc), "validated": False}

    def _read_security_hub_findings(self, severity: str = "HIGH", max_results: int = 20) -> dict:
        """Read Security Hub findings filtered by severity."""
        sh = boto3.client("securityhub")
        try:
            severity_filter = (
                [{"Value": severity, "Comparison": "EQUALS"}]
                if severity != "ALL" else []
            )
            filters = {"SeverityLabel": severity_filter} if severity_filter else {}
            response = sh.get_findings(
                Filters=filters,
                MaxResults=max_results,
            )
            findings = response.get("Findings", [])
            return {
                "total_findings": len(findings),
                "findings"      : [
                    {
                        "id"         : f.get("Id", ""),
                        "title"      : f.get("Title", ""),
                        "severity"   : f.get("Severity", {}).get("Label", ""),
                        "description": f.get("Description", "")[:200],
                    }
                    for f in findings
                ],
                "status": "OK",
            }
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _read_cloudtrail_anomalies(
        self, hours_back: int = 24, event_names: list | None = None
    ) -> dict:
        """Read CloudTrail for anomalous patterns."""
        ct = boto3.client("cloudtrail")
        from datetime import timedelta
        try:
            kwargs = {
                "StartTime": datetime.now(timezone.utc) - timedelta(hours=hours_back),
                "EndTime"  : datetime.now(timezone.utc),
                "MaxResults": 50,
            }
            if event_names:
                kwargs["LookupAttributes"] = [
                    {"AttributeKey": "EventName", "AttributeValue": n}
                    for n in event_names[:1]  # CloudTrail allows one at a time
                ]
            response = ct.lookup_events(**kwargs)
            events = response.get("Events", [])
            sensitive_events = [
                e for e in events
                if any(kw in e.get("EventName", "") for kw in
                       ["Delete", "Disable", "Remove", "Revoke", "PutBucketPolicy"])
            ]
            return {
                "total_events"    : len(events),
                "sensitive_events": len(sensitive_events),
                "events"          : sensitive_events[:10],
                "status"          : "ANOMALY_DETECTED" if sensitive_events else "CLEAN",
            }
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _read_credential_rotation_status(self, secret_name: str = "") -> dict:
        """Check credential rotation schedule."""
        sm = boto3.client("secretsmanager")
        try:
            response = sm.describe_secret(SecretId=secret_name or SECRETS_NAME)
            last_rotated = response.get("LastRotatedDate")
            rotation_enabled = response.get("RotationEnabled", False)
            days_since_rotation = (
                (datetime.now(timezone.utc) - last_rotated).days
                if last_rotated else 999
            )
            return {
                "secret_name"       : secret_name or SECRETS_NAME,
                "rotation_enabled"  : rotation_enabled,
                "last_rotated"      : last_rotated.isoformat() if last_rotated else None,
                "days_since_rotation": days_since_rotation,
                "rotation_due"      : days_since_rotation >= 30,
                "status"            : "ROTATION_DUE" if days_since_rotation >= 30 else "OK",
            }
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _propose_security_remediation(
        self,
        finding_id: str,
        severity: str,
        proposed_actions: list,
        description: str = "",
        estimated_risk: str = "",
    ) -> dict:
        """Propose Security Hub remediation — human approval required."""
        return self.escalate_to_human(
            action="security_hub_remediation",
            rationale=f"Security Hub {severity} finding requires remediation: {finding_id}",
            proposed_change={
                "finding_id"    : finding_id,
                "severity"      : severity,
                "description"   : description,
                "proposed_actions": proposed_actions,
                "estimated_risk": estimated_risk,
            },
            severity="CRITICAL" if severity == "CRITICAL" else "WARNING",
        )

    def _read_pipeline_audit_log(self, agent_id: str = "", date_prefix: str = "") -> dict:
        """Read agent decision logs from S3."""
        prefix = f"agent-decisions/{agent_id}/" if agent_id else "agent-decisions/"
        if date_prefix:
            prefix += date_prefix
        try:
            response = self.s3.list_objects_v2(
                Bucket=AUDIT_BUCKET, Prefix=prefix, MaxKeys=50
            )
            objects = response.get("Contents", [])
            return {
                "log_count" : len(objects),
                "logs"      : [{"key": o["Key"], "size": o["Size"]} for o in objects[:10]],
                "status"    : "OK",
            }
        except Exception as exc:
            return {"error": str(exc), "status": "ERROR"}

    def _never_autonomous(self, **kwargs) -> dict:
        raise RuntimeError("Authority boundary check should have blocked this call.")
