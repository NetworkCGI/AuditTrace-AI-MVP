import csv
import hashlib
from pathlib import Path
from sqlalchemy.orm import Session
from . import models

TRUTHY = {"yes", "true", "1", "y"}
UPLOAD_DIR = Path(__file__).resolve().parent / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


def save_upload(file_bytes: bytes, filename: str) -> tuple[str, str]:
    digest = hashlib.sha256(file_bytes).hexdigest()
    safe_name = f"{digest[:12]}_{filename}"
    path = UPLOAD_DIR / safe_name
    path.write_bytes(file_bytes)
    return str(path), digest


def parse_mfa_csv(file_path: str) -> list[dict]:
    rows = []
    with open(file_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        required = {"User", "MFA Enabled", "Is Admin"}
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise ValueError("CSV must contain columns: User, MFA Enabled, Is Admin")
        for row in reader:
            user = (row.get("User") or "").strip()
            if not user:
                continue
            mfa_enabled = (row.get("MFA Enabled") or "").strip().lower() in TRUTHY
            is_admin = (row.get("Is Admin") or "").strip().lower() in TRUTHY
            rows.append({
                "subject_identifier": user,
                "mfa_enabled": mfa_enabled,
                "is_admin": is_admin,
            })
    return rows


def seed_defaults(db: Session):
    org = db.query(models.Organization).first()
    if not org:
        org = models.Organization(name="Demo Organization")
        db.add(org)
        db.flush()

    user = db.query(models.User).filter(models.User.email == "admin@audittrace.local").first()
    if not user:
        from .auth import hash_password
        user = models.User(
            organization_id=org.id,
            email="admin@audittrace.local",
            password_hash=hash_password("Mente1122"),
            role="org_admin",
        )
        db.add(user)

    db.commit()
    return org, user


def seed_frameworks_and_controls(db: Session):
    # --- Seed Frameworks ---
    frameworks_data = [
        {"name": "NIST SP 800-53", "version": "Rev. 5", "description": "Security and privacy controls for federal information systems"},
        {"name": "CIS Controls", "version": "v8", "description": "Critical security controls for effective cyber defense"},
        {"name": "CJIS Security Policy", "version": "5.9", "description": "Criminal Justice Information Services security requirements"},
    ]
    for fw in frameworks_data:
        existing = db.query(models.Framework).filter(models.Framework.name == fw["name"]).first()
        if not existing:
            db.add(models.Framework(**fw))
    db.commit()

    nist = db.query(models.Framework).filter(models.Framework.name == "NIST SP 800-53").first()
    cis = db.query(models.Framework).filter(models.Framework.name == "CIS Controls").first()
    cjis = db.query(models.Framework).filter(models.Framework.name == "CJIS Security Policy").first()

    # --- Seed Controls ---
    controls_data = [
        {
            "framework_id": nist.id,
            "control_code": "NIST-IA-2",
            "title": "Identification and Authentication",
            "description": "Multi-factor authentication for privileged and non-privileged accounts.",
            "severity": "high",
            "category": "Identity & Access",
        },
        {
            "framework_id": nist.id,
            "control_code": "NIST-AC-2",
            "title": "Account Management",
            "description": "Manage information system accounts including establishing, activating, and reviewing accounts.",
            "severity": "high",
            "category": "Access Control",
        },
        {
            "framework_id": nist.id,
            "control_code": "NIST-AU-2",
            "title": "Audit Events",
            "description": "Identify the types of events that the system is capable of logging.",
            "severity": "medium",
            "category": "Audit & Accountability",
        },
        {
            "framework_id": cis.id,
            "control_code": "CIS-6.3",
            "title": "Require MFA for Administrative Access",
            "description": "Require MFA for all user accounts that have administrative access.",
            "severity": "high",
            "category": "Access Control Management",
        },
        {
            "framework_id": cis.id,
            "control_code": "CIS-5.2",
            "title": "Use Unique Passwords",
            "description": "Use unique passwords for all enterprise assets where passwords are used.",
            "severity": "medium",
            "category": "Account Management",
        },
        {
            "framework_id": cis.id,
            "control_code": "CIS-8.2",
            "title": "Collect Audit Logs",
            "description": "Collect audit logs to detect anomalous activity and understand attacker techniques.",
            "severity": "medium",
            "category": "Audit Log Management",
        },
        {
            "framework_id": cjis.id,
            "control_code": "CJIS-5.6.2.2",
            "title": "Advanced Authentication",
            "description": "Advanced authentication policy for CJI access from outside secure locations.",
            "severity": "high",
            "category": "Authentication",
        },
        {
            "framework_id": cjis.id,
            "control_code": "CJIS-5.4.1",
            "title": "Access Control Policy",
            "description": "Agencies must have a documented access control policy.",
            "severity": "medium",
            "category": "Access Control",
        },
    ]

    for ctrl in controls_data:
        existing = db.query(models.Control).filter(
            models.Control.control_code == ctrl["control_code"]
        ).first()
        if not existing:
            db.add(models.Control(**ctrl))

    db.commit()


def evaluate_mfa_control(db: Session, organization_id: str, evidence_item_id: str) -> tuple[models.ControlResult, int]:
    control = db.query(models.Control).filter(models.Control.control_code == "CIS-6.3").first()
    records = (
        db.query(models.EvidenceNormalizedRecord)
        .filter(models.EvidenceNormalizedRecord.evidence_item_id == evidence_item_id)
        .all()
    )
    admin_records = [r for r in records if r.is_admin]
    non_compliant = [r for r in admin_records if not r.mfa_enabled]

    if not admin_records:
        status = "fail"
        score = 0
        summary = "No admin rows were found in the uploaded evidence."
    elif non_compliant:
        status = "fail"
        score = 0
        summary = f"{len(non_compliant)} administrator account(s) are missing MFA."
    else:
        status = "pass"
        score = 100
        summary = f"All {len(admin_records)} administrator account(s) have MFA enabled."

    result = models.ControlResult(
        control_id=control.id,
        organization_id=organization_id,
        status=status,
        score=score,
        result_summary=summary,
    )
    db.add(result)
    db.flush()

    findings_created = 0
    if status == "fail":
        names = ", ".join([r.subject_identifier for r in non_compliant][:10]) if non_compliant else "No admin rows found"
        finding = models.Finding(
            control_result_id=result.id,
            organization_id=organization_id,
            title="Administrative accounts missing MFA",
            description=(
                f"The uploaded evidence shows administrator accounts without MFA enabled. "
                f"Affected account(s): {names}. Recommendation: Enable MFA for all privileged users."
            ),
            severity="high",
            status="open",
        )
        db.add(finding)
        findings_created = 1

    db.commit()
    db.refresh(result)
    return result, findings_created
