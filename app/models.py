import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Boolean, ForeignKey, Text, Numeric, Integer
from sqlalchemy.orm import relationship
from .database import Base


def uuid_str() -> str:
    return str(uuid.uuid4())


class Organization(Base):
    __tablename__ = "organizations"
    id = Column(String, primary_key=True, default=uuid_str)
    name = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=uuid_str)
    organization_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    password_hash = Column(Text, nullable=False)
    role = Column(String(50), nullable=False, default="org_admin")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class Framework(Base):
    __tablename__ = "frameworks"
    id = Column(String, primary_key=True, default=uuid_str)
    name = Column(String(255), unique=True, nullable=False, index=True)
    version = Column(String(50), nullable=True)
    description = Column(Text, nullable=True)

    controls = relationship("Control", back_populates="framework", cascade="all, delete")


class Control(Base):
    __tablename__ = "controls"
    id = Column(String, primary_key=True, default=uuid_str)
    framework_id = Column(String, ForeignKey("frameworks.id"), nullable=True)
    control_code = Column(String(100), unique=True, nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(30), nullable=False, default="high")
    category = Column(String(100), nullable=True)

    framework = relationship("Framework", back_populates="controls")


class EvidenceFile(Base):
    __tablename__ = "evidence_files"
    id = Column(String, primary_key=True, default=uuid_str)
    organization_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    file_name = Column(String(255), nullable=False)
    file_path = Column(Text, nullable=False)
    file_hash_sha256 = Column(String(64), nullable=False)
    uploaded_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class EvidenceItem(Base):
    __tablename__ = "evidence_items"
    id = Column(String, primary_key=True, default=uuid_str)
    organization_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    evidence_file_id = Column(String, ForeignKey("evidence_files.id"), nullable=False)
    evidence_type = Column(String(100), nullable=False, default="mfa_status_csv")
    collected_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    status = Column(String(30), nullable=False, default="active")

    normalized_records = relationship("EvidenceNormalizedRecord", back_populates="evidence_item", cascade="all, delete-orphan")


class EvidenceNormalizedRecord(Base):
    __tablename__ = "evidence_normalized_records"
    id = Column(String, primary_key=True, default=uuid_str)
    evidence_item_id = Column(String, ForeignKey("evidence_items.id"), nullable=False)
    subject_identifier = Column(String(255), nullable=False)
    mfa_enabled = Column(Boolean, nullable=False)
    is_admin = Column(Boolean, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    evidence_item = relationship("EvidenceItem", back_populates="normalized_records")


class ControlResult(Base):
    __tablename__ = "control_results"
    id = Column(String, primary_key=True, default=uuid_str)
    control_id = Column(String, ForeignKey("controls.id"), nullable=False)
    organization_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    status = Column(String(30), nullable=False)
    score = Column(Numeric(5, 2), nullable=False)
    result_summary = Column(Text, nullable=False)
    evaluated_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    findings = relationship("Finding", back_populates="control_result", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(String, primary_key=True, default=uuid_str)
    control_result_id = Column(String, ForeignKey("control_results.id"), nullable=False)
    organization_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(30), nullable=False, default="high")
    status = Column(String(30), nullable=False, default="open")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    control_result = relationship("ControlResult", back_populates="findings")
