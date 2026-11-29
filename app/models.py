from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash
from app.security import decrypt_text, encrypt_text

db = SQLAlchemy()


def utc_now():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="student")  # student, staff, admin
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)


class SupportCase(db.Model):
    __tablename__ = "support_cases"

    id = db.Column(db.Integer, primary_key=True)
    reference_code = db.Column(db.String(20), unique=True, nullable=False, index=True)
    student_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    assigned_staff_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)

    category = db.Column(db.String(50), nullable=False)
    subject = db.Column(db.String(200), nullable=False)
    priority = db.Column(db.String(20), nullable=False, default="Medium")
    status = db.Column(db.String(30), nullable=False, default="Open")
    is_archived = db.Column(db.Boolean, nullable=False, default=False)

    # Encrypted at rest via Fernet (STRIDE T-04)
    _encrypted_description = db.Column("encrypted_description", db.Text, nullable=False)

    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    student = db.relationship("User", foreign_keys=[student_id], backref="submitted_cases")
    assigned_staff = db.relationship("User", foreign_keys=[assigned_staff_id], backref="assigned_cases")
    messages = db.relationship("CaseMessage", backref="support_case", cascade="all, delete-orphan")
    staff_notes = db.relationship("InternalStaffNote", backref="support_case", cascade="all, delete-orphan")

    @property
    def description(self) -> str:
        return decrypt_text(self._encrypted_description)

    @description.setter
    def description(self, value: str) -> None:
        self._encrypted_description = encrypt_text(value)


class CaseMessage(db.Model):
    """Student-visible conversation thread for a support case."""
    __tablename__ = "case_messages"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("support_cases.id"), nullable=False)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    _encrypted_body = db.Column("encrypted_body", db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    sender = db.relationship("User")

    @property
    def body(self) -> str:
        return decrypt_text(self._encrypted_body)

    @body.setter
    def body(self, value: str) -> None:
        self._encrypted_body = encrypt_text(value)


class InternalStaffNote(db.Model):
    """Confidential staff/admin notes strictly hidden from students (STRIDE T-04)."""
    __tablename__ = "internal_staff_notes"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("support_cases.id"), nullable=False)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    _encrypted_note = db.Column("encrypted_note", db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    author = db.relationship("User")

    @property
    def note(self) -> str:
        return decrypt_text(self._encrypted_note)

    @note.setter
    def note(self, value: str) -> None:
        self._encrypted_note = encrypt_text(value)


class AuditLog(db.Model):
    """Append-only security audit trail for accountability (STRIDE T-03)."""
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=utc_now)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    actor_role = db.Column(db.String(20), nullable=False, default="anonymous")
    event_type = db.Column(db.String(60), nullable=False)
    target_resource = db.Column(db.String(100), nullable=False)
    details = db.Column(db.String(255), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
