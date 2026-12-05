import re
import pytest
from app import create_app
from app.models import AuditLog, SupportCase, User
from config import TestConfig


@pytest.fixture
def client():
    app = create_app(TestConfig)
    with app.test_client() as test_client:
        with app.app_context():
            yield test_client


def _get_csrf(client, url):
    resp = client.get(url, follow_redirects=True)
    html = resp.data.decode("utf-8")
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    if not match:
        match = re.search(r'value="([^"]+)"[^>]*name="csrf_token"', html)
    assert match is not None, f"No CSRF token found at {url}. HTML: {html[:300]}"
    return match.group(1)


def _login(client, email, password):
    token = _get_csrf(client, "/login")
    resp = client.post(
        "/login",
        data={"csrf_token": token, "email": email, "password": password},
        follow_redirects=True,
    )
    assert b"Sign Out" in resp.data, f"Login failed for {email}. Response: {resp.data.decode('utf-8')[:300]}"
    return resp


def test_password_strength_enforced(client):
    """STRIDE T-01: Weak passwords must be rejected during registration."""
    token = _get_csrf(client, "/register")
    resp = client.post(
        "/register",
        data={
            "csrf_token": token,
            "student_number": "LTU9001",
            "full_name": "Test Student",
            "course": "MSc Computer Science",
            "email": "weak@leedstrinity.ac.uk",
            "password": "password123",
            "confirm_password": "password123",
        },
        follow_redirects=True,
    )
    assert b"at least one uppercase" in resp.data
    assert User.query.filter_by(email="weak@leedstrinity.ac.uk").first() is None


def test_role_escalation_blocked_on_registration(client):
    """STRIDE T-06: Client-supplied role='admin' must be ignored and forced to 'student'."""
    token = _get_csrf(client, "/register")
    client.post(
        "/register",
        data={
            "csrf_token": token,
            "student_number": "LTU9002",
            "full_name": "Sneaky User",
            "course": "MSc Cyber Security",
            "email": "sneaky@leedstrinity.ac.uk",
            "password": "ValidPassword#2026",
            "confirm_password": "ValidPassword#2026",
            "role": "admin",
        },
        follow_redirects=True,
    )
    user = User.query.filter_by(email="sneaky@leedstrinity.ac.uk").first()
    assert user is not None
    assert user.role == "student"


def test_csrf_protection_blocks_forged_post(client):
    """STRIDE T-02: State-changing POST without CSRF token must fail with 400."""
    resp = client.post(
        "/login",
        data={"email": "student@university.ac.uk", "password": "StudentPass#2026!"},
    )
    assert resp.status_code == 400


def test_encrypted_storage_and_hidden_internal_staff_notes(client):
    """STRIDE T-04: Descriptions & staff notes are encrypted at rest; students never see staff notes."""
    _login(client, "student@university.ac.uk", "StudentPass#2026!")
    token = _get_csrf(client, "/cases/new")
    secret_desc = "Confidential wellbeing disclosure for exam mitigation."
    create_resp = client.post(
        "/cases/new",
        data={
            "csrf_token": token,
            "category": "Wellbeing",
            "priority": "High",
            "subject": "Exam Mitigation Request",
            "description": secret_desc,
        },
        follow_redirects=True,
    )

    case = SupportCase.query.filter_by(subject="Exam Mitigation Request").first()
    assert case is not None, f"Case not created. Page HTML: {create_resp.data.decode('utf-8')[:400]}"
    assert secret_desc not in case._encrypted_description
    assert case._encrypted_description.startswith("gAAAAA")
    assert case.description == secret_desc

    logout_token = _get_csrf(client, "/dashboard")
    client.post("/logout", data={"csrf_token": logout_token})

    _login(client, "staff@university.ac.uk", "StaffPass#2026!")
    staff_token = _get_csrf(client, f"/cases/{case.id}")
    secret_staff_note = "INTERNAL ONLY: Escalate to Disability Advisory Team."
    client.post(
        f"/cases/{case.id}",
        data={
            "csrf_token": staff_token,
            "status": "In Progress",
            "public_reply": "We have received your request and are reviewing it.",
            "internal_note": secret_staff_note,
        },
        follow_redirects=True,
    )
    logout_token = _get_csrf(client, "/dashboard")
    client.post("/logout", data={"csrf_token": logout_token})

    _login(client, "student@university.ac.uk", "StudentPass#2026!")
    student_view = client.get(f"/cases/{case.id}")
    assert student_view.status_code == 200
    assert b"We have received your request" in student_view.data
    assert secret_staff_note.encode("utf-8") not in student_view.data


def test_rbac_admin_delete_and_audit_logging(client):
    """STRIDE T-03 & T-06: Student gets 403 on admin routes; Admin can delete cases with audit trail."""
    _login(client, "student@university.ac.uk", "StudentPass#2026!")
    assert client.get("/admin/users").status_code == 403

    token = _get_csrf(client, "/cases/new")
    create_resp = client.post(
        "/cases/new",
        data={
            "csrf_token": token,
            "category": "Financial",
            "priority": "Medium",
            "subject": "Hardship Fund Escalation",
            "description": "Student hardship fund review requested.",
        },
        follow_redirects=True,
    )
    case = SupportCase.query.filter_by(subject="Hardship Fund Escalation").first()
    assert case is not None, f"Case not created. Page HTML: {create_resp.data.decode('utf-8')[:400]}"
    logout_token = _get_csrf(client, "/dashboard")
    client.post("/logout", data={"csrf_token": logout_token})

    _login(client, "admin@university.ac.uk", "AdminPass#2026!")
    del_token = _get_csrf(client, f"/cases/{case.id}")
    client.post(f"/cases/{case.id}/delete", data={"csrf_token": del_token}, follow_redirects=True)
    assert SupportCase.query.filter_by(id=case.id).first() is None
    assert AuditLog.query.filter_by(event_type="CASE_DELETED").first() is not None
