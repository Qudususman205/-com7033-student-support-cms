# COM7033 Secure Software Development – Student Support Case Management System

**Student Name:** Qudus Olalekan Usman  
**Module:** COM7033 – Secure Software Development (Assessment 1)  
**Tech Stack:** Python 3, Flask, SQLite (SQLAlchemy ORM), Flask-WTF (CSRF), Cryptography (Fernet), Pytest  

---

## 1. Project Overview
A secure, role-based web application enabling university students to submit confidential support requests (`Academic`, `Financial`, `Wellbeing`, `Disability`, `Accommodation`, `Other`) and track progress (`New`, `In Progress`, `Awaiting Student`, `Closed`), while strictly isolating student-visible replies from confidential **Internal Staff Notes**.

## 2. Security Controls Implemented (STRIDE-Aligned)
* **Role-Based Access Control (RBAC) & IDOR Protection:** Strict separation across `Student`, `Support Staff`, and `Administrator` roles via `@role_required` decorators and object-level ownership checks (`STRIDE T-04, T-06`).
* **Field-Level Encryption at Rest:** Sensitive case descriptions, conversation replies, and confidential internal staff notes are encrypted using `cryptography.fernet` (`AES-128-CBC + HMAC-SHA256`) before SQLite storage (`STRIDE T-04`).
* **Authentication & Session Hardening:** Salted password hashing (`Werkzeug`), enforced password complexity (`>=10` characters, uppercase, lowercase, digit, symbol), 5-attempt account lockout, session regeneration on login, and `HttpOnly` / `SameSite=Lax` cookies (`STRIDE T-01`).
* **CSRF, SQL Injection & XSS Defences:** Mandatory `Flask-WTF` CSRF tokens on all `POST` endpoints, parameterised SQLAlchemy ORM queries, Jinja2 auto-escaping, and strict `Content-Security-Policy` / `X-Frame-Options: DENY` headers (`STRIDE T-02`).
* **Immutable Security Audit Trail:** Append-only `audit_logs` table capturing logins, failed attempts, case creations, status transitions, internal staff notes, role updates, case deletions, and blocked unauthorized access (`STRIDE T-03`).

## 3. SSDLC Documentation
* [`docs/01_Requirements_and_STRIDE_Threat_Model.md`](docs/01_Requirements_and_STRIDE_Threat_Model.md) – Business & security requirements, UK GDPR data classification, trust boundaries, and STRIDE threat matrix.
* [`docs/02_Testing_Deployment_and_Evaluation.md`](docs/02_Testing_Deployment_and_Evaluation.md) – Project plan, test verification report, deployment & hardening guide, critical evaluation, and Generative AI appendix.

## 4. Local Setup & Running Tests
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -v
python3 run.py
```

### Seeded Demo Accounts
* **Admin:** `admin@university.ac.uk` / `AdminPass#2026!`
* **Staff:** `staff@university.ac.uk` / `StaffPass#2026!`
* **Student:** `student@university.ac.uk` / `StudentPass#2026!`

## 5. Generative AI Acknowledgement
I used generative AI to: suggest ways to break the assessment into smaller tasks, draft boilerplate Flask/pytest code structures, and debug GitHub repository organisation. All architectural decisions, security controls, testing verification, and final submitted work were reviewed, completed, and validated by myself.

**Reference:** Google. (2026). *Gemini* [Large language model]. https://google.com
