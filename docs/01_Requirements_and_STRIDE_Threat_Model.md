# COM7033 Secure Software Development – Assessment 1
## University Student Support Case Management System
### Stage 1: Requirements Specification, Data Classification, Trust Boundaries & STRIDE Threat Model

**Student Name:** Qudus Olalekan Usman  
**Module:** COM7033 – Secure Software Development  
**Submission Date:** 7 December 2026  

---

## 1. System Overview & Stakeholder Scope
The **Student Support Case Management System** is a Python + Flask web application backed by SQLite that enables university students to submit confidential support requests (academic, wellbeing, financial, technical) and track resolutions securely, while enforcing strict separation between student-visible replies and confidential staff records.

### 1.1 User Roles & Least-Privilege Access Matrix

| Role | Permitted Actions | Explicitly Forbidden Actions (Enforced via RBAC) |
| :--- | :--- | :--- |
| **Student** | Register/log in; create support cases; view own cases & status; post follow-up messages when case status is `Awaiting Student`. | View other students' cases (IDOR prevention); read `Internal Staff Notes`; change case status or assignee; access admin/staff dashboards or audit logs. |
| **Support Staff** | View assigned cases (and unassigned queue if permitted); update case status (`Open`, `In Progress`, `Awaiting Student`, `Resolved`); post student-visible replies; create confidential `Internal Staff Notes`. | View or edit cases assigned to other staff (unless escalated/admin-granted); manage user roles; delete audit logs; archive cases permanently. |
| **Administrator** | Manage user accounts and role assignments; assign/reassign cases to Support Staff; archive resolved cases; inspect immutable security audit logs. | Alter or delete historical audit log records; view raw plaintext passwords. |

---

## 2. Functional & Non-Functional Security Requirements

### 2.1 Functional Requirements (FR)
* **FR-01 (Authentication & Session Management):** Users authenticate using unique university credentials (`email` + strong password). Sessions expire after inactivity and invalidate on logout.
* **FR-02 (Student Case Submission):** Authenticated students submit structured support cases containing `Category`, `Subject`, `Priority`, and `Support Request Description`.
* **FR-03 (Case Lifecycle & Messaging):** Support Staff update case workflow states (`Open` → `In Progress` → `Awaiting Student` → `Resolved`) and post public responses. Students may post follow-up replies only on their own active cases.
* **FR-04 (Confidential Internal Staff Notes):** Support Staff and Administrators can record internal case notes (`Internal Staff Notes`) that are never rendered in student templates or returned in student endpoints.
* **FR-05 (Administrative Governance & Archiving):** Administrators assign cases to Support Staff, activate/deactivate user accounts, archive resolved cases, and inspect chronological audit logs.

### 2.2 Non-Functional Security Requirements (NFR)
* **NFR-01 (Password Security):** Passwords must be hashed using salted PBKDF2-SHA256 / Argon2/bcrypt (`werkzeug.security.generate_password_hash`) with minimum length >= 10 characters and complexity rules.
* **NFR-02 (Data Classification & Encryption at Rest):** High-sensitivity fields (`Support Request Description`, `Case Messages`, and `Internal Staff Notes`) must be encrypted at rest using symmetric authenticated encryption (`cryptography.fernet.Fernet` / AES-128-CBC + HMAC-SHA256) prior to database insertion.
* **NFR-03 (Injection & XSS Resistance):** All database queries must use SQLAlchemy ORM / parameterised SQL statements. All user-supplied text must be validated server-side and auto-escaped via Jinja2 (`bleach` sanitisation on rich text inputs).
* **NFR-04 (CSRF & Cookie Hardening):** All state-changing `POST` forms must validate a cryptographic CSRF token (`Flask-WTF`). Session cookies must enforce `HttpOnly=True`, `SameSite='Lax'`, and `Secure=True` (in production HTTPS).
* **NFR-05 (Immutable Accountability):** Security-relevant events (login success/failure, case creation, status changes, staff note additions, role updates, unauthorized access attempts) must be written to an append-only `audit_logs` table with timestamp, user ID, role, action, target ID, and source IP.

---

## 3. Data Sensitivity & Privacy Classification (UK GDPR Alignment)

| Data Asset | Sensitivity Level | Privacy / Regulatory Impact | Storage & Handling Control |
| :--- | :--- | :--- | :--- |
| User Passwords | **Critical (Secret)** | Credential compromise / account takeover | One-way salted cryptographic hash; never logged or displayed. |
| `Support Request Description` & Replies | **High (Special Category / Personal)** | May contain health, financial, or disability disclosures (UK GDPR Art. 9) | Fernet symmetric encryption at rest; strict owner/assignee RBAC. |
| `Internal Staff Notes` | **High (Confidential Institutional)** | Staff assessments, safeguarding notes, escalation rationale | Fernet encryption at rest; hard-blocked from Student role at query & template layers. |
| Student Name, Email, Student ID | **Moderate (PII)** | Personal identification under UK GDPR | Access-controlled database; masked in error messages. |
| Audit Logs (`audit_logs`) | **High (Integrity-Critical)** | Forensic accountability and non-repudiation | Append-only table; no `UPDATE`/`DELETE` routes exposed in application. |

---

## 4. System Architecture & Trust Boundaries

```text
+-----------------------------------------------------------------------------------+

| UNTRUSTED ZONE: External Student / Staff / Admin Browser (Public / Campus Net)    |
+-----------------------------------------------------------------------------------+
                                         |
                     [ TRUST BOUNDARY 1: HTTPS / TLS + CSRF Token ]
                                         v
+-----------------------------------------------------------------------------------+

| APPLICATION PRESENTATION & CONTROLLER LAYER (Flask Blueprints + Jinja2)           |
|  - Input Validation (WTForms) & Output Auto-Escaping (XSS Mitigation)             |
|  - Session Validation & @role_required RBAC Decorators                            |
+-----------------------------------------------------------------------------------+
                                         |
                [ TRUST BOUNDARY 2: RBAC Policy + Fernet Crypto Layer ]
                                         v
+-----------------------------------------------------------------------------------+

| DATA & SECURITY SERVICES LAYER (SQLAlchemy ORM + Cryptography + Audit Logger)     |
|  - Parameterised Queries (SQLi Mitigation)                                        |
|  - Application-Level Field Encryption (Fernet Key loaded from Environment)        |
|  - Append-Only Audit Trail Recorder                                               |
+-----------------------------------------------------------------------------------+
                                         |
                  [ TRUST BOUNDARY 3: OS File Permissions / DB Connection ]
                                         v
+-----------------------------------------------------------------------------------+

| PERSISTENCE LAYER: SQLite Database (instance/support_cases.db)                    |
+-----------------------------------------------------------------------------------+
```

### Trust Boundary Summary
1. **Trust Boundary 1 (Browser ↔ Flask Edge):** Untrusted HTTP requests cross into the Flask server. Mitigated via TLS, `Flask-WTF` CSRF tokens, strict form length/type validation, and security response headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`).
2. **Trust Boundary 2 (Controller ↔ Service/Crypto Layer):** Authenticated requests are checked against object-level ownership (`case.student_id == current_user.id` or `case.staff_id == current_user.id`) before decrypting sensitive fields.
3. **Trust Boundary 3 (Application ↔ SQLite Storage):** Only parameterised ORM bindings touch SQLite, and sensitive text columns hold ciphertext (`gAAAAA...`) rather than readable plaintext.

---

## 5. STRIDE Threat Model & Traceability Matrix

| Threat ID | STRIDE Category | Target Component & Trust Boundary | Threat Scenario | Risk Rating (Likelihood × Impact) | Implemented Mitigation | Verification Test ID |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **T-01** | **Spoofing** | Auth Login & Session Cookie (TB-1) | Attacker brute-forces credentials or hijacks session cookie via XSS to impersonate Staff/Admin. | **High** | Salted password hashing (`Werkzeug`), account lockout/rate-limit counter after 5 failed attempts, `HttpOnly` + `SameSite=Lax` cookies, session regeneration on login. | `test_auth_security.py` |
| **T-02** | **Tampering** | Case Forms & SQLite Queries (TB-1, TB-3) | Attacker injects SQL payloads (`' OR 1=1--`) in search/login fields or submits forged cross-site requests (CSRF) to alter case status. | **High** | SQLAlchemy parameterised queries everywhere; mandatory `Flask-WTF` CSRF tokens on all `POST` endpoints; server-side enum validation for status/priority. | `test_input_csrf_sqli.py` |
| **T-03** | **Repudiation** | Case Updates, Role Changes & Notes (TB-2) | Staff member or Admin denies changing a case status, reassigning a sensitive wellbeing case, or viewing records. | **Medium** | Immutable `audit_logs` table recording `timestamp`, `actor_id`, `actor_role`, `event_type`, `target_resource`, and `ip_address` on every state change. | `test_audit_logging.py` |
