import uuid
from flask import Blueprint, abort, flash, redirect, render_template, session, url_for
from app.audit import log_event
from app.forms import AdminAssignForm, CreateCaseForm, StaffUpdateForm, StudentReplyForm
from app.models import CaseMessage, InternalStaffNote, SupportCase, User, db
from app.security import login_required, role_required

cases_bp = Blueprint("cases", __name__)


def _can_access_case(case: SupportCase) -> bool:
    """Enforce object-level authorization / IDOR protection (STRIDE T-04)."""
    role = session.get("user_role")
    uid = session.get("user_id")
    if role == "admin":
        return True
    if role == "student":
        return case.student_id == uid and not case.is_archived
    if role == "staff":
        return case.assigned_staff_id == uid or case.assigned_staff_id is None
    return False


@cases_bp.route("/dashboard")
@login_required
def dashboard():
    role = session.get("user_role")
    uid = session.get("user_id")

    if role == "student":
        cases = (
            SupportCase.query.filter_by(student_id=uid, is_archived=False)
            .order_by(SupportCase.created_at.desc())
            .all()
        )
    elif role == "staff":
        cases = (
            SupportCase.query.filter(
                SupportCase.is_archived.is_(False),
                (SupportCase.assigned_staff_id == uid) | (SupportCase.assigned_staff_id.is_(None)),
            )
            .order_by(SupportCase.created_at.desc())
            .all()
        )
    else:
        cases = SupportCase.query.order_by(SupportCase.created_at.desc()).all()

    return render_template("dashboard.html", cases=cases)


@cases_bp.route("/cases/new", methods=["GET", "POST"])
@role_required("student")
def create_case():
    form = CreateCaseForm()
    if form.validate_on_submit():
        ref_code = f"CASE-{uuid.uuid4().hex[:6].upper()}"
        new_case = SupportCase(
            reference_code=ref_code,
            student_id=session["user_id"],
            category=form.category.data,
            priority=form.priority.data,
            subject=form.subject.data.strip(),
            status="Open",
        )
        new_case.description = form.description.data.strip()
        db.session.add(new_case)
        db.session.commit()

        log_event("CASE_CREATED", f"case:{ref_code}", f"Category={new_case.category}, Priority={new_case.priority}")
        flash(f"Support case {ref_code} submitted securely.", "success")
        return redirect(url_for("cases.view_case", case_id=new_case.id))

    return render_template("create_case.html", form=form)


@cases_bp.route("/cases/<int:case_id>", methods=["GET", "POST"])
@login_required
def view_case(case_id: int):
    case = db.session.get(SupportCase, case_id)
    if not case:
        abort(404)
    if not _can_access_case(case):
        log_event("UNAUTHORIZED_CASE_ACCESS", f"case:{case.id}", "Blocked IDOR attempt")
        abort(403)

    role = session.get("user_role")
    reply_form = StudentReplyForm()
    staff_form = StaffUpdateForm(status=case.status)
    assign_form = AdminAssignForm()

    if role == "admin":
        staff_members = User.query.filter_by(role="staff", is_active=True).all()
        assign_form.staff_id.choices = [(s.id, f"{s.full_name} ({s.email})") for s in staff_members]

    # Student follow-up reply
    if role == "student" and reply_form.validate_on_submit():
        if case.status == "Resolved":
            flash("Resolved cases cannot receive new messages.", "warning")
            return redirect(url_for("cases.view_case", case_id=case.id))

        msg = CaseMessage(case_id=case.id, sender_id=session["user_id"])
        msg.body = reply_form.message.data.strip()
        if case.status == "Awaiting Student":
            case.status = "In Progress"
        db.session.add(msg)
        db.session.commit()

        log_event("STUDENT_REPLIED", f"case:{case.reference_code}", "Student posted follow-up message")
        flash("Your reply has been added.", "success")
        return redirect(url_for("cases.view_case", case_id=case.id))

    # Staff / Admin case update & confidential internal notes
    if role in ("staff", "admin") and staff_form.validate_on_submit():
        old_status = case.status
        case.status = staff_form.status.data
        if case.assigned_staff_id is None and role == "staff":
            case.assigned_staff_id = session["user_id"]

        if staff_form.public_reply.data and staff_form.public_reply.data.strip():
            msg = CaseMessage(case_id=case.id, sender_id=session["user_id"])
            msg.body = staff_form.public_reply.data.strip()
            db.session.add(msg)

        if staff_form.internal_note.data and staff_form.internal_note.data.strip():
            note = InternalStaffNote(case_id=case.id, author_id=session["user_id"])
            note.note = staff_form.internal_note.data.strip()
            db.session.add(note)
            log_event("INTERNAL_NOTE_ADDED", f"case:{case.reference_code}", "Confidential staff note recorded")

        db.session.commit()
        if old_status != case.status:
            log_event("CASE_STATUS_UPDATED", f"case:{case.reference_code}", f"{old_status} -> {case.status}")
        flash("Case updated securely.", "success")
        return redirect(url_for("cases.view_case", case_id=case.id))

    # Strictly withhold internal staff notes from students (STRIDE T-04)
    visible_staff_notes = case.staff_notes if role in ("staff", "admin") else []

    return render_template(
        "case_detail.html",
        case=case,
        reply_form=reply_form,
        staff_form=staff_form,
        assign_form=assign_form,
        staff_notes=visible_staff_notes,
    )
