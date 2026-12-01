from flask import Blueprint, abort, flash, redirect, render_template, session, url_for
from app.audit import log_event
from app.forms import AdminAssignForm, AdminUserRoleForm
from app.models import AuditLog, SupportCase, User, db
from app.security import role_required

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/users", methods=["GET"])
@role_required("admin")
def manage_users():
    users = User.query.order_by(User.created_at.asc()).all()
    role_form = AdminUserRoleForm()
    return render_template("admin_users.html", users=users, role_form=role_form)


@admin_bp.route("/users/<int:user_id>/role", methods=["POST"])
@role_required("admin")
def update_user_role(user_id: int):
    target_user = db.session.get(User, user_id)
    if not target_user:
        abort(404)

    form = AdminUserRoleForm()
    if form.validate_on_submit():
        if target_user.id == session.get("user_id") and form.role.data != "admin":
            flash("Administrators cannot remove their own admin role.", "warning")
            return redirect(url_for("admin.manage_users"))

        old_role = target_user.role
        target_user.role = form.role.data
        db.session.commit()
        log_event("USER_ROLE_UPDATED", f"user:{target_user.id}", f"{old_role} -> {target_user.role}")
        flash(f"Updated {target_user.full_name}'s role to {target_user.role}.", "success")

    return redirect(url_for("admin.manage_users"))


@admin_bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@role_required("admin")
def toggle_user_active(user_id: int):
    target_user = db.session.get(User, user_id)
    if not target_user:
        abort(404)
    if target_user.id == session.get("user_id"):
        flash("You cannot deactivate your own active admin account.", "warning")
        return redirect(url_for("admin.manage_users"))

    target_user.is_active = not target_user.is_active
    target_user.failed_attempts = 0
    db.session.commit()
    state = "activated" if target_user.is_active else "deactivated"
    log_event("USER_STATUS_CHANGED", f"user:{target_user.id}", f"Account {state}")
    flash(f"User account {state}.", "info")
    return redirect(url_for("admin.manage_users"))


@admin_bp.route("/cases/<int:case_id>/assign", methods=["POST"])
@role_required("admin")
def assign_case(case_id: int):
    case = db.session.get(SupportCase, case_id)
    if not case:
        abort(404)

    form = AdminAssignForm()
    staff_members = User.query.filter_by(role="staff", is_active=True).all()
    form.staff_id.choices = [(s.id, s.full_name) for s in staff_members]

    if form.validate_on_submit():
        staff_user = db.session.get(User, form.staff_id.data)
        if not staff_user or staff_user.role != "staff":
            abort(400)
        case.assigned_staff_id = staff_user.id
        if case.status == "New":
            case.status = "In Progress"
        db.session.commit()
        log_event("CASE_ASSIGNED", f"case:{case.reference_code}", f"Assigned to staff:{staff_user.id}")
        flash(f"Case assigned to {staff_user.full_name}.", "success")

    return redirect(url_for("cases.view_case", case_id=case.id))


@admin_bp.route("/cases/<int:case_id>/archive", methods=["POST"])
@role_required("admin")
def archive_case(case_id: int):
    case = db.session.get(SupportCase, case_id)
    if not case:
        abort(404)

    case.is_archived = True
    db.session.commit()
    log_event("CASE_ARCHIVED", f"case:{case.reference_code}", "Case archived by administrator")
    flash(f"Case {case.reference_code} archived.", "info")
    return redirect(url_for("cases.dashboard"))


@admin_bp.route("/cases/<int:case_id>/delete", methods=["POST"])
@role_required("admin")
def delete_case(case_id: int):
    case = db.session.get(SupportCase, case_id)
    if not case:
        abort(404)

    ref = case.reference_code
    db.session.delete(case)
    db.session.commit()
    log_event("CASE_DELETED", f"case:{ref}", "Support case permanently deleted by administrator")
    flash(f"Case {ref} permanently deleted.", "warning")
    return redirect(url_for("cases.dashboard"))


@admin_bp.route("/audit-logs", methods=["GET"])
@role_required("admin")
def view_audit_logs():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(200).all()
    return render_template("audit_logs.html", logs=logs)
