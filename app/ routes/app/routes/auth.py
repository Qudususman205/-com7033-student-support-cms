from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from app.audit import log_event
from app.forms import LoginForm, RegisterForm
from app.models import User, db

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("cases.dashboard"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        normalized_email = form.email.data.strip().lower()
        normalized_sid = form.student_number.data.strip().upper()
        if User.query.filter_by(email=normalized_email).first():
            flash("An account with that email already exists.", "danger")
            return render_template("register.html", form=form)
        if User.query.filter_by(student_number=normalized_sid).first():
            flash("An account with that Student ID already exists.", "danger")
            return render_template("register.html", form=form)

        new_user = User(
            student_number=normalized_sid,
            full_name=form.full_name.data.strip(),
            course=form.course.data.strip(),
            email=normalized_email,
            role="student",
        )
        new_user.set_password(form.password.data)
        db.session.add(new_user)
        db.session.commit()

        log_event(
            event_type="USER_REGISTERED",
            target_resource=f"user:{new_user.id}",
            details=f"Registered student {normalized_sid} ({normalized_email})",
            actor_id=new_user.id,
            actor_role="student",
        )
        flash("Account created successfully. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        normalized_email = form.email.data.strip().lower()
        user = User.query.filter_by(email=normalized_email).first()

        if not user or not user.is_active:
            log_event("LOGIN_FAILED", f"email:{normalized_email}", "Unknown or deactivated account")
            flash("Invalid email or password.", "danger")
            return render_template("login.html", form=form)

        if user.failed_attempts >= 5:
            log_event("LOGIN_LOCKED", f"user:{user.id}", "Account locked after 5 failed attempts", user.id, user.role)
            flash("Account temporarily locked due to repeated failed login attempts.", "danger")
            return render_template("login.html", form=form)

        if not user.check_password(form.password.data):
            user.failed_attempts += 1
            db.session.commit()
            log_event("LOGIN_FAILED", f"user:{user.id}", f"Failed attempt #{user.failed_attempts}", user.id, user.role)
            flash("Invalid email or password.", "danger")
            return render_template("login.html", form=form)

        user.failed_attempts = 0
        db.session.commit()
        csrf_val = session.get("csrf_token")
        session.clear()
        if csrf_val:
            session["csrf_token"] = csrf_val
        session.permanent = True
        session["user_id"] = user.id
        session["user_role"] = user.role
        session["user_name"] = user.full_name

        log_event("LOGIN_SUCCESS", f"user:{user.id}", "User authenticated", user.id, user.role)
        next_page = request.args.get("next")
        if next_page and next_page.startswith("/") and not next_page.startswith("//"):
            return redirect(next_page)
        return redirect(url_for("cases.dashboard"))

    return render_template("login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
def logout():
    if "user_id" in session:
        log_event("LOGOUT", f"user:{session['user_id']}", "User signed out")
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))
