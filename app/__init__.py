import importlib.util
import os
from flask import Flask, render_template
from flask_wtf.csrf import CSRFProtect
from config import Config
from app.models import User, db

csrf = CSRFProtect()


def _find_template_dir() -> str:
    """Locate the templates directory inside app/ even if folder name has trailing spaces."""
    app_dir = os.path.dirname(os.path.abspath(__file__))
    for root, _dirs, files in os.walk(app_dir):
        if "create_case.html" in files and "case_detail.html" in files:
            return root
    return os.path.join(app_dir, "templates")


def _load_blueprint(filename: str, attr_name: str):
    """Locate and load a route file anywhere inside app/ regardless of folder spacing."""
    app_dir = os.path.dirname(os.path.abspath(__file__))
    for root, _dirs, files in os.walk(app_dir):
        if filename in files:
            full_path = os.path.join(root, filename)
            spec = importlib.util.spec_from_file_location(attr_name, full_path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return getattr(module, attr_name)
    raise FileNotFoundError(f"Could not find {filename} inside {app_dir}")


def create_app(config_class=Config) -> Flask:
    """Application factory with hardened security headers and RBAC blueprints."""
    app = Flask(__name__, template_folder=_find_template_dir())
    app.config.from_object(config_class)

    os.makedirs(app.instance_path, exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)

    @app.after_request
    def apply_security_headers(response):
        """Mitigate clickjacking, MIME sniffing, and XSS (STRIDE T-01, T-04)."""
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "frame-ancestors 'none';"
        )
        return response

    app.register_blueprint(_load_blueprint("auth.py", "auth_bp"))
    app.register_blueprint(_load_blueprint("cases.py", "cases_bp"))
    app.register_blueprint(_load_blueprint("admin.py", "admin_bp"))

    @app.errorhandler(403)
    def forbidden_error(_error):
        return render_template("error.html", code=403, message="Access Denied: Insufficient permissions."), 403

    @app.errorhandler(404)
    def not_found_error(_error):
        return render_template("error.html", code=404, message="Resource Not Found."), 404

    with app.app_context():
        db.create_all()
        _seed_default_accounts()

    return app


def _seed_default_accounts() -> None:
    """Create initial demo staff/admin accounts if database is empty."""
    if User.query.first() is not None:
        return

    admin = User(full_name="System Administrator", email="admin@university.ac.uk", role="admin")
    admin.set_password("AdminPass#2026!")

    staff = User(full_name="Dr. Sarah Jenkins", email="staff@university.ac.uk", role="staff")
    staff.set_password("StaffPass#2026!")

    student = User(
        student_number="LTU2026001",
        full_name="Qudus Usman",
        course="MSc Computer Science",
        email="student@university.ac.uk",
        role="student",
    )
    student.set_password("StudentPass#2026!")

    db.session.add_all([admin, staff, student])
    db.session.commit()
