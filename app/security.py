import re
from functools import wraps
from flask import abort, current_app, redirect, request, session, url_for
from cryptography.fernet import Fernet, InvalidToken


def get_fernet() -> Fernet:
    """Return a Fernet cipher instance using the configured application key."""
    key = current_app.config["FERNET_KEY"]
    if isinstance(key, str):
        key = key.encode("utf-8")
    return Fernet(key)


def encrypt_text(plain_text: str) -> str:
    """Encrypt sensitive text fields before database storage (STRIDE T-04)."""
    if not plain_text:
        return ""
    token = get_fernet().encrypt(plain_text.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_text(cipher_text: str) -> str:
    """Decrypt stored ciphertext for authorized viewers."""
    if not cipher_text:
        return ""
    try:
        plain = get_fernet().decrypt(cipher_text.encode("utf-8"))
        return plain.decode("utf-8")
    except InvalidToken:
        return "[Encrypted content unavailable]"


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforce password complexity rules (NFR-01, STRIDE T-01)."""
    if len(password) < 10:
        return False, "Password must be at least 10 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    return True, "OK"


def login_required(view_func):
    """Ensure a valid authenticated session exists before accessing a route."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login", next=request.path))
        return view_func(*args, **kwargs)
    return wrapped


def role_required(*allowed_roles):
    """Enforce strict Role-Based Access Control (RBAC) across endpoints (STRIDE T-06)."""
    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("auth.login", next=request.path))
            user_role = session.get("user_role")
            if user_role not in allowed_roles:
                abort(403)
            return view_func(*args, **kwargs)
        return wrapped
    return decorator
