from flask_wtf import FlaskForm
from wtforms import PasswordField, SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Email, EqualTo, Length, ValidationError
from app.security import validate_password_strength


class RegisterForm(FlaskForm):
    full_name = StringField(
        "Full Name",
        validators=[DataRequired(), Length(min=2, max=120)],
    )
    email = StringField(
        "University Email",
        validators=[DataRequired(), Email(), Length(max=150)],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired()],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[DataRequired(), EqualTo("password", message="Passwords must match.")],
    )
    submit = SubmitField("Create Student Account")

    def validate_password(self, field):
        valid, message = validate_password_strength(field.data)
        if not valid:
            raise ValidationError(message)


class LoginForm(FlaskForm):
    email = StringField("University Email", validators=[DataRequired(), Email()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Sign In")


class CreateCaseForm(FlaskForm):
    category = SelectField(
        "Category",
        choices=[
            ("Academic", "Academic Support"),
            ("Wellbeing", "Student Wellbeing & Counselling"),
            ("Financial", "Financial Aid & Hardship"),
            ("Technical", "IT & Technical Support"),
        ],
        validators=[DataRequired()],
    )
    priority = SelectField(
        "Priority",
        choices=[("Low", "Low"), ("Medium", "Medium"), ("High", "High")],
        validators=[DataRequired()],
    )
    subject = StringField(
        "Subject",
        validators=[DataRequired(), Length(min=5, max=200)],
    )
    description = TextAreaField(
        "Support Request Description",
        validators=[DataRequired(), Length(min=10, max=2000)],
    )
    submit = SubmitField("Submit Support Case")


class StudentReplyForm(FlaskForm):
    message = TextAreaField(
        "Follow-Up Message",
        validators=[DataRequired(), Length(min=2, max=2000)],
    )
    submit = SubmitField("Send Reply")


class StaffUpdateForm(FlaskForm):
    status = SelectField(
        "Case Status",
        choices=[
            ("Open", "Open"),
            ("In Progress", "In Progress"),
            ("Awaiting Student", "Awaiting Student"),
            ("Resolved", "Resolved"),
        ],
        validators=[DataRequired()],
    )
    public_reply = TextAreaField(
        "Student-Visible Reply (Optional)",
        validators=[Length(max=2000)],
    )
    internal_note = TextAreaField(
        "Confidential Internal Staff Note (Hidden from Student)",
        validators=[Length(max=2000)],
    )
    submit = SubmitField("Save Case Update")


class AdminAssignForm(FlaskForm):
    staff_id = SelectField("Assign Support Staff", coerce=int, validators=[DataRequired()])
    submit = SubmitField("Assign Case")


class AdminUserRoleForm(FlaskForm):
    role = SelectField(
        "Role",
        choices=[("student", "Student"), ("staff", "Support Staff"), ("admin", "Administrator")],
        validators=[DataRequired()],
    )
    submit = SubmitField("Update Role")
