from flask_wtf import FlaskForm
from wtforms import EmailField, PasswordField, StringField
from wtforms.validators import DataRequired, Email, InputRequired, Length, Regexp, ValidationError


def normalize(value):
    return value.strip().lower() if value else value


class LoginForm(FlaskForm):
    username = StringField("Username", [DataRequired(), Length(max=32)], filters=[normalize])
    password = PasswordField("Password", [InputRequired(), Length(max=128)])


class RegisterForm(FlaskForm):
    username = StringField("Username", [
        DataRequired(),
        Regexp(r"^[a-z0-9_]{3,32}$", message="Use 3–32 letters, digits or underscores."),
    ], filters=[normalize])
    email = EmailField("Email", [DataRequired(), Length(max=254), Email()], filters=[normalize])
    password = PasswordField("Password", [InputRequired(), Length(min=15, max=128)])

    def validate_password(self, field):
        checks = (str.islower, str.isupper, str.isdigit, lambda c: not c.isalnum() and not c.isspace())
        if not all(any(check(c) for c in field.data) for check in checks):
            raise ValidationError("Include uppercase, lowercase, a digit and a symbol.")
