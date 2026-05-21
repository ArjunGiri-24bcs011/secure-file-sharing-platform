from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired, FileAllowed
from wtforms import StringField, PasswordField, SubmitField, BooleanField, SelectField
from wtforms.validators import DataRequired, Length, Email, EqualTo

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=2, max=20)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Sign Up')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class UploadFileForm(FlaskForm):
    file = FileField('File', validators=[
        FileRequired(),
        FileAllowed(['pdf', 'txt', 'jpg', 'png', 'docx'], 'Only PDF, TXT, JPG, PNG, and DOCX files are allowed.')
    ])
    submit = SubmitField('Upload')

class GenerateShareLinkForm(FlaskForm):
    expiration = SelectField('Expiration Time', choices=[
        ('1', '1 Hour'),
        ('24', '24 Hours'),
        ('168', '7 Days')
    ])
    use_password = BooleanField('Require Password')
    password = PasswordField('Link Password (Optional)')
    submit = SubmitField('Generate Link')

class SharePasswordForm(FlaskForm):
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Access File')
