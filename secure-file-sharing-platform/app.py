import os
import uuid
from datetime import datetime, timedelta, timezone
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import Flask, render_template, redirect, url_for, flash, request, send_file, abort
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
import io

from models import db, User, File
from forms import RegistrationForm, LoginForm, UploadFileForm, GenerateShareLinkForm, SharePasswordForm
from utils import allowed_file, generate_share_token, is_link_expired
from encryption import (
    load_or_generate_rsa_keys, generate_aes_key,
    encrypt_file, decrypt_file, encrypt_aes_key, decrypt_aes_key
)

app = Flask(__name__)
app.config['SECRET_KEY'] = 'A_VERY_SECURE_RANDOM_KEY_DEV'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///secure_files.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(app.root_path, 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024 # 10 MB limit

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db.init_app(app)

login_manager = LoginManager()
login_manager.login_view = 'login'
login_manager.init_app(app)

PRIVATE_KEY, PUBLIC_KEY = load_or_generate_rsa_keys(
    private_key_path=os.path.join(app.root_path, 'keys', 'private.pem'),
    public_key_path=os.path.join(app.root_path, 'keys', 'public.pem')
)

with app.app_context():
    db.create_all()

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        if User.query.filter_by(email=form.email.data).first():
            flash('Email already registered.', 'danger')
            return redirect(url_for('register'))
        
        hashed_password = generate_password_hash(form.password.data)
        new_user = User(username=form.username.data, email=form.email.data, password_hash=hashed_password)
        db.session.add(new_user)
        db.session.commit()
        flash('Account created successfully! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and check_password_hash(user.password_hash, form.password.data):
            login_user(user)
            flash('Logged in successfully.', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Login unsuccessful. Please check email and password.', 'danger')
    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('home'))

@app.route('/dashboard')
@login_required
def dashboard():
    files = File.query.filter_by(owner_id=current_user.id).order_by(File.upload_time.desc()).all()
    return render_template('dashboard.html', files=files)

@app.route('/profile')
@login_required
def profile():
    return render_template('profile.html', user=current_user)

@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():
    form = UploadFileForm()
    if form.validate_on_submit():
        f = form.file.data
        if f and allowed_file(f.filename):
            file_data = f.read()
            original_filename = secure_filename(f.filename)
            file_size = len(file_data)
            
            aes_key = generate_aes_key()
            encrypted_data = encrypt_file(file_data, aes_key)
            encrypted_aes_key = encrypt_aes_key(aes_key, PUBLIC_KEY)
            
            encrypted_filename = f"{uuid.uuid4().hex}.enc"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], encrypted_filename)
            
            with open(filepath, 'wb') as ef:
                ef.write(encrypted_data)
                
            new_file = File(
                original_filename=original_filename,
                encrypted_filename=encrypted_filename,
                encrypted_aes_key=encrypted_aes_key,
                file_size=file_size,
                owner_id=current_user.id
            )
            db.session.add(new_file)
            db.session.commit()
            
            flash('File successfully uploaded and encrypted.', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid file type.', 'danger')
    return render_template('upload.html', form=form)

@app.route('/file/<int:file_id>', methods=['GET'])
@login_required
def details(file_id):
    file_obj = File.query.get_or_404(file_id)
    if file_obj.owner_id != current_user.id:
        abort(403)
    return render_template('details.html', file=file_obj)

@app.route('/share/<int:file_id>', methods=['GET', 'POST'])
@login_required
def share(file_id):
    file_obj = File.query.get_or_404(file_id)
    if file_obj.owner_id != current_user.id:
        abort(403)
        
    form = GenerateShareLinkForm()
    if form.validate_on_submit():
        hours = int(form.expiration.data)
        expiry_time = datetime.now(timezone.utc) + timedelta(hours=hours)
        token = generate_share_token()
        
        file_obj.share_token = token
        file_obj.expiry_time = expiry_time
        
        if form.use_password.data and form.password.data:
            file_obj.password_protected = True
            file_obj.link_password_hash = generate_password_hash(form.password.data)
        else:
            file_obj.password_protected = False
            file_obj.link_password_hash = None
            
        db.session.commit()
        flash('Share link generated successfully.', 'success')
        return redirect(url_for('details', file_id=file_obj.id))
        
    return render_template('shared_form.html', form=form, file=file_obj)

@app.route('/s/<token>', methods=['GET', 'POST'])
def shared_download(token):
    file_obj = File.query.filter_by(share_token=token).first_or_404()
    
    if is_link_expired(file_obj.expiry_time):
        flash('This share link has expired.', 'danger')
        return render_template('shared_error.html', message="Link Expired")
        
    form = SharePasswordForm()
    
    if file_obj.password_protected:
        if request.method == 'GET':
            return render_template('shared.html', file=file_obj, form=form, required_password=True)
            
        if form.validate_on_submit():
            if not check_password_hash(file_obj.link_password_hash, form.password.data):
                flash('Incorrect password.', 'danger')
                return render_template('shared.html', file=file_obj, form=form, required_password=True)
        else:
            return render_template('shared.html', file=file_obj, form=form, required_password=True)

    filepath = os.path.join(app.config['UPLOAD_FOLDER'], file_obj.encrypted_filename)
    if not os.path.exists(filepath):
        abort(404)
        
    with open(filepath, 'rb') as f:
        encrypted_data = f.read()
        
    aes_key = decrypt_aes_key(file_obj.encrypted_aes_key, PRIVATE_KEY)
    file_data = decrypt_file(encrypted_data, aes_key)
    
    return send_file(
        io.BytesIO(file_data),
        download_name=file_obj.original_filename,
        as_attachment=True
    )

@app.route('/delete/<int:file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    file_obj = File.query.get_or_404(file_id)
    if file_obj.owner_id != current_user.id:
        abort(403)
        
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], file_obj.encrypted_filename)
    if os.path.exists(filepath):
        os.remove(filepath)
        
    db.session.delete(file_obj)
    db.session.commit()
    flash('File deleted successfully.', 'info')
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    app.run(debug=True, port=5000)
