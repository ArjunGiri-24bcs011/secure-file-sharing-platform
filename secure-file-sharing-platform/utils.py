import os
import secrets
from datetime import datetime, timezone

ALLOWED_EXTENSIONS = {'pdf', 'txt', 'jpg', 'png', 'docx'}

def generate_share_token():
    """Generates a URL-safe secure random token."""
    return secrets.token_urlsafe(32)

def is_link_expired(expiry_time):
    """Checks if the given expiry time (datetime) has passed."""
    if not expiry_time:
        return False
    # Ensure both are timezone aware for comparison
    now = datetime.now(timezone.utc)
    # if expiry_time is naive, assume UTC
    if expiry_time.tzinfo is None:
        expiry_time = expiry_time.replace(tzinfo=timezone.utc)
    return now > expiry_time

def allowed_file(filename):
    """Validates if the file extension is allowed."""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS
