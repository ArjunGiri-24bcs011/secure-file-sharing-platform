# Secure File Sharing Platform

A highly secure, end-to-end encrypted file sharing platform built with Flask and SQLite. This platform allows users to upload, manage, and share files with expiring links and optional password protection. 

## Security Architecture

Our security strategy operates on an integrated **AES-256 + RSA Cryptography Layer**.

### What are AES and RSA?
*   **AES-256 (Advanced Encryption Standard):** A symmetric encryption algorithm used by governments and militaries worldwide. Fast and highly secure, it uses the *same* key to encrypt and decrypt data. We use it to physically encrypt every uploaded file before it hits the disk.
*   **RSA (Rivest-Shamir-Adleman):** An asymmetric encryption algorithm that uses a pair of keys: a *Public Key* (to encrypt) and a *Private Key* (to decrypt). We use RSA to encrypt the dynamically-generated AES keys so that even if the database is compromised, the files remain impenetrable.

### End-to-End Encrypted File Sharing Flow
1.  **File Upload:** When a user uploads a file, a completely random 256-bit AES key is generated.
2.  **Symmetric Encryption:** The file is encrypted in-memory using AES-256 (GCM mode) with the random key. Only binary gibberish is written to the `/uploads` folder.
3.  **Asymmetric Wrapping:** The random AES key is then encrypted using the server's RSA Public Key. 
4.  **Secure Storage:** The RSA-encrypted AES key is stored in the SQLite database alongside file metadata. The original AES key is destroyed from memory.
5.  **Retrieval:** When an authorized user (or someone with a valid share link) requests the file, the server uses its RSA Private Key to decrypt the AES key, which is then used to decrypt the file stream on the fly and send it to the client.

### Added Security Protections
*   **Password Hashing:** User passwords and share-link passwords are securely hashed using `Werkzeug` (PBKDF2 HMAC SHA256). Passwords are never stored in plaintext.
*   **SQL Injection Prevention:** All database operations utilize `Flask-SQLAlchemy` ORM to completely eliminate SQL injection vulnerabilities.
*   **CSRF Protection:** Form submissions are protected by `Flask-WTF` CSRF tokens, preventing cross-site request forgery attacks.
*   **Access Control:** Strict `@login_required` enforcement on all operations and checks to ensure only the owner can delete or modify file settings.
*   **Expiring Links:** Share links are mathematically disabled after their requested expiration time (1 hr, 24 hr, 7 days) via UTC timestamp tracking.

---

## Installation Instructions

1. **Clone the repository** and navigate to the project root:
   ```bash
   cd secure-file-sharing-platform
   ```

2. **Create a virtual environment (optional but recommended):**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install the dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Initialize the database and run the app:**
   ```bash
   python app.py
   ```
   *Note: Upon first run, the SQLite `.db` file and RSA keys (`/keys`) will automatically generate.*

5. **Access the platform:**
   Open `http://localhost:5000` in your web browser.

---

## Sample Functionality Outputs

*   **Secure Uploads Directory:**
    `bc8c6ddb1c974c81ae619da0.enc` (Encrypted raw data)
*   **File Shared Link:**
    `http://localhost:5000/s/abzD98sLk...`
*   **File Deletion:** Completely removes `.enc` data from disk and wipes DB associations automatically.
