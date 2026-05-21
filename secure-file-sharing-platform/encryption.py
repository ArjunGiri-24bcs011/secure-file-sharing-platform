import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

def load_or_generate_rsa_keys(private_key_path='keys/private.pem', public_key_path='keys/public.pem'):
    if not os.path.exists('keys'):
        os.makedirs('keys')
        
    if os.path.exists(private_key_path) and os.path.exists(public_key_path):
        with open(private_key_path, "rb") as key_file:
            private_key = serialization.load_pem_private_key(
                key_file.read(),
                password=None,
                backend=default_backend()
            )
        with open(public_key_path, "rb") as key_file:
            public_key = serialization.load_pem_public_key(
                key_file.read(),
                backend=default_backend()
            )
        return private_key, public_key

    # Generate new pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()

    # Save them
    with open(private_key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    with open(public_key_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        
    return private_key, public_key

def generate_aes_key():
    """Generates a 256-bit (32 bytes) random AES key."""
    return os.urandom(32)

def encrypt_file(file_data: bytes, aes_key: bytes) -> bytes:
    """Encrypts file content using AES-256-GCM."""
    iv = os.urandom(12) # GCM standard IV size
    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(file_data) + encryptor.finalize()
    # Format: IV + Tag + Ciphertext
    return iv + encryptor.tag + ciphertext

def decrypt_file(encrypted_data: bytes, aes_key: bytes) -> bytes:
    """Decrypts file content using AES-256-GCM."""
    iv = encrypted_data[:12]
    tag = encrypted_data[12:28] # GCM tag is 16 bytes
    ciphertext = encrypted_data[28:]
    
    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()

def encrypt_aes_key(aes_key: bytes, public_key) -> bytes:
    """Encrypts the AES key using the server's RSA Public Key."""
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def decrypt_aes_key(encrypted_aes_key: bytes, private_key) -> bytes:
    """Decrypts the AES key using the server's RSA Private Key."""
    return private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
