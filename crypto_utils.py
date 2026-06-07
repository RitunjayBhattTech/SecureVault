import os
import math
import secrets
import string
import hashlib
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from master password using Argon2id."""
    # Derive exactly 32 bytes using robust security parameters
    return hash_secret_raw(
        secret=master_password.encode('utf-8'),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        type=Type.ID
    )

def generate_salt(length: int = 16) -> bytes:
    """Generate a cryptographically secure random salt."""
    return os.urandom(length)

def encrypt_data(data: str, key: bytes) -> bytes:
    """Encrypt plaintext using AES-256-GCM with a 12-byte random nonce."""
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, data.encode('utf-8'), None)
    return nonce + ciphertext

def decrypt_data(encrypted_data: bytes, key: bytes) -> str:
    """Decrypt ciphertext using AES-256-GCM."""
    aesgcm = AESGCM(key)
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]
    return aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')

def sha1_hash(text: str) -> str:
    """Generate SHA-1 hash (uppercase) of the provided text."""
    return hashlib.sha1(text.encode('utf-8')).hexdigest().upper()

def calculate_entropy(password: str) -> float:
    """Calculate password entropy in bits."""
    if not password:
        return 0.0
    
    pool = 0
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    # Count special characters (not alphanumeric)
    has_special = any(not c.isalnum() for c in password)
    
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_special:
        pool += 32  # Standard printable symbols pool
        
    if pool == 0:
        pool = 1  # Avoid log2(0)
        
    entropy = len(password) * math.log2(pool)
    return round(entropy, 2)

def analyze_strength(password: str) -> tuple[str, str, str]:
    """Analyze password strength and return (strength_level, color_name, suggestions)."""
    entropy = calculate_entropy(password)
    length = len(password)
    
    tips = []
    if length < 8:
        tips.append("Password is too short (min 8 characters)")
    if not any(c.isupper() for c in password):
        tips.append("Add uppercase letters")
    if not any(c.islower() for c in password):
        tips.append("Add lowercase letters")
    if not any(c.isdigit() for c in password):
        tips.append("Add numbers")
    if not any(not c.isalnum() for c in password):
        tips.append("Add special characters (e.g., @, #, $)")
        
    suggestions = " / ".join(tips)
    
    if entropy < 30:
        return "Very Weak", "red", suggestions or "Extremely simple."
    elif entropy < 50:
        return "Weak", "red", suggestions or "Consider increasing length."
    elif entropy < 80:
        return "Medium", "yellow", suggestions or "Decent, but can be improved."
    elif entropy < 100:
        return "Strong", "green", suggestions or "Great job! Strong password."
    else:
        return "Excellent", "bright_green", "Outstanding security!"

def generate_random_password(
    length: int = 16,
    include_upper: bool = True,
    include_digits: bool = True,
    include_special: bool = True
) -> str:
    """Generate a cryptographically secure random password."""
    if length < 4:
        length = 4  # Ensure minimum length to fit all types if requested
        
    # Start with mandatory character set elements
    chars = string.ascii_lowercase
    mandatory = [secrets.choice(string.ascii_lowercase)]
    
    if include_upper:
        chars += string.ascii_uppercase
        mandatory.append(secrets.choice(string.ascii_uppercase))
    if include_digits:
        chars += string.digits
        mandatory.append(secrets.choice(string.digits))
    if include_special:
        special_pool = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        chars += special_pool
        mandatory.append(secrets.choice(special_pool))
        
    remaining = length - len(mandatory)
    password_chars = mandatory + [secrets.choice(chars) for _ in range(remaining)]
    
    # Shuffle cryptographically
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)