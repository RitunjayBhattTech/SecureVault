import os
import io
import csv
import time
import json
import secrets
import datetime
import urllib.request
import urllib.error
from typing import Optional, List
import pyotp

from fastapi import FastAPI, Request, Response, Depends, HTTPException, status, UploadFile, File, Form
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

import crypto_utils
import database

# Initialize database tables
database.init_db()

app = FastAPI(title="SecureVault Web API")

# Allow CORS for development if needed
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory session store: token -> {"key": bytes, "last_activity": float, "timeout": int}
sessions = {}

# Constants
DEFAULT_TIMEOUT_SEC = 300  # 5 minutes default

def clean_expired_sessions():
    """Prune expired sessions from the in-memory store."""
    now = time.time()
    expired = []
    for token, session in sessions.items():
        if now - session["last_activity"] > session["timeout"]:
            expired.append(token)
    for token in expired:
        del sessions[token]

def get_session_token(request: Request) -> Optional[str]:
    """Retrieve the session token from cookies or Authorization header."""
    # Check Cookie
    token = request.cookies.get("session_token")
    if token:
        return token
    # Check Authorization header
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        return auth_header[len("Bearer "):]
    return None

def get_active_session(request: Request) -> dict:
    """Dependency to validate session token, activity timeout, and retrieve session data."""
    clean_expired_sessions()
    
    token = get_session_token(request)
    if not token or token not in sessions:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session locked or unauthorized"
        )
        
    session = sessions[token]
    
    # Check inactivity timeout
    now = time.time()
    if now - session["last_activity"] > session["timeout"]:
        del sessions[token]
        database.log_activity("Session Timeout", "Vault locked automatically due to inactivity.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session timed out due to inactivity"
        )
        
    # Refresh last activity time
    session["last_activity"] = now
    return session

def get_custom_timeout() -> int:
    """Retrieve timeout configuration from database or return default."""
    stored_timeout = database.get_config_value("inactivity_timeout")
    if stored_timeout:
        try:
            return int(stored_timeout.decode('utf-8'))
        except ValueError:
            pass
    return DEFAULT_TIMEOUT_SEC

# --- Request/Response Models ---

class MasterPasswordRequest(BaseModel):
    password: str

class LoginRequest(BaseModel):
    password: str
    totp_code: Optional[str] = None

class CredentialPayload(BaseModel):
    service: str
    username: str
    password: str
    notes: Optional[str] = ""
    tags: Optional[List[str]] = []

class TwoFAEnableRequest(BaseModel):
    secret: str
    code: str

class TwoFADisableRequest(BaseModel):
    password: str

class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str

class TimeoutRequest(BaseModel):
    timeout_minutes: int

class PasswordGenerateRequest(BaseModel):
    length: int = 16
    uppercase: bool = True
    digits: bool = True
    special: bool = True

class PasswordBreachRequest(BaseModel):
    password: str

class PasswordAnalyzeRequest(BaseModel):
    password: str

# --- Endpoints ---

@app.get("/api/status")
def get_status(request: Request):
    """Retrieve vault initialization state and active login status."""
    master_salt = database.get_config_value("master_salt")
    initialized = master_salt is not None
    
    # Check if currently unlocked
    token = get_session_token(request)
    unlocked = False
    timeout_left = 0
    
    if token and token in sessions:
        session = sessions[token]
        elapsed = time.time() - session["last_activity"]
        if elapsed <= session["timeout"]:
            unlocked = True
            timeout_left = int(session["timeout"] - elapsed)
            # update last activity to keep status checks from resetting the timer
            # wait, we don't reset activity on background status checks so the page can lock naturally!
        else:
            # Session expired
            del sessions[token]
            
    return {
        "initialized": initialized,
        "unlocked": unlocked,
        "timeout_left": timeout_left if unlocked else 0,
        "total_timeout": get_custom_timeout()
    }

@app.post("/api/setup")
def setup_vault(payload: MasterPasswordRequest, response: Response):
    """Initialize master password, derive salt/key, create verification canary."""
    master_salt = database.get_config_value("master_salt")
    if master_salt:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vault is already initialized"
        )
        
    pwd = payload.password
    if not pwd:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Master password cannot be empty"
        )
        
    # Derivation & Canary setup
    salt = crypto_utils.generate_salt()
    key = crypto_utils.derive_key(pwd, salt)
    
    canary = "vault_verification"
    verification_blob = crypto_utils.encrypt_data(canary, key)
    
    database.set_config_value("master_salt", salt)
    database.set_config_value("verification_blob", verification_blob)
    
    # Create active session
    token = secrets.token_hex(32)
    timeout = get_custom_timeout()
    sessions[token] = {
        "key": key,
        "last_activity": time.time(),
        "timeout": timeout
    }
    
    database.log_activity("Vault Initialized", "Created new local database storage via Web Interface.")
    
    response.set_cookie(key="session_token", value=token, httponly=True, samesite="strict")
    return {"status": "success", "session_token": token}

@app.post("/api/login")
def login_vault(payload: LoginRequest, response: Response):
    """Authenticate master password and optional 2FA."""
    master_salt = database.get_config_value("master_salt")
    if not master_salt:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vault is not initialized"
        )
        
    pwd = payload.password
    key = crypto_utils.derive_key(pwd, master_salt)
    
    # Verify master password
    verification_blob = database.get_config_value("verification_blob")
    authenticated = False
    try:
        decrypted = crypto_utils.decrypt_data(verification_blob, key)
        if decrypted == "vault_verification":
            authenticated = True
    except Exception:
        pass
        
    if not authenticated:
        database.log_activity("Authentication Failed", "Incorrect master password entered via Web.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect master password"
        )
        
    # Verify TOTP 2FA if enabled
    is_2fa_enabled = database.get_config_value("2fa_enabled") == b"1"
    if is_2fa_enabled:
        if not payload.totp_code:
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"status": "2fa_required", "message": "Two-factor authentication code required"}
            )
            
        enc_secret = database.get_config_value("encrypted_2fa_secret")
        totp_secret = crypto_utils.decrypt_data(enc_secret, key)
        totp = pyotp.TOTP(totp_secret)
        
        if not totp.verify(payload.totp_code):
            database.log_activity("2FA Authentication Failed", "Correct master password, but incorrect 2FA code.")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid 2FA verification code"
            )
            
    # Establish Session
    token = secrets.token_hex(32)
    timeout = get_custom_timeout()
    sessions[token] = {
        "key": key,
        "last_activity": time.time(),
        "timeout": timeout
    }
    
    database.log_activity("Vault Opened", "Successfully logged into vault via Web Interface.")
    response.set_cookie(key="session_token", value=token, httponly=True, samesite="strict")
    return {"status": "success", "session_token": token}

@app.post("/api/logout")
def logout_vault(request: Request, response: Response):
    """Lock session and clear temporary key storage."""
    token = get_session_token(request)
    if token and token in sessions:
        del sessions[token]
        database.log_activity("Vault Closed", "User manually locked vault via Web.")
        
    response.delete_cookie("session_token")
    return {"status": "success"}

# --- Credentials Management ---

@app.get("/api/credentials")
def list_credentials(q: Optional[str] = None, session: dict = Depends(get_active_session)):
    """Retrieve all credentials, decrypted in-memory, with optional filtering."""
    all_entries = database.get_all_entries()
    decrypted_list = []
    
    search_query = q.strip().lower() if q else ""
    
    for entry_id, service, encrypted_blob in all_entries:
        try:
            payload_str = crypto_utils.decrypt_data(encrypted_blob, session["key"])
            payload = json.loads(payload_str)
            
            username = payload.get("username", "")
            password = payload.get("password", "")
            notes = payload.get("notes", "")
            tags = payload.get("tags", [])
            created_at = payload.get("created_at", "N/A")
            updated_at = payload.get("updated_at", "N/A")
            
            # Check search query matches
            match = True
            if search_query:
                match = (
                    search_query in service.lower() or
                    search_query in username.lower() or
                    search_query in notes.lower() or
                    any(search_query in t.lower() for t in tags)
                )
                
            if match:
                decrypted_list.append({
                    "id": entry_id,
                    "service": service,
                    "username": username,
                    "password": password,
                    "notes": notes,
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at
                })
        except Exception:
            pass  # Fail silently if decryption fails for individual records (e.g. corruption)
            
    return decrypted_list

@app.post("/api/credentials")
def add_credential(payload: CredentialPayload, session: dict = Depends(get_active_session)):
    """Create a new credential, encrypted with the session key."""
    if not payload.service.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Service name cannot be empty"
        )
        
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry_payload = {
        "username": payload.username,
        "password": payload.password,
        "notes": payload.notes,
        "tags": payload.tags,
        "created_at": now_str,
        "updated_at": now_str
    }
    
    encrypted_blob = crypto_utils.encrypt_data(json.dumps(entry_payload), session["key"])
    database.save_entry(payload.service.strip(), encrypted_blob)
    database.log_activity("Credential Added", f"Added credential entry for '{payload.service.strip()}' via Web.")
    
    return {"status": "success"}

@app.put("/api/credentials/{entry_id}")
def update_credential(entry_id: int, payload: CredentialPayload, session: dict = Depends(get_active_session)):
    """Update an existing credential."""
    if not payload.service.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Service name cannot be empty"
        )
        
    # Keep created_at, update updated_at
    all_entries = database.get_all_entries()
    target_entry = next((e for e in all_entries if e[0] == entry_id), None)
    if not target_entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Credential entry not found"
        )
        
    created_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        old_payload_str = crypto_utils.decrypt_data(target_entry[2], session["key"])
        old_payload = json.loads(old_payload_str)
        created_at = old_payload.get("created_at", created_at)
    except Exception:
        pass
        
    entry_payload = {
        "username": payload.username,
        "password": payload.password,
        "notes": payload.notes,
        "tags": payload.tags,
        "created_at": created_at,
        "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    
    encrypted_blob = crypto_utils.encrypt_data(json.dumps(entry_payload), session["key"])
    database.update_entry(entry_id, payload.service.strip(), encrypted_blob)
    database.log_activity("Credential Updated", f"Updated credential entry for '{payload.service.strip()}' via Web.")
    
    return {"status": "success"}

@app.delete("/api/credentials/{entry_id}")
def delete_credential(entry_id: int, session: dict = Depends(get_active_session)):
    """Delete a credential entry."""
    all_entries = database.get_all_entries()
    target = next((e for e in all_entries if e[0] == entry_id), None)
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Credential entry not found"
        )
        
    database.delete_entry(entry_id)
    database.log_activity("Credential Deleted", f"Deleted credential entry for '{target[1]}' via Web.")
    return {"status": "success"}

# --- Security Operations ---

@app.get("/api/security/2fa-status")
def get_2fa_status(session: dict = Depends(get_active_session)):
    """Check if 2FA is enabled."""
    is_2fa_enabled = database.get_config_value("2fa_enabled") == b"1"
    return {"enabled": is_2fa_enabled}

@app.post("/api/security/setup-2fa")
def setup_2fa(session: dict = Depends(get_active_session)):
    """Initiate 2FA setup by generating a TOTP secret and provisioning URI."""
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name="User", issuer_name="SecureVault")
    return {"secret": secret, "uri": uri}

@app.post("/api/security/enable-2fa")
def enable_2fa(payload: TwoFAEnableRequest, session: dict = Depends(get_active_session)):
    """Verify code and save TOTP configuration."""
    totp = pyotp.TOTP(payload.secret)
    if not totp.verify(payload.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code. Please check your authenticator app."
        )
        
    # Encrypt 2FA secret with master key
    enc_secret = crypto_utils.encrypt_data(payload.secret, session["key"])
    database.set_config_value("encrypted_2fa_secret", enc_secret)
    database.set_config_value("2fa_enabled", b"1")
    database.log_activity("2FA Enabled", "TOTP 2FA enabled via Web Interface.")
    return {"status": "success"}

@app.post("/api/security/disable-2fa")
def disable_2fa(payload: TwoFADisableRequest, session: dict = Depends(get_active_session)):
    """Validate master password and disable 2FA."""
    master_salt = database.get_config_value("master_salt")
    check_key = crypto_utils.derive_key(payload.password, master_salt)
    
    if check_key != session["key"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect master password"
        )
        
    database.set_config_value("2fa_enabled", b"0")
    database.set_config_value("encrypted_2fa_secret", b"")
    database.log_activity("2FA Disabled", "TOTP 2FA disabled via Web Interface.")
    return {"status": "success"}

@app.post("/api/security/change-password")
def change_password(payload: ChangePasswordRequest, session: dict = Depends(get_active_session)):
    """Change the master password and re-encrypt all database items with the new key."""
    master_salt = database.get_config_value("master_salt")
    check_key = crypto_utils.derive_key(payload.old_password, master_salt)
    
    if check_key != session["key"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect master password"
        )
        
    try:
        new_salt = crypto_utils.generate_salt()
        new_key = crypto_utils.derive_key(payload.new_password, new_salt)
        
        # New canary
        canary = "vault_verification"
        new_ver_blob = crypto_utils.encrypt_data(canary, new_key)
        
        # Decrypt credentials and re-encrypt
        all_entries = database.get_all_entries()
        updated_entries = []
        for eid, sname, blob in all_entries:
            dec_payload = crypto_utils.decrypt_data(blob, session["key"])
            enc_payload = crypto_utils.encrypt_data(dec_payload, new_key)
            updated_entries.append((eid, sname, enc_payload))
            
        # Re-encrypt 2FA secret if enabled
        is_2fa = database.get_config_value("2fa_enabled") == b"1"
        if is_2fa:
            enc_secret = database.get_config_value("encrypted_2fa_secret")
            totp_secret = crypto_utils.decrypt_data(enc_secret, session["key"])
            new_enc_secret = crypto_utils.encrypt_data(totp_secret, new_key)
            database.set_config_value("encrypted_2fa_secret", new_enc_secret)
            
        # Save all updates
        for eid, sname, new_blob in updated_entries:
            database.update_entry(eid, sname, new_blob)
            
        database.set_config_value("master_salt", new_salt)
        database.set_config_value("verification_blob", new_ver_blob)
        
        # Update current session key
        session["key"] = new_key
        database.log_activity("Master Password Changed", "All database credentials re-encrypted via Web.")
        return {"status": "success"}
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Re-encryption failed: {str(e)}"
        )

@app.get("/api/security/timeout")
def get_timeout(session: dict = Depends(get_active_session)):
    """Retrieve inactivity timeout."""
    return {"timeout_minutes": session["timeout"] // 60}

@app.post("/api/security/timeout")
def set_timeout(payload: TimeoutRequest, session: dict = Depends(get_active_session)):
    """Update inactivity timeout."""
    if payload.timeout_minutes < 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Timeout must be a non-negative integer"
        )
        
    if payload.timeout_minutes == 0:
        timeout_sec = 9999999  # Practical disable
    else:
        timeout_sec = payload.timeout_minutes * 60
        
    database.set_config_value("inactivity_timeout", str(timeout_sec).encode('utf-8'))
    session["timeout"] = timeout_sec
    database.log_activity("Timeout Configuration Changed", f"Timeout updated to {timeout_sec} seconds via Web.")
    return {"status": "success"}

# --- Data Operations (Export / Import / Audit Logs) ---

@app.get("/api/audit-logs")
def view_audit_logs(session: dict = Depends(get_active_session)):
    """Retrieve audit logs."""
    logs = database.get_audit_logs()
    formatted = []
    for log_id, timestamp, action, details in logs:
        formatted.append({
            "id": log_id,
            "timestamp": timestamp,
            "action": action,
            "details": details
        })
    return formatted

@app.get("/api/backup")
def export_backup(encrypt: bool = True, passphrase: Optional[str] = None, session: dict = Depends(get_active_session)):
    """Export credentials database. Optionally encrypted under a custom passphrase."""
    all_entries = database.get_all_entries()
    decrypted_data = []
    
    for eid, sname, blob in all_entries:
        try:
            p_str = crypto_utils.decrypt_data(blob, session["key"])
            payload = json.loads(p_str)
            decrypted_data.append({
                "service": sname,
                "username": payload.get("username", ""),
                "password": payload.get("password", ""),
                "notes": payload.get("notes", ""),
                "tags": payload.get("tags", [])
            })
        except Exception:
            pass
            
    export_payload = {
        "exported_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "entries": decrypted_data
    }
    
    if encrypt:
        if not passphrase:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Passphrase is required for encrypted export"
            )
        try:
            salt = crypto_utils.generate_salt()
            export_key = crypto_utils.derive_key(passphrase, salt)
            encrypted_data = crypto_utils.encrypt_data(json.dumps(export_payload), export_key)
            
            output = {
                "encrypted": True,
                "salt": salt.hex(),
                "data": encrypted_data.hex()
            }
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Encryption failed: {str(e)}"
            )
    else:
        output = {
            "encrypted": False,
            "data": export_payload
        }
        
    database.log_activity("Vault Exported", f"Exported vault database via Web (Encrypted={encrypt}).")
    return output

@app.post("/api/import")
async def import_csv(file: UploadFile = File(...), session: dict = Depends(get_active_session)):
    """Import credentials from standard CSV format (Bitwarden, LastPass, etc.)."""
    try:
        content = await file.read()
        decoded = content.decode('utf-8-sig', errors='ignore')
        f = io.StringIO(decoded)
        reader = csv.DictReader(f)
        
        if not reader.fieldnames:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="CSV file is empty or lacks headers."
            )
            
        success_count = 0
        error_count = 0
        
        for row in reader:
            try:
                row_norm = {k.strip().lower(): v for k, v in row.items() if k}
                
                service = ""
                username = ""
                password = ""
                notes = ""
                tags = []
                
                # Bitwarden format
                if "login_username" in row_norm or "login_password" in row_norm:
                    service = row_norm.get("name") or row_norm.get("login_uri") or "Unknown"
                    username = row_norm.get("login_username") or ""
                    password = row_norm.get("login_password") or ""
                    notes = row_norm.get("notes") or ""
                    folder = row_norm.get("folder")
                    if folder:
                        tags.append(folder)
                # LastPass format
                elif "url" in row_norm and "extra" in row_norm:
                    service = row_norm.get("name") or row_norm.get("url") or "Unknown"
                    username = row_norm.get("username") or ""
                    password = row_norm.get("password") or ""
                    notes = row_norm.get("extra") or ""
                    grouping = row_norm.get("grouping")
                    if grouping:
                        tags.append(grouping)
                # Generic format
                else:
                    for k in ["service", "name", "title", "url"]:
                        if k in row_norm:
                            service = row_norm[k]
                            break
                    if not service:
                        service = "Imported Entry"
                        
                    for k in ["username", "user", "email", "login"]:
                        if k in row_norm:
                            username = row_norm[k]
                            break
                            
                    for k in ["password", "pass", "pwd"]:
                        if k in row_norm:
                            password = row_norm[k]
                            break
                            
                    for k in ["notes", "note", "extra", "description", "remark"]:
                        if k in row_norm:
                            notes = row_norm[k]
                            break
                            
                    for k in ["tags", "tag", "folder", "group"]:
                        if k in row_norm and row_norm[k]:
                            tags = [t.strip() for t in row_norm[k].split(",") if t.strip()]
                            break
                
                if not password:
                    error_count += 1
                    continue
                    
                payload = {
                    "username": username,
                    "password": password,
                    "notes": notes,
                    "tags": tags,
                    "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }
                blob = crypto_utils.encrypt_data(json.dumps(payload), session["key"])
                database.save_entry(service, blob)
                success_count += 1
            except Exception:
                error_count += 1
                
        database.log_activity("CSV Import", f"Imported CSV via Web. Success: {success_count}, Failed: {error_count}")
        return {"status": "success", "imported": success_count, "failed": error_count}
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"CSV import failed: {str(e)}"
        )

# --- Helper Utilities ---

@app.post("/api/breach-check")
def breach_check(payload: PasswordBreachRequest):
    """Check if password is breached using HaveIBeenPwned API (k-Anonymity privacy model)."""
    pwd = payload.password
    if not pwd:
        return {"breached": False, "count": 0}
        
    hash_hex = crypto_utils.sha1_hash(pwd)
    prefix = hash_hex[:5]
    suffix = hash_hex[5:]
    
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        req = urllib.request.Request(
            url, 
            headers={"User-Agent": "SecureVault-WebAPI"}
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            lines = response.read().decode('utf-8').splitlines()
            for line in lines:
                parts = line.split(':')
                if len(parts) == 2:
                    res_suffix, count_str = parts
                    if res_suffix.upper() == suffix:
                        return {"breached": True, "count": int(count_str)}
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"HaveIBeenPwned API unreachable: {str(e)}"
        )
    return {"breached": False, "count": 0}

@app.post("/api/generate-password")
def generate_password(payload: PasswordGenerateRequest):
    """Generate secure password and evaluate its metrics."""
    pwd = crypto_utils.generate_random_password(
        payload.length,
        payload.uppercase,
        payload.digits,
        payload.special
    )
    strength, color, suggestions = crypto_utils.analyze_strength(pwd)
    entropy = crypto_utils.calculate_entropy(pwd)
    
    return {
        "password": pwd,
        "strength": strength,
        "color": color,
        "entropy": entropy
    }

@app.post("/api/analyze-password")
def analyze_password(payload: PasswordAnalyzeRequest):
    """Analyze password strength characteristics."""
    strength, color, suggestions = crypto_utils.analyze_strength(payload.password)
    entropy = crypto_utils.calculate_entropy(payload.password)
    return {
        "strength": strength,
        "color": color,
        "entropy": entropy,
        "suggestions": suggestions
    }

# --- Serve Single Page Application (SPA) ---

# We serve the frontend static files
# Ensure the directory exists first
os.makedirs("static", exist_ok=True)

@app.get("/")
def read_index():
    """Serve index.html at root."""
    index_path = os.path.join("static", "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return HTMLResponse("<h3>Static directory created. Place index.html inside the static/ folder.</h3>")

# Mount static folder
app.mount("/static", StaticFiles(directory="static"), name="static")

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    # Start web server on port
    uvicorn.run("server:app", host="127.0.0.1", port=port, reload=True)
