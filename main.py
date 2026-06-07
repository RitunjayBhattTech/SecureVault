import os
import sys
import time
import datetime
import json
import threading
import csv
import urllib.request
import urllib.error
import pyotp
import pyperclip

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich.text import Text
from rich.align import Align

import crypto_utils
import database

console = Console()

class SessionState:
    def __init__(self):
        self.key = None
        self.last_activity = time.time()
        self.timeout = 300  # Default 5 minutes (300 seconds)

    def reset_activity(self):
        """Update last active timestamp."""
        self.last_activity = time.time()

    def check_timeout(self) -> bool:
        """Lock session if inactivity timeout is exceeded."""
        if self.key is None:
            return False
        elapsed = time.time() - self.last_activity
        if elapsed > self.timeout:
            self.lock()
            return True
        return False

    def lock(self):
        """Lock the vault by clearing the key."""
        self.key = None

    def is_locked(self) -> bool:
        """Check if vault is locked."""
        return self.key is None

session = SessionState()

def clear_clipboard_after_delay(password_to_clear: str, delay: int = 30):
    """Wait for delay seconds and clear the clipboard if it still contains the copied password."""
    time.sleep(delay)
    try:
        if pyperclip.paste() == password_to_clear:
            pyperclip.copy("")
    except Exception:
        pass

def check_password_breached(password: str) -> int:
    """Check password against HaveIBeenPwned API using k-Anonymity model."""
    hash_hex = crypto_utils.sha1_hash(password)
    prefix = hash_hex[:5]
    suffix = hash_hex[5:]
    
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        req = urllib.request.Request(
            url, 
            headers={"User-Agent": "SecureVault-CLI"}
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            lines = response.read().decode('utf-8').splitlines()
            for line in lines:
                parts = line.split(':')
                if len(parts) == 2:
                    res_suffix, count_str = parts
                    if res_suffix.upper() == suffix:
                        return int(count_str)
    except Exception:
        # Re-raise network or read errors to be handled by caller
        raise
    return 0

def authenticate_session() -> bool:
    """Perform master login or setup flow."""
    database.init_db()
    
    # Load custom timeout if present
    stored_timeout = database.get_config_value("inactivity_timeout")
    if stored_timeout:
        try:
            session.timeout = int(stored_timeout.decode('utf-8'))
        except ValueError:
            pass

    master_salt = database.get_config_value("master_salt")
    
    if not master_salt:
        # Setup mode
        console.print(Panel(
            Align.center(
                "[bold green]Welcome to SecureVault!\n"
                "Initialize your secure credential storage by setting up your Master Password.[/bold green]"
            ),
            title="Vault Setup", border_style="green"
        ))
        
        while True:
            pwd1 = Prompt.ask("[bold cyan]Enter Master Password[/bold cyan]", password=True)
            pwd2 = Prompt.ask("[bold cyan]Confirm Master Password[/bold cyan]", password=True)
            if pwd1 != pwd2:
                console.print("[bold red]Passwords do not match. Try again.[/bold red]")
                continue
            
            # Analyze password strength
            strength, color, suggestions = crypto_utils.analyze_strength(pwd1)
            entropy = crypto_utils.calculate_entropy(pwd1)
            console.print(f"Strength: [bold {color}]{strength}[/bold {color}] | Entropy: {entropy} bits")
            if suggestions:
                console.print(f"[yellow]Suggestions: {suggestions}[/yellow]")
                
            if strength in ["Very Weak", "Weak"]:
                if not Confirm.ask("[bold red]This master password is weak. Are you sure you want to use it?[/bold red]"):
                    continue
            break
            
        with console.status("[bold green]Deriving master key and initializing database...[/bold green]"):
            salt = crypto_utils.generate_salt()
            key = crypto_utils.derive_key(pwd1, salt)
            
            # Encrypt verification canary
            canary = "vault_verification"
            verification_blob = crypto_utils.encrypt_data(canary, key)
            
            database.set_config_value("master_salt", salt)
            database.set_config_value("verification_blob", verification_blob)
            
        database.log_activity("Vault Initialized", "Created new local database storage.")
        console.print("[bold green]Vault successfully created![/bold green]")
        
        # Ask to set up 2FA
        if Confirm.ask("[bold cyan]Would you like to enable TOTP 2FA for master login?[/bold cyan]"):
            setup_totp_2fa(key)
            
        session.key = key
        session.reset_activity()
        return True

    else:
        # Login Mode
        console.print(Panel(
            Align.center("[bold blue]Vault Locked\nEnter Master Password to decrypt your credentials.[/bold blue]"),
            title="SecureVault Login", border_style="blue"
        ))
        
        attempts = 3
        while attempts > 0:
            pwd = Prompt.ask("[bold cyan]Enter Master Password[/bold cyan]", password=True)
            
            with console.status("[bold green]Deriving key and decrypting...[/bold green]"):
                key = crypto_utils.derive_key(pwd, master_salt)
                verification_blob = database.get_config_value("verification_blob")
                
                authenticated = False
                try:
                    decrypted = crypto_utils.decrypt_data(verification_blob, key)
                    if decrypted == "vault_verification":
                        authenticated = True
                except Exception:
                    pass
            
            if not authenticated:
                attempts -= 1
                database.log_activity("Authentication Failed", "Incorrect master password entered.")
                console.print(f"[bold red]Incorrect password. {attempts} attempts remaining.[/bold red]")
                if attempts == 0:
                    console.print("[bold red]Access Denied. Too many failed attempts.[/bold red]")
                    return False
                continue
                
            # Master password is valid, check TOTP
            is_2fa_enabled = database.get_config_value("2fa_enabled") == b"1"
            if is_2fa_enabled:
                enc_secret = database.get_config_value("encrypted_2fa_secret")
                totp_secret = crypto_utils.decrypt_data(enc_secret, key)
                totp = pyotp.TOTP(totp_secret)
                
                totp_attempts = 3
                totp_authenticated = False
                while totp_attempts > 0:
                    code = Prompt.ask("[bold yellow]Enter 2FA TOTP Code[/bold yellow]")
                    if totp.verify(code):
                        totp_authenticated = True
                        break
                    else:
                        totp_attempts -= 1
                        console.print(f"[bold red]Invalid 2FA code. {totp_attempts} attempts remaining.[/bold red]")
                
                if not totp_authenticated:
                    database.log_activity("2FA Authentication Failed", "Correct master password, but 2FA token failed.")
                    console.print("[bold red]Access Denied. 2FA verification failed.[/bold red]")
                    return False
            
            # Successfully authenticated
            session.key = key
            session.reset_activity()
            database.log_activity("Vault Opened", "Successfully logged into the database vault.")
            console.print("[bold green]Access Granted. Welcome back![/bold green]")
            return True

def setup_totp_2fa(key: bytes):
    """Set up TOTP 2FA."""
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name="User", issuer_name="SecureVault")
    
    console.print(Panel(
        f"[bold yellow]TOTP Setup Details[/bold yellow]\n\n"
        f"1. Scan the URI/import into your authenticator app:\n"
        f"[bold cyan]{uri}[/bold cyan]\n\n"
        f"2. Or manually enter this secret key:\n"
        f"[bold green]{secret}[/bold green]",
        title="2FA Configuration", border_style="yellow"
    ))
    
    while True:
        code = Prompt.ask("Enter the 6-digit verification code from your authenticator app")
        if totp.verify(code):
            # Encrypt 2FA secret with Master Key
            enc_secret = crypto_utils.encrypt_data(secret, key)
            database.set_config_value("encrypted_2fa_secret", enc_secret)
            database.set_config_value("2fa_enabled", b"1")
            database.log_activity("2FA Enabled", "TOTP 2FA set up and enabled.")
            console.print("[bold green]Success! TOTP 2FA is now enabled for master login.[/bold green]")
            break
        else:
            console.print("[bold red]Verification failed. Incorrect code. Please check your app and try again.[/bold red]")
            if not Confirm.ask("Try again? (Selecting 'No' cancels 2FA setup)"):
                break

def print_menu():
    """Display the interactive main menu."""
    menu_text = (
        "[bold green]1.[/bold green] 🔍 View & Search Credentials\n"
        "[bold green]2.[/bold green] ➕ Add New Credential\n"
        "[bold green]3.[/bold green] ❌ Delete Credential\n"
        "[bold green]4.[/bold green] ⚙️  Security Hardening\n"
        "[bold green]5.[/bold green] 📊 Backup, Import & Audit Logs\n"
        "[bold green]6.[/bold green] 🚪 Exit"
    )
    console.print(Panel(menu_text, title="[bold white]SecureVault CLI Menu[/bold white]", border_style="bright_blue"))

def view_and_search_credentials():
    """View and search credentials in a styled table."""
    all_entries = database.get_all_entries()
    if not all_entries:
        console.print("[yellow]No credentials found in vault. Select option 2 to add one.[/yellow]")
        return
        
    search_query = Prompt.ask("Search query (leave empty to show all entries)", default="").strip().lower()
    
    decrypted_list = []
    for entry_id, service, encrypted_blob in all_entries:
        try:
            payload_str = crypto_utils.decrypt_data(encrypted_blob, session.key)
            payload = json.loads(payload_str)
            
            username = payload.get("username", "")
            password = payload.get("password", "")
            notes = payload.get("notes", "")
            tags = payload.get("tags", [])
            updated_at = payload.get("updated_at", "N/A")
            
            # Perform search checks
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
                    "tags": ", ".join(tags) if tags else "",
                    "updated_at": updated_at
                })
        except Exception:
            pass
            
    if not decrypted_list:
        console.print("[yellow]No matches found for your query.[/yellow]")
        return
        
    table = Table(title="[bold cyan]Vault Credentials[/bold cyan]", border_style="cyan")
    table.add_column("ID", style="dim", justify="right")
    table.add_column("Service", style="bold green")
    table.add_column("Username", style="yellow")
    table.add_column("Tags", style="magenta")
    table.add_column("Password", style="red")
    table.add_column("Notes", style="italic")
    table.add_column("Updated At", style="dim")
    
    for item in decrypted_list:
        table.add_row(
            str(item["id"]),
            item["service"],
            item["username"],
            item["tags"],
            "********",
            item["notes"] if len(item["notes"]) < 30 else item["notes"][:27] + "...",
            item["updated_at"]
        )
        
    console.print(table)
    
    # Selection flow
    action = Prompt.ask("Options: [C]opy password, [V]iew full entry, [B]reach check, [Q]uit", choices=["c", "v", "b", "q"], default="q")
    if action == "q":
        return
        
    target_id_str = Prompt.ask("Enter credential ID")
    try:
        target_id = int(target_id_str)
    except ValueError:
        console.print("[bold red]Invalid ID format.[/bold red]")
        return
        
    entry = next((e for e in decrypted_list if e["id"] == target_id), None)
    if not entry:
        console.print("[bold red]Credential ID not found in current search list.[/bold red]")
        return
        
    if action == "c":
        pyperclip.copy(entry["password"])
        # Spawn clipboard clear thread
        threading.Thread(target=clear_clipboard_after_delay, args=(entry["password"], 30), daemon=True).start()
        database.log_activity("Password Copied", f"Copied password for service '{entry['service']}'.")
        console.print("[bold green]Success! Password copied to clipboard. Clipboard will auto-clear in 30 seconds.[/bold green]")
        
    elif action == "v":
        # Check HaveIBeenPwned locally
        strength, color, suggestions = crypto_utils.analyze_strength(entry["password"])
        entropy = crypto_utils.calculate_entropy(entry["password"])
        
        detail_text = (
            f"[bold cyan]Service:[/bold cyan] {entry['service']}\n"
            f"[bold cyan]Username:[/bold cyan] {entry['username']}\n"
            f"[bold cyan]Password:[/bold cyan] {entry['password']}\n"
            f"[bold cyan]Tags:[/bold cyan] {entry['tags']}\n"
            f"[bold cyan]Strength:[/bold cyan] [bold {color}]{strength}[/bold {color}] (Entropy: {entropy} bits)\n"
            f"[bold cyan]Notes:[/bold cyan] {entry['notes']}\n"
            f"[bold cyan]Updated At:[/bold cyan] {entry['updated_at']}"
        )
        database.log_activity("Credential Viewed", f"Viewed full credential details for service '{entry['service']}'.")
        console.print(Panel(detail_text, title=f"Credential Detail: {entry['service']}", border_style="cyan"))
        
    elif action == "b":
        with console.status("[bold yellow]Querying HaveIBeenPwned database (k-Anonymity privacy model)...[/bold yellow]"):
            try:
                breach_count = check_password_breached(entry["password"])
                if breach_count > 0:
                    console.print(Panel(
                        f"[bold red]WARNING! This password has been leaked {breach_count:,} times in known data breaches.[/bold red]\n"
                        f"We strongly recommend changing this password immediately.",
                        title="Breach Detected", border_style="red"
                    ))
                else:
                    console.print(Panel(
                        "[bold green]No breaches found. This password was not found in any public datasets of leaked credentials.[/bold green]",
                        title="Password Secure", border_style="green"
                    ))
            except Exception as e:
                console.print(f"[bold yellow]Could not connect to HaveIBeenPwned API: {e}[/bold yellow]")

def add_credential():
    """Add a new credential with entropy analytics."""
    service = Prompt.ask("[bold cyan]Enter Service Name[/bold cyan]").strip()
    if not service:
        console.print("[bold red]Service name cannot be empty.[/bold red]")
        return
        
    username = Prompt.ask("Enter Username/Email").strip()
    
    # Password choice
    pwd_choice = Prompt.ask("Choose password option: [T]ype manually, [G]enerate randomly", choices=["t", "g"], default="t")
    if pwd_choice == "g":
        length = int(Prompt.ask("Password length", default="16"))
        inc_upper = Confirm.ask("Include uppercase letters?", default=True)
        inc_digit = Confirm.ask("Include numbers?", default=True)
        inc_special = Confirm.ask("Include special characters?", default=True)
        
        password = crypto_utils.generate_random_password(length, inc_upper, inc_digit, inc_special)
        console.print(f"Generated Password: [bold green]{password}[/bold green]")
    else:
        password = Prompt.ask("Enter Password", password=True)
        
    strength, color, suggestions = crypto_utils.analyze_strength(password)
    entropy = crypto_utils.calculate_entropy(password)
    console.print(f"Password Strength: [bold {color}]{strength}[/bold {color}] | Entropy: {entropy} bits")
    if suggestions:
        console.print(f"[yellow]Suggestions: {suggestions}[/yellow]")
        
    # Check breach real-time
    if Confirm.ask("Run HaveIBeenPwned breach check on this password before saving?", default=True):
        with console.status("[bold yellow]Checking breach status...[/bold yellow]"):
            try:
                breaches = check_password_breached(password)
                if breaches > 0:
                    console.print(f"[bold red]Warning: This password has leaked {breaches:,} times in past breaches![/bold red]")
                else:
                    console.print("[bold green]Clean password! Not found in HaveIBeenPwned databases.[/bold green]")
            except Exception as e:
                console.print(f"[yellow]Breach check skipped: {e}[/yellow]")
                
    notes = Prompt.ask("Enter Notes (optional)").strip()
    tags_input = Prompt.ask("Enter Tags (comma-separated, optional)").strip()
    tags = [t.strip() for t in tags_input.split(",") if t.strip()]
    
    payload = {
        "username": username,
        "password": password,
        "notes": notes,
        "tags": tags,
        "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    
    with console.status("[bold green]Encrypting and storing credential...[/bold green]"):
        blob = crypto_utils.encrypt_data(json.dumps(payload), session.key)
        database.save_entry(service, blob)
        
    database.log_activity("Credential Added", f"Added credential entry for '{service}'.")
    console.print(f"[bold green]Success! Credential for '{service}' has been encrypted and saved.[/bold green]")

def delete_credential():
    """Delete a credential entry."""
    all_entries = database.get_all_entries()
    if not all_entries:
        console.print("[yellow]No credentials in vault to delete.[/yellow]")
        return
        
    table = Table(title="Select Credential to Delete", border_style="red")
    table.add_column("ID", justify="right")
    table.add_column("Service")
    
    for entry_id, service, _ in all_entries:
        table.add_row(str(entry_id), service)
        
    console.print(table)
    
    target_id_str = Prompt.ask("Enter ID of credential to delete")
    try:
        target_id = int(target_id_str)
    except ValueError:
        console.print("[bold red]Invalid ID.[/bold red]")
        return
        
    entry = next((e for e in all_entries if e[0] == target_id), None)
    if not entry:
        console.print("[bold red]Credential ID not found.[/bold red]")
        return
        
    if Confirm.ask(f"[bold red]Are you absolutely sure you want to delete credential for '{entry[1]}'?[/bold red]"):
        database.delete_entry(target_id)
        database.log_activity("Credential Deleted", f"Deleted credential entry for '{entry[1]}'.")
        console.print(f"[bold green]Deleted credential entry for '{entry[1]}'.[/bold green]")

def security_hardening():
    """Security Hardening configuration submenu."""
    while True:
        console.print(Panel(
            "[bold green]1.[/bold green] Enable/Disable 2FA\n"
            "[bold green]2.[/bold green] Change Master Password\n"
            "[bold green]3.[/bold green] Update Inactivity Timeout\n"
            "[bold green]4.[/bold green] Back to Main Menu",
            title="[bold white]Security Hardening Menu[/bold white]", border_style="yellow"
        ))
        
        choice = Prompt.ask("Select option", choices=["1", "2", "3", "4"], default="4")
        session.reset_activity()
        
        if choice == "1":
            # 2FA toggle
            is_2fa_enabled = database.get_config_value("2fa_enabled") == b"1"
            if is_2fa_enabled:
                if Confirm.ask("[bold red]2FA is currently ENABLED. Do you want to disable it?[/bold red]"):
                    pwd = Prompt.ask("Confirm Master Password", password=True)
                    master_salt = database.get_config_value("master_salt")
                    check_key = crypto_utils.derive_key(pwd, master_salt)
                    if check_key == session.key:
                        database.set_config_value("2fa_enabled", b"0")
                        database.set_config_value("encrypted_2fa_secret", b"")
                        database.log_activity("2FA Disabled", "TOTP 2FA was disabled by user.")
                        console.print("[bold green]TOTP 2FA has been disabled.[/bold green]")
                    else:
                        console.print("[bold red]Authentication failed. Cannot disable 2FA.[/bold red]")
            else:
                if Confirm.ask("2FA is currently DISABLED. Do you want to set it up?"):
                    setup_totp_2fa(session.key)
                    
        elif choice == "2":
            # Change master password
            # Prompt for current master password
            old_pwd = Prompt.ask("Enter current Master Password", password=True)
            master_salt = database.get_config_value("master_salt")
            check_key = crypto_utils.derive_key(old_pwd, master_salt)
            if check_key != session.key:
                console.print("[bold red]Incorrect password. Operation cancelled.[/bold red]")
                continue
                
            new_pwd = Prompt.ask("Enter NEW Master Password", password=True)
            new_pwd_confirm = Prompt.ask("Confirm NEW Master Password", password=True)
            if new_pwd != new_pwd_confirm:
                console.print("[bold red]Passwords do not match. Operation cancelled.[/bold red]")
                continue
                
            strength, color, suggestions = crypto_utils.analyze_strength(new_pwd)
            console.print(f"Strength: [bold {color}]{strength}[/bold {color}] | Entropy: {crypto_utils.calculate_entropy(new_pwd)} bits")
            if strength in ["Very Weak", "Weak"]:
                if not Confirm.ask("[bold yellow]The new password is weak. Use it anyway?[/bold yellow]"):
                    continue
                    
            # Perform re-encryption
            with console.status("[bold green]Re-encrypting vault with new master key...[/bold green]"):
                try:
                    new_salt = crypto_utils.generate_salt()
                    new_key = crypto_utils.derive_key(new_pwd, new_salt)
                    
                    # Canary update
                    canary = "vault_verification"
                    new_ver_blob = crypto_utils.encrypt_data(canary, new_key)
                    
                    # Decrypt credentials and re-encrypt
                    all_entries = database.get_all_entries()
                    updated_entries = []
                    for eid, sname, blob in all_entries:
                        dec_payload = crypto_utils.decrypt_data(blob, session.key)
                        enc_payload = crypto_utils.encrypt_data(dec_payload, new_key)
                        updated_entries.append((eid, sname, enc_payload))
                        
                    # Decrypt & re-encrypt 2FA secret
                    is_2fa = database.get_config_value("2fa_enabled") == b"1"
                    if is_2fa:
                        enc_secret = database.get_config_value("encrypted_2fa_secret")
                        totp_secret = crypto_utils.decrypt_data(enc_secret, session.key)
                        new_enc_secret = crypto_utils.encrypt_data(totp_secret, new_key)
                        database.set_config_value("encrypted_2fa_secret", new_enc_secret)
                        
                    # Write all updates
                    for eid, sname, new_blob in updated_entries:
                        database.update_entry(eid, sname, new_blob)
                        
                    database.set_config_value("master_salt", new_salt)
                    database.set_config_value("verification_blob", new_ver_blob)
                    session.key = new_key
                    
                    database.log_activity("Master Password Changed", "All database items re-encrypted successfully.")
                    console.print("[bold green]Success! Master password changed and credentials re-encrypted.[/bold green]")
                except Exception as e:
                    console.print(f"[bold red]Re-encryption failed: {e}[/bold red]")
                    
        elif choice == "3":
            # Update inactivity timeout
            console.print(f"Current timeout: {session.timeout // 60} minutes ({session.timeout} seconds).")
            new_timeout_str = Prompt.ask("Enter new timeout in minutes (e.g. 5, or 0 to disable)", default=str(session.timeout // 60))
            try:
                new_timeout_min = int(new_timeout_str)
                if new_timeout_min < 0:
                    raise ValueError
                if new_timeout_min == 0:
                    new_timeout_sec = 9999999  # Practically disable
                    console.print("[bold yellow]Inactivity timeout disabled.[/bold yellow]")
                else:
                    new_timeout_sec = new_timeout_min * 60
                    console.print(f"[bold green]Inactivity timeout set to {new_timeout_min} minutes.[/bold green]")
                    
                database.set_config_value("inactivity_timeout", str(new_timeout_sec).encode('utf-8'))
                session.timeout = new_timeout_sec
                database.log_activity("Timeout Configuration Changed", f"Timeout updated to {new_timeout_sec} seconds.")
            except ValueError:
                console.print("[bold red]Invalid value. Enter a non-negative integer.[/bold red]")
                
        elif choice == "4":
            break

def backup_import_audit():
    """Submenu for Backup, Import, and Audit Log viewing."""
    while True:
        console.print(Panel(
            "[bold green]1.[/bold green] Encrypted Vault Backup/Export\n"
            "[bold green]2.[/bold green] Import from CSV (Bitwarden/LastPass/Generic)\n"
            "[bold green]3.[/bold green] View Audit/Activity Logs\n"
            "[bold green]4.[/bold green] Back to Main Menu",
            title="[bold white]Backup, Import & Audit Menu[/bold white]", border_style="magenta"
        ))
        
        choice = Prompt.ask("Select option", choices=["1", "2", "3", "4"], default="4")
        session.reset_activity()
        
        if choice == "1":
            # Encrypted backup
            dest_file = Prompt.ask("Enter backup file path", default="vault_backup.json").strip()
            if not dest_file:
                continue
                
            encrypt_export = Confirm.ask("Do you want to encrypt the backup file? (Recommended)", default=True)
            
            all_entries = database.get_all_entries()
            decrypted_data = []
            
            for eid, sname, blob in all_entries:
                try:
                    p_str = crypto_utils.decrypt_data(blob, session.key)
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
            
            try:
                if encrypt_export:
                    passphrase = Prompt.ask("Enter passphrase to encrypt the backup file", password=True)
                    salt = crypto_utils.generate_salt()
                    export_key = crypto_utils.derive_key(passphrase, salt)
                    
                    encrypted_data = crypto_utils.encrypt_data(json.dumps(export_payload), export_key)
                    
                    output = {
                        "encrypted": True,
                        "salt": salt.hex(),
                        "data": encrypted_data.hex()
                    }
                else:
                    console.print("[bold red]WARNING: Saving vault backup in plaintext JSON![/bold red]")
                    output = {
                        "encrypted": False,
                        "data": export_payload
                    }
                    
                with open(dest_file, "w", encoding="utf-8") as f:
                    json.dump(output, f, indent=4)
                    
                database.log_activity("Vault Exported", f"Exported vault to '{dest_file}' (Encrypted={encrypt_export}).")
                console.print(f"[bold green]Vault backup successfully written to '{dest_file}'.[/bold green]")
            except Exception as e:
                console.print(f"[bold red]Backup failed: {e}[/bold red]")
                
        elif choice == "2":
            # Import CSV
            csv_path = Prompt.ask("Enter CSV file path").strip()
            if not csv_path or not os.path.exists(csv_path):
                console.print(f"[bold red]File '{csv_path}' not found.[/bold red]")
                continue
                
            with console.status("[bold green]Parsing and importing CSV entries...[/bold green]"):
                try:
                    success, error = parse_and_import_csv(csv_path, session.key)
                    database.log_activity("CSV Import", f"Imported CSV from '{csv_path}'. Success: {success}, Failed: {error}")
                    console.print(f"[bold green]CSV Import completed: {success} successfully imported, {error} failures/skipped.[/bold green]")
                except Exception as e:
                    console.print(f"[bold red]CSV Import failed: {e}[/bold red]")
                    
        elif choice == "3":
            # View Audit Logs
            logs = database.get_audit_logs()
            if not logs:
                console.print("[yellow]No audit logs found.[/yellow]")
                continue
                
            table = Table(title="[bold magenta]Activity Audit Log[/bold magenta]", border_style="magenta")
            table.add_column("Timestamp", style="cyan")
            table.add_column("Action", style="bold yellow")
            table.add_column("Details", style="dim")
            
            # Show up to last 50 logs for readability
            for _, timestamp, action, details in logs[:50]:
                table.add_row(timestamp, action, details)
                
            console.print(table)
            if len(logs) > 50:
                console.print(f"[dim]Showing latest 50 of {len(logs)} logs.[/dim]")
                
        elif choice == "4":
            break

def parse_and_import_csv(file_path: str, session_key: bytes) -> tuple[int, int]:
    """Helper to read, parse and encrypt CSV rows."""
    success_count = 0
    error_count = 0
    
    with open(file_path, 'r', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("CSV file is empty or lacks headers.")
            
        for row in reader:
            try:
                # Normalize keys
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
                    # Look for service/name
                    for k in ["service", "name", "title", "url"]:
                        if k in row_norm:
                            service = row_norm[k]
                            break
                    if not service:
                        service = "Imported Entry"
                        
                    # Look for username
                    for k in ["username", "user", "email", "login"]:
                        if k in row_norm:
                            username = row_norm[k]
                            break
                            
                    # Look for password
                    for k in ["password", "pass", "pwd"]:
                        if k in row_norm:
                            password = row_norm[k]
                            break
                            
                    # Look for notes
                    for k in ["notes", "note", "extra", "description", "remark"]:
                        if k in row_norm:
                            notes = row_norm[k]
                            break
                            
                    # Look for tags
                    for k in ["tags", "tag", "folder", "group"]:
                        if k in row_norm and row_norm[k]:
                            tags = [t.strip() for t in row_norm[k].split(",") if t.strip()]
                            break
                
                if not password:
                    error_count += 1
                    continue
                    
                # Encrypt and save
                payload = {
                    "username": username,
                    "password": password,
                    "notes": notes,
                    "tags": tags,
                    "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }
                blob = crypto_utils.encrypt_data(json.dumps(payload), session_key)
                database.save_entry(service, blob)
                success_count += 1
                
            except Exception:
                error_count += 1
                
    return success_count, error_count

def main():
    try:
        if not authenticate_session():
            sys.exit(1)
            
        while True:
            # Check timeout before prompting
            if session.check_timeout():
                console.print(Panel(
                    Align.center("[bold red]Session timed out due to inactivity. Vault has locked.[/bold red]"),
                    title="Auto-Lock", border_style="red"
                ))
                # Re-authenticate
                if not authenticate_session():
                    sys.exit(1)
                continue
                
            print_menu()
            choice = Prompt.ask("Select option", choices=["1", "2", "3", "4", "5", "6"], default="6")
            
            # Check timeout again immediately after input blocks
            if session.check_timeout():
                console.print(Panel(
                    Align.center("[bold red]Session timed out due to inactivity. Vault has locked.[/bold red]"),
                    title="Auto-Lock", border_style="red"
                ))
                if not authenticate_session():
                    sys.exit(1)
                continue
                
            session.reset_activity()
            
            if choice == "1":
                view_and_search_credentials()
            elif choice == "2":
                add_credential()
            elif choice == "3":
                delete_credential()
            elif choice == "4":
                security_hardening()
            elif choice == "5":
                backup_import_audit()
            elif choice == "6":
                # Exit
                database.log_activity("Vault Closed", "User manually closed the vault session.")
                session.lock()
                console.print("[bold blue]Vault session locked. Goodbye![/bold blue]")
                break
                
            session.reset_activity()
            
    except KeyboardInterrupt:
        database.log_activity("Vault Closed", "Process interrupted via keyboard.")
        session.lock()
        console.print("\n[bold blue]Vault session locked. Goodbye![/bold blue]")
        sys.exit(0)

if __name__ == "__main__":
    main()