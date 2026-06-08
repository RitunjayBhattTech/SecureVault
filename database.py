import sqlite3
import datetime
import os

DB_FILE = os.getenv('SECUREVAULT_DB', 'vault.db')

def get_connection():
    """Get a database connection."""
    return sqlite3.connect(DB_FILE)

def init_db():
    """Initialize the database and create tables if they do not exist."""
    with get_connection() as conn:
        cursor = conn.cursor()
        
        # Credentials table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                encrypted_blob BLOB NOT NULL
            )
        ''')
        
        # Metadata / Configuration table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            )
        ''')
        
        # Audit Logs table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL
            )
        ''')
        
        conn.commit()

# Config table operations
def get_config_value(key: str) -> bytes | None:
    """Retrieve a config value by key."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM config WHERE key = ?", (key,))
        row = cursor.fetchone()
        return row[0] if row else None

def set_config_value(key: str, value: bytes):
    """Set or update a config value."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)",
            (key, value)
        )
        conn.commit()

# Credentials operations
def save_entry(service: str, blob: bytes):
    """Save a new credential entry."""
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO credentials (service, encrypted_blob) VALUES (?, ?)",
            (service, blob)
        )
        conn.commit()

def update_entry(entry_id: int, service: str, blob: bytes):
    """Update an existing credential entry."""
    with get_connection() as conn:
        conn.execute(
            "UPDATE credentials SET service = ?, encrypted_blob = ? WHERE id = ?",
            (service, blob, entry_id)
        )
        conn.commit()

def get_all_entries() -> list[tuple[int, str, bytes]]:
    """Retrieve all credentials."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, service, encrypted_blob FROM credentials ORDER BY LOWER(service) ASC")
        return cursor.fetchall()

def delete_entry(entry_id: int):
    """Delete a credential entry by ID."""
    with get_connection() as conn:
        conn.execute("DELETE FROM credentials WHERE id = ?", (entry_id,))
        conn.commit()

# Audit Log operations
def log_activity(action: str, details: str):
    """Log an activity to the audit log."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp, action, details) VALUES (?, ?, ?)",
            (timestamp, action, details)
        )
        conn.commit()

def get_audit_logs() -> list[tuple[int, str, str, str]]:
    """Retrieve all audit logs, ordered by newest first."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, timestamp, action, details FROM audit_log ORDER BY id DESC")
        return cursor.fetchall()