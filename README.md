# 🛡️ SecureVault

**SecureVault** is a premium, zero-knowledge credential manager featuring a stunning glassmorphic Web Single Page Application (SPA) and an interactive command-line interface (CLI). 

Designed with security first, SecureVault performs all encryption and decryption operations locally, ensuring your master key and credentials never leave your machine in plaintext.

---

## ✨ Features

- **Zero-Knowledge Security Architecture**:
  - Key derivation powered by **Argon2id** (configured with robust security parameters).
  - Authenticated encryption utilizing **AES-256-GCM** with cryptographically secure random nonces.
  - In-memory key management (keys are kept strictly in volatile memory and purged upon logout/inactivity timeout).
- **Two-Factor Authentication (TOTP 2FA)**:
  - Add an extra layer of defense with Time-based One-Time Passwords (TOTP).
  - Fully compatible with authenticator apps (Google Authenticator, Authy, Bitwarden, etc.) using dynamic provisioning URIs and QR code rendering.
  - Double-encrypted storage of TOTP secrets.
- **Password Health & Breach Auditing**:
  - Live entropy calculator measuring password strength metrics in bits of entropy.
  - Real-time password leakage checking against the **HaveIBeenPwned API** using a privacy-preserving **k-Anonymity model** (only the first 5 characters of your SHA-1 hash are queried).
- **Comprehensive Audit Logging**:
  - Secure local logging tracks user sign-ins, failed authorization attempts, database modifications, settings updates, exports, and auto-locks.
- **Data Portability & Import Tools**:
  - Plaintext and custom passphrase-encrypted JSON backups.
  - CSV parsing engine supporting exports from major password managers (Bitwarden, LastPass) and standard spreadsheets.
- **Dual Client Interfaces**:
  - **Modern Web Dashboard**: Rich visuals, sleek animations, responsive layout, glassmorphic styles, and an interactive password generator.
  - **Command-Line Interface**: Beautiful console formatting using `rich`, interactive nested menus, and a secure clipboard integration that automatically clears credentials after 30 seconds.

---

## 🔒 Security Architecture

SecureVault stores all configuration settings, metadata, credentials, and audit logs locally in a SQLite database (`vault.db`). 

1. **Key Derivation**: When you supply your master password, SecureVault combines it with a unique salt retrieved from the database and passes it to Argon2id:
   ```python
   derive_key(master_password, salt, time_cost=3, memory_cost=65536, parallelism=4, hash_len=32)
   ```
2. **Encrypted Blob Structure**: Each credential payload is serialized as JSON and encrypted using AES-256-GCM. The database stores the combined `nonce + ciphertext`.
3. **Master Password Verification**: SecureVault verifies the derived key by decrypting a verification canary:
   - Secret Canary: `"vault_verification"`
   - If decryption returns this exact string, the key is confirmed valid, and local session storage is unlocked.

---

## ⚙️ Installation

### Prerequisites

- Python 3.10+
- Modern Web Browser (Chrome, Firefox, Safari, Edge)

### Setup

1. **Clone the repository**:
   ```bash
   git clone https://github.com/yourusername/SecureVault.git
   cd SecureVault
   ```

2. **Set up a virtual environment**:
   ```bash
   python -m venv venv
   ```

3. **Activate the virtual environment**:
   - **Windows (PowerShell)**:
     ```powershell
     .\venv\Scripts\Activate.ps1
     ```
   - **Windows (CMD)**:
     ```cmd
     .\venv\Scripts\activate.bat
     ```
   - **macOS / Linux**:
     ```bash
     source venv/bin/activate
     ```

4. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

---

## 🚀 Running the App

SecureVault is built as a single unified storage backend. You can use both the CLI client and the Web interface concurrently to access the exact same database.

### 🌐 Launching the Web Interface (FastAPI)

1. Start the FastAPI local server:
   ```bash
   python server.py
   ```
2. Open your web browser and navigate to:
   ```
   http://127.0.0.1:8000
   ```

### 💻 Launching the CLI Interface (Rich Console)

1. Start the interactive console:
   ```bash
   python main.py
   ```
2. Follow the prompt instructions. Use your keyboard to navigate the custom menus.

---

## 📂 Import Formats

SecureVault handles standard comma-separated values (CSV) with smart column mapping. The following layouts are recognized automatically:

- **Bitwarden Format**: Detects columns `name`, `login_uri`, `login_username`, `login_password`, `notes`, `folder`.
- **LastPass Format**: Detects columns `url`, `username`, `password`, `extra`, `name`, `grouping`.
- **Generic Format**: Automatically looks for tags, passwords, emails, and notes matching keyword permutations (e.g. `title`/`service`, `login`/`user`, `pass`/`pwd`).

---

## 🛡️ License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
