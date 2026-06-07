// --- State Management ---
let currentTab = 'credentials';
let unlockedState = false;
let sessionTimeoutTimer = null;
let secondsRemaining = 0;
let totalTimeoutSeconds = 300;
let selectedFile = null;
let currentCredentialDetail = null;

// --- DOM elements cache ---
const setupScreen = document.getElementById('setup-screen');
const loginScreen = document.getElementById('login-screen');
const dashboardLayout = document.getElementById('dashboard-layout');
const viewTitle = document.getElementById('view-title');
const autoLockTimerText = document.getElementById('auto-lock-timer');
const toastContainer = document.getElementById('toast-container');
const loginTotpContainer = document.getElementById('login-totp-container');
const loginSubmitBtn = document.getElementById('login-submit-btn');

// --- Initialization ---
document.addEventListener('DOMContentLoaded', () => {
    checkVaultStatus();
    // Setup file drag and drop listeners
    setupFileDragAndDrop();
});

// --- Toast System ---
function showToast(message, type = 'success') {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    
    const textNode = document.createElement('span');
    textNode.innerText = message;
    toast.appendChild(textNode);
    
    const closeBtn = document.createElement('button');
    closeBtn.className = 'toast-close';
    closeBtn.innerHTML = '&times;';
    closeBtn.onclick = () => toast.remove();
    toast.appendChild(closeBtn);
    
    toastContainer.appendChild(toast);
    
    // Auto remove after 4 seconds
    setTimeout(() => {
        if (toast.parentNode) {
            toast.classList.add('animate-fade-out');
            setTimeout(() => toast.remove(), 300);
        }
    }, 4000);
}

// --- Clipboard Copy Helper ---
async function copyToClipboard(text, label = 'Content') {
    try {
        await navigator.clipboard.writeText(text);
        showToast(`${label} copied to clipboard!`);
        return true;
    } catch (err) {
        showToast('Failed to copy to clipboard', 'error');
        return false;
    }
}

// --- Navigation SPA routing ---
function switchTab(tabId) {
    // Hide active panel
    document.querySelector('.active-panel')?.classList.remove('active-panel');
    // Deactivate active menu item
    document.querySelector('.nav-item.active')?.classList.remove('active');
    
    // Show selected panel
    const targetPanel = document.getElementById(`tab-${tabId}`);
    if (targetPanel) {
        targetPanel.classList.add('active-panel');
    }
    
    // Highlight menu button
    const targetMenu = document.getElementById(`nav-${tabId}`);
    if (targetMenu) {
        targetMenu.classList.add('active');
    }
    
    currentTab = tabId;
    
    // Format Header Title
    const titles = {
        'credentials': 'Vault Credentials',
        'generator': 'Password Generator',
        'backup': 'Backup, Export & Import',
        'audit': 'Vault Audit Logs',
        'settings': 'Security & Settings'
    };
    viewTitle.innerText = titles[tabId] || 'SecureVault';
    
    // Trigger tab-specific loads
    if (tabId === 'credentials') {
        fetchCredentials();
    } else if (tabId === 'generator') {
        triggerPasswordGeneration();
    } else if (tabId === 'audit') {
        fetchAuditLogs();
    } else if (tabId === 'settings') {
        loadSettingsView();
    }
}

// --- Visibility toggler ---
function togglePasswordVisibility(inputId) {
    const input = document.getElementById(inputId);
    if (input) {
        input.type = input.type === 'password' ? 'text' : 'password';
    }
}

// --- API Wrapper Helper ---
async function apiCall(url, options = {}) {
    try {
        const response = await fetch(url, {
            headers: {
                'Content-Type': 'application/json',
                ...options.headers
            },
            ...options
        });
        
        // Handle unauthorized session locks
        if (response.status === 401 && unlockedState) {
            handleLocalLock("Session expired or unauthorized. Locking vault.");
            return null;
        }
        
        return response;
    } catch (error) {
        showToast('Network error, check server connection', 'error');
        console.error(error);
        return null;
    }
}

// --- Vault Status Check ---
async function checkVaultStatus() {
    const res = await apiCall('/api/status');
    if (!res) return;
    
    const data = await res.json();
    
    if (!data.initialized) {
        // Show setup
        setupScreen.classList.remove('hidden');
        loginScreen.classList.add('hidden');
        dashboardLayout.classList.add('hidden');
        unlockedState = false;
        stopInactivityTimer();
    } else if (!data.unlocked) {
        // Show login
        setupScreen.classList.add('hidden');
        loginScreen.classList.remove('hidden');
        dashboardLayout.classList.add('hidden');
        unlockedState = false;
        stopInactivityTimer();
    } else {
        // Unlocked
        setupScreen.classList.add('hidden');
        loginScreen.classList.add('hidden');
        dashboardLayout.classList.remove('hidden');
        
        unlockedState = true;
        totalTimeoutSeconds = data.total_timeout;
        secondsRemaining = data.timeout_left;
        
        startInactivityTimer();
        switchTab('credentials');
    }
}

// --- Inactivity Timer ---
function startInactivityTimer() {
    stopInactivityTimer();
    
    updateTimerDisplay();
    
    sessionTimeoutTimer = setInterval(async () => {
        secondsRemaining--;
        updateTimerDisplay();
        
        if (secondsRemaining <= 0) {
            handleLocalLock("Vault locked automatically due to inactivity.");
        }
        
        // Sync with server every 15 seconds to prevent clock drift issues
        if (secondsRemaining % 15 === 0 && secondsRemaining > 0) {
            syncTimeoutWithServer();
        }
    }, 1000);
}

function stopInactivityTimer() {
    if (sessionTimeoutTimer) {
        clearInterval(sessionTimeoutTimer);
        sessionTimeoutTimer = null;
    }
}

async function syncTimeoutWithServer() {
    const res = await apiCall('/api/status');
    if (res && res.status === 200) {
        const data = await res.json();
        if (!data.unlocked) {
            handleLocalLock("Vault locked on server.");
        } else {
            secondsRemaining = data.timeout_left;
            totalTimeoutSeconds = data.total_timeout;
            updateTimerDisplay();
        }
    }
}

function updateTimerDisplay() {
    if (secondsRemaining <= 0) {
        autoLockTimerText.innerText = "00:00";
        return;
    }
    const mins = Math.floor(secondsRemaining / 60);
    const secs = secondsRemaining % 60;
    autoLockTimerText.innerText = `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function handleLocalLock(msg = "Vault locked.") {
    stopInactivityTimer();
    unlockedState = false;
    dashboardLayout.classList.add('hidden');
    loginScreen.classList.remove('hidden');
    loginTotpContainer.classList.add('hidden');
    document.getElementById('login-pwd').value = '';
    document.getElementById('login-totp').value = '';
    loginSubmitBtn.querySelector('.btn-text').innerText = "Decrypt & Unlock";
    showToast(msg, 'error');
}

// --- Setup Master Password ---
async function evaluateSetupPassword(pwd) {
    if (!pwd) {
        updateStrengthDisplay('setup', 'None', 'gray', 0, '');
        return;
    }
    
    const res = await apiCall('/api/analyze-password', {
        method: 'POST',
        body: JSON.stringify({ password: pwd })
    });
    if (res && res.status === 200) {
        const data = await res.json();
        updateStrengthDisplay('setup', data.strength, data.color, data.entropy, data.suggestions);
    }
}

function updateStrengthDisplay(prefix, strength, colorName, entropy, tips) {
    const bar = document.getElementById(`${prefix}-strength-bar`);
    const label = document.getElementById(`${prefix}-strength-label`);
    const entropyLabel = document.getElementById(`${prefix}-entropy-label`);
    const tipsP = document.getElementById(`${prefix}-strength-tips`);
    
    let colorHex = '#6b7280';
    let width = '0%';
    
    switch (strength) {
        case 'Very Weak':
            colorHex = '#ef4444';
            width = '20%';
            break;
        case 'Weak':
            colorHex = '#ef4444';
            width = '40%';
            break;
        case 'Medium':
            colorHex = '#f59e0b';
            width = '60%';
            break;
        case 'Strong':
            colorHex = '#10b981';
            width = '80%';
            break;
        case 'Excellent':
            colorHex = '#00e5ff';
            width = '100%';
            break;
    }
    
    if (bar) {
        bar.style.width = width;
        bar.style.backgroundColor = colorHex;
    }
    if (label) {
        label.innerText = strength;
        label.style.color = colorHex;
    }
    if (entropyLabel) {
        entropyLabel.innerText = `${entropy} bits`;
    }
    if (tipsP) {
        tipsP.innerText = tips || '';
    }
}

async function handleSetup(event) {
    event.preventDefault();
    const pwd = document.getElementById('setup-pwd').value;
    const pwdConfirm = document.getElementById('setup-pwd-confirm').value;
    
    if (pwd !== pwdConfirm) {
        showToast("Passwords do not match!", "error");
        return;
    }
    
    document.getElementById('setup-spinner').classList.remove('hidden');
    document.getElementById('setup-submit-btn').disabled = true;
    
    const res = await apiCall('/api/setup', {
        method: 'POST',
        body: JSON.stringify({ password: pwd })
    });
    
    document.getElementById('setup-spinner').classList.add('hidden');
    document.getElementById('setup-submit-btn').disabled = false;
    
    if (res && res.status === 200) {
        showToast("Vault successfully created!");
        checkVaultStatus();
    } else if (res) {
        const err = await res.json();
        showToast(err.detail || "Setup failed", "error");
    }
}

// --- Login Flow ---
async function handleLogin(event) {
    event.preventDefault();
    const pwd = document.getElementById('login-pwd').value;
    const totpCode = document.getElementById('login-totp').value;
    
    document.getElementById('login-spinner').classList.remove('hidden');
    document.getElementById('login-submit-btn').disabled = true;
    
    const res = await apiCall('/api/login', {
        method: 'POST',
        body: JSON.stringify({ password: pwd, totp_code: totpCode || null })
    });
    
    document.getElementById('login-spinner').classList.add('hidden');
    document.getElementById('login-submit-btn').disabled = false;
    
    if (!res) return;
    
    if (res.status === 200) {
        document.getElementById('login-pwd').value = '';
        document.getElementById('login-totp').value = '';
        showToast("Vault unlocked successfully!");
        checkVaultStatus();
    } else if (res.status === 401) {
        const data = await res.json();
        if (data.status === '2fa_required') {
            // Show 2FA input
            loginTotpContainer.classList.remove('hidden');
            document.getElementById('login-totp').required = true;
            loginSubmitBtn.querySelector('.btn-text').innerText = "Verify 2FA & Unlock";
            showToast("Master Password accepted. Please enter your 2FA code.", "warning");
        } else {
            showToast(data.detail || "Authentication failed", "error");
        }
    } else {
        const err = await res.json();
        showToast(err.detail || "Login failed", "error");
    }
}

async function handleLock() {
    const res = await apiCall('/api/logout', { method: 'POST' });
    if (res && res.status === 200) {
        handleLocalLock("Vault locked.");
    }
}

// --- Credentials Management ---
async function fetchCredentials() {
    const q = document.getElementById('credential-search').value;
    let url = '/api/credentials';
    if (q) {
        url += `?q=${encodeURIComponent(q)}`;
    }
    
    const res = await apiCall(url);
    if (!res || res.status !== 200) return;
    
    const creds = await res.json();
    renderCredentialsList(creds);
}

async function renderCredentialsList(creds) {
    const container = document.getElementById('credentials-list');
    
    // Update metrics
    document.getElementById('stat-total').innerText = creds.length;
    
    if (creds.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <p>No credentials found. Click "Add Credential" to secure your first account.</p>
            </div>
        `;
        document.getElementById('stat-weak').innerText = 0;
        document.getElementById('stat-breached').innerText = 0;
        return;
    }
    
    container.innerHTML = '';
    let weakCount = 0;
    
    // Process list to identify weak passwords locally in memory
    for (const cred of creds) {
        const entropy = calculateEntropy(cred.password);
        const isWeak = entropy < 50;
        if (isWeak) weakCount++;
        
        const card = document.createElement('div');
        card.className = 'credential-card glassmorphism';
        
        // Build tag HTML
        let tagsHTML = '';
        if (cred.tags && cred.tags.length > 0) {
            tagsHTML = cred.tags.map(t => `<span class="tag-pill">${escapeHTML(t)}</span>`).join('');
        }
        
        card.innerHTML = `
            <div class="card-top">
                <div>
                    <h4 class="service-title">${escapeHTML(cred.service)}</h4>
                    <p class="card-username">${escapeHTML(cred.username || 'No username')}</p>
                </div>
                ${isWeak ? '<span class="badge badge-red" title="Weak Password!">Weak</span>' : ''}
            </div>
            
            <p class="card-notes">${escapeHTML(cred.notes || 'No notes.')}</p>
            
            <div class="tags-container">
                ${tagsHTML}
            </div>
            
            <div class="card-actions">
                <button class="btn-text-only" onclick="openViewDetailsModal(${cred.id})">🔍 View Details</button>
                <div class="card-actions-left">
                    <button class="btn-icon" onclick="copyToClipboard('${escapeJSString(cred.password)}', 'Password')" title="Copy Password">🔑 Copy Pwd</button>
                </div>
            </div>
        `;
        container.appendChild(card);
    }
    
    document.getElementById('stat-weak').innerText = weakCount;
    // We will do breach counts when checked dynamically or keep a local cached session log
}

// Simple entropy calculator (frontend)
function calculateEntropy(pwd) {
    if (!pwd) return 0;
    let pool = 0;
    if (/[a-z]/.test(pwd)) pool += 26;
    if (/[A-Z]/.test(pwd)) pool += 26;
    if (/[0-9]/.test(pwd)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pwd)) pool += 32;
    if (pool === 0) pool = 1;
    return Math.round(pwd.length * Math.log2(pool));
}

// --- Credentials Form Modal (Add / Edit) ---
const credentialModal = document.getElementById('credential-modal');

function openAddCredentialModal() {
    document.getElementById('modal-title').innerText = "Add Credential";
    document.getElementById('modal-submit-text').innerText = "Save Credential";
    document.getElementById('credential-form').reset();
    document.getElementById('cred-id').value = '';
    document.getElementById('cred-password').type = 'password';
    
    credentialModal.classList.remove('hidden');
}

function closeCredentialModal() {
    credentialModal.classList.add('hidden');
}

async function fillWithGeneratedPassword() {
    const length = 18;
    const res = await apiCall('/api/generate-password', {
        method: 'POST',
        body: JSON.stringify({ length, uppercase: true, digits: true, special: true })
    });
    if (res && res.status === 200) {
        const data = await res.json();
        document.getElementById('cred-password').value = data.password;
        // Trigger alert
        showToast("Strong password generated and filled.");
    }
}

async function handleCredentialSubmit(event) {
    event.preventDefault();
    const id = document.getElementById('cred-id').value;
    const service = document.getElementById('cred-service').value;
    const username = document.getElementById('cred-username').value;
    const password = document.getElementById('cred-password').value;
    const tagsInput = document.getElementById('cred-tags').value;
    const notes = document.getElementById('cred-notes').value;
    
    const tags = tagsInput.split(',').map(t => t.trim()).filter(t => t.length > 0);
    
    const payload = { service, username, password, notes, tags };
    
    let url = '/api/credentials';
    let method = 'POST';
    
    if (id) {
        url += `/${id}`;
        method = 'PUT';
    }
    
    const res = await apiCall(url, {
        method: method,
        body: JSON.stringify(payload)
    });
    
    if (res && res.status === 200) {
        showToast(id ? "Credential updated!" : "Credential added successfully!");
        closeCredentialModal();
        fetchCredentials();
        resetSessionTimerLocal();
    } else if (res) {
        const err = await res.json();
        showToast(err.detail || "Failed to save credential", "error");
    }
}

// --- Details View Modal ---
const viewDetailsModal = document.getElementById('view-details-modal');

async function openViewDetailsModal(entry_id) {
    const res = await apiCall('/api/credentials');
    if (!res || res.status !== 200) return;
    
    const creds = await res.json();
    const entry = creds.find(c => c.id === entry_id);
    if (!entry) return;
    
    currentCredentialDetail = entry;
    
    document.getElementById('detail-val-service').innerText = entry.service;
    document.getElementById('detail-val-username').innerText = entry.username || '(None)';
    document.getElementById('detail-val-password').innerText = '••••••••••••••••';
    document.getElementById('detail-val-password-raw').value = entry.password;
    document.getElementById('detail-pwd-show-btn').innerText = 'Show';
    
    document.getElementById('detail-val-notes').innerText = entry.notes || '(No notes saved)';
    document.getElementById('detail-val-created').innerText = entry.created_at;
    document.getElementById('detail-val-updated').innerText = entry.updated_at;
    
    // Render pills
    const tagsContainer = document.getElementById('detail-val-tags');
    if (entry.tags && entry.tags.length > 0) {
        tagsContainer.innerHTML = entry.tags.map(t => `<span class="tag-pill">${escapeHTML(t)}</span>`).join('');
    } else {
        tagsContainer.innerText = '(None)';
    }
    
    // Run strength locally
    const entropy = calculateEntropy(entry.password);
    let strLabel = 'Weak';
    let strColor = 'var(--accent-red)';
    if (entropy >= 80) { strLabel = 'Excellent'; strColor = 'var(--accent-blue)'; }
    else if (entropy >= 65) { strLabel = 'Strong'; strColor = 'var(--accent-green)'; }
    else if (entropy >= 45) { strLabel = 'Medium'; strColor = 'var(--accent-yellow)'; }
    
    const badge = document.getElementById('detail-val-strength-badge');
    badge.innerText = `Strength: ${strLabel}`;
    badge.style.borderColor = strColor;
    badge.style.color = strColor;
    
    document.getElementById('detail-val-entropy').innerText = `${entropy} bits entropy`;
    
    // Clear breach check details
    const breachLabel = document.getElementById('detail-val-breach-status');
    breachLabel.innerText = '';
    breachLabel.className = 'breach-status-label';
    
    // Reset edit button handler
    document.getElementById('detail-btn-edit').onclick = () => {
        closeViewDetailsModal();
        openEditCredentialModal(entry);
    };
    
    viewDetailsModal.classList.remove('hidden');
}

function closeViewDetailsModal() {
    viewDetailsModal.classList.add('hidden');
    currentCredentialDetail = null;
}

function toggleDetailPassword() {
    const label = document.getElementById('detail-val-password');
    const btn = document.getElementById('detail-pwd-show-btn');
    const rawVal = document.getElementById('detail-val-password-raw').value;
    
    if (label.innerText === '••••••••••••••••') {
        label.innerText = rawVal;
        btn.innerText = 'Hide';
    } else {
        label.innerText = '••••••••••••••••';
        btn.innerText = 'Show';
    }
}

async function copyDetailText(elementId, labelName) {
    const val = document.getElementById(elementId).value || document.getElementById(elementId).innerText;
    if (val === '••••••••••••••••') {
        // Copy the raw hidden text
        const raw = document.getElementById('detail-val-password-raw').value;
        copyToClipboard(raw, labelName);
    } else {
        copyToClipboard(val, labelName);
    }
}

async function runBreachCheckOnDetailPassword() {
    const pwd = document.getElementById('detail-val-password-raw').value;
    const statusLabel = document.getElementById('detail-val-breach-status');
    
    statusLabel.innerText = "Querying HaveIBeenPwned API...";
    statusLabel.style.color = 'var(--text-secondary)';
    
    const res = await apiCall('/api/breach-check', {
        method: 'POST',
        body: JSON.stringify({ password: pwd })
    });
    
    if (res && res.status === 200) {
        const data = await res.json();
        if (data.breached) {
            statusLabel.innerText = `⚠️ Breached! Leaked ${data.count.toLocaleString()} times.`;
            statusLabel.style.color = 'var(--accent-red)';
            
            // Log breach count metric cache
            document.getElementById('stat-breached').innerText = parseInt(document.getElementById('stat-breached').innerText) + 1;
        } else {
            statusLabel.innerText = "✅ Secure! Not found in public leak lists.";
            statusLabel.style.color = 'var(--accent-green)';
        }
    } else {
        statusLabel.innerText = "Error contacting breach database.";
        statusLabel.style.color = 'var(--accent-yellow)';
    }
}

function openEditCredentialModal(entry) {
    document.getElementById('modal-title').innerText = "Edit Credential";
    document.getElementById('modal-submit-text').innerText = "Update Credential";
    document.getElementById('cred-id').value = entry.id;
    document.getElementById('cred-service').value = entry.service;
    document.getElementById('cred-username').value = entry.username;
    document.getElementById('cred-password').value = entry.password;
    document.getElementById('cred-tags').value = entry.tags ? entry.tags.join(', ') : '';
    document.getElementById('cred-notes').value = entry.notes;
    document.getElementById('cred-password').type = 'password';
    
    // Insert a delete button in the footer for Edit mode
    const form = document.getElementById('credential-form');
    
    credentialModal.classList.remove('hidden');
}

function editCredentialFromDetailView() {
    // Handled dynamically on detail modal opening
}

// --- Password Generator View ---
function updateSliderValue(val) {
    document.getElementById('gen-length-val').innerText = val;
}

async function triggerPasswordGeneration() {
    const length = parseInt(document.getElementById('gen-length').value);
    const uppercase = document.getElementById('gen-upper').checked;
    const digits = document.getElementById('gen-digits').checked;
    const special = document.getElementById('gen-special').checked;
    
    const res = await apiCall('/api/generate-password', {
        method: 'POST',
        body: JSON.stringify({ length, uppercase, digits, special })
    });
    
    if (res && res.status === 200) {
        const data = await res.json();
        const output = document.getElementById('generator-result');
        output.innerText = data.password;
        
        const strengthLabel = document.getElementById('gen-strength');
        strengthLabel.innerText = data.strength;
        
        let strengthColor = 'var(--accent-green)';
        if (data.strength === 'Weak' || data.strength === 'Very Weak') strengthColor = 'var(--accent-red)';
        else if (data.strength === 'Medium') strengthColor = 'var(--accent-yellow)';
        else if (data.strength === 'Excellent') strengthColor = 'var(--accent-blue)';
        
        strengthLabel.style.color = strengthColor;
        document.getElementById('gen-entropy').innerText = `${data.entropy} bits`;
    }
}

async function copyGeneratedPassword() {
    const pwd = document.getElementById('generator-result').innerText;
    if (pwd && pwd !== '••••••••••••••••') {
        copyToClipboard(pwd, 'Generated Password');
    }
}

// --- Backup & Import View ---
function toggleExportPassphrase(checked) {
    const group = document.getElementById('export-passphrase-group');
    if (checked) {
        group.classList.remove('hidden');
    } else {
        group.classList.add('hidden');
    }
}

async function handleExport() {
    const encrypt = document.getElementById('export-encrypt').checked;
    const passphrase = document.getElementById('export-passphrase').value;
    
    if (encrypt && !passphrase) {
        showToast("Passphrase is required for encrypted exports", "error");
        return;
    }
    
    let url = `/api/backup?encrypt=${encrypt}`;
    if (encrypt) {
        url += `&passphrase=${encodeURIComponent(passphrase)}`;
    }
    
    const res = await apiCall(url);
    if (!res || res.status !== 200) return;
    
    const data = await res.json();
    
    // Save as local JSON file
    const blob = new Blob([JSON.stringify(data, null, 4)], { type: 'application/json' });
    const localUrl = URL.createObjectURL(blob);
    
    const link = document.createElement('a');
    link.href = localUrl;
    link.download = encrypt ? 'vault_backup_encrypted.json' : 'vault_backup_plaintext.json';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(localUrl);
    
    showToast("JSON Vault exported successfully!");
    document.getElementById('export-passphrase').value = '';
    resetSessionTimerLocal();
}

// Drag and drop CSV logic
function setupFileDragAndDrop() {
    const dropArea = document.getElementById('csv-drop-area');
    const input = document.getElementById('csv-file-input');
    const label = document.getElementById('selected-file-name');
    const importBtn = document.getElementById('import-btn');
    
    if (!dropArea) return;
    
    dropArea.addEventListener('click', () => input.click());
    
    ['dragenter', 'dragover'].forEach(eventName => {
        dropArea.addEventListener(eventName, (e) => {
            e.preventDefault();
            dropArea.classList.add('dragover');
        }, false);
    });
    
    ['dragleave', 'drop'].forEach(eventName => {
        dropArea.addEventListener(eventName, (e) => {
            e.preventDefault();
            dropArea.classList.remove('dragover');
        }, false);
    });
    
    dropArea.addEventListener('drop', (e) => {
        const dt = e.dataTransfer;
        const files = dt.files;
        if (files.length > 0) {
            input.files = files;
            handleCSVFileSelected(input);
        }
    });
}

function handleCSVFileSelected(input) {
    const file = input.files[0];
    const label = document.getElementById('selected-file-name');
    const importBtn = document.getElementById('import-btn');
    
    if (file) {
        selectedFile = file;
        label.innerText = `Selected File: ${file.name} (${Math.round(file.size / 1024)} KB)`;
        label.classList.remove('hidden');
        importBtn.disabled = false;
    } else {
        selectedFile = null;
        label.classList.add('hidden');
        importBtn.disabled = true;
    }
}

async function handleImportCSV() {
    if (!selectedFile) return;
    
    const formData = new FormData();
    formData.append('file', selectedFile);
    
    const importBtn = document.getElementById('import-btn');
    importBtn.disabled = true;
    importBtn.querySelector('span').innerText = "Importing...";
    
    try {
        const response = await fetch('/api/import', {
            method: 'POST',
            body: formData
            // note: let browser set multipart content-type boundary
        });
        
        const importBtn = document.getElementById('import-btn');
        importBtn.disabled = false;
        importBtn.querySelector('span').innerText = "Import Credentials";
        
        if (response.status === 401) {
            handleLocalLock("Unauthorized or expired session.");
            return;
        }
        
        if (response.status === 200) {
            const data = await response.json();
            showToast(`CSV Import completed! Imported: ${data.imported}, Failed: ${data.failed}`);
            
            // Reset state
            selectedFile = null;
            document.getElementById('csv-file-input').value = '';
            document.getElementById('selected-file-name').classList.add('hidden');
            importBtn.disabled = true;
            
            resetSessionTimerLocal();
        } else {
            const err = await response.json();
            showToast(err.detail || "Failed to import CSV", "error");
        }
    } catch (error) {
        showToast("Error uploading file", "error");
        console.error(error);
    }
}

// --- Audit Logs View ---
async function fetchAuditLogs() {
    const res = await apiCall('/api/audit-logs');
    if (!res || res.status !== 200) return;
    
    const logs = await res.json();
    const tbody = document.getElementById('audit-logs-table-body');
    tbody.innerHTML = '';
    
    if (logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3" class="text-center">No logs recorded.</td></tr>';
        return;
    }
    
    logs.forEach(log => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td>${escapeHTML(log.timestamp)}</td>
            <td><strong>${escapeHTML(log.action)}</strong></td>
            <td>${escapeHTML(log.details)}</td>
        `;
        tbody.appendChild(tr);
    });
}

// --- Settings Operations ---
async function loadSettingsView() {
    // 1. Get 2FA Status
    const res2fa = await apiCall('/api/security/2fa-status');
    if (res2fa && res2fa.status === 200) {
        const data = await res2fa.json();
        toggle2FAUI(data.enabled);
    }
    
    // 2. Get Timeout Status
    const resTimeout = await apiCall('/api/security/timeout');
    if (resTimeout && resTimeout.status === 200) {
        const data = await resTimeout.json();
        document.getElementById('settings-timeout').value = data.timeout_minutes;
    }
}

function toggle2FAUI(enabled) {
    const disabledBlock = document.getElementById('tfa-disabled-status');
    const enabledBlock = document.getElementById('tfa-enabled-status');
    const setupSection = document.getElementById('tfa-setup-section');
    
    setupSection.classList.add('hidden');
    
    if (enabled) {
        disabledBlock.classList.add('hidden');
        enabledBlock.classList.remove('hidden');
    } else {
        disabledBlock.classList.remove('hidden');
        enabledBlock.classList.add('hidden');
    }
}

async function initiate2FASetup() {
    const res = await apiCall('/api/security/setup-2fa', { method: 'POST' });
    if (!res || res.status !== 200) return;
    
    const data = await res.json();
    
    // QR Code generation via free API (Standard solution)
    const qrImg = document.getElementById('tfa-qrcode-img');
    qrImg.src = `https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=${encodeURIComponent(data.uri)}`;
    
    document.getElementById('tfa-secret-key').innerText = data.secret;
    document.getElementById('tfa-verification-code').value = '';
    
    // Save local setup state
    qrImg.dataset.secret = data.secret;
    
    document.getElementById('tfa-setup-section').classList.remove('hidden');
}

function cancel2FASetup() {
    document.getElementById('tfa-setup-section').classList.add('hidden');
}

async function verifyAndEnable2FA() {
    const code = document.getElementById('tfa-verification-code').value;
    const qrImg = document.getElementById('tfa-qrcode-img');
    const secret = qrImg.dataset.secret;
    
    if (!code || code.length !== 6) {
        showToast("Please enter a valid 6-digit verification code", "error");
        return;
    }
    
    const res = await apiCall('/api/security/enable-2fa', {
        method: 'POST',
        body: JSON.stringify({ secret, code })
    });
    
    if (res && res.status === 200) {
        showToast("TOTP 2FA has been successfully enabled!");
        toggle2FAUI(true);
        resetSessionTimerLocal();
    } else if (res) {
        const err = await res.json();
        showToast(err.detail || "Verification failed", "error");
    }
}

async function disable2FA() {
    const password = document.getElementById('tfa-disable-pwd').value;
    if (!password) {
        showToast("Master Password is required to disable 2FA", "error");
        return;
    }
    
    const res = await apiCall('/api/security/disable-2fa', {
        method: 'POST',
        body: JSON.stringify({ password })
    });
    
    if (res && res.status === 200) {
        showToast("TOTP 2FA has been disabled.");
        document.getElementById('tfa-disable-pwd').value = '';
        toggle2FAUI(false);
        resetSessionTimerLocal();
    } else if (res) {
        const err = await res.json();
        showToast(err.detail || "Failed to disable 2FA", "error");
    }
}

async function evaluateNewPassword(pwd) {
    if (!pwd) {
        updateStrengthDisplay('chg', 'None', 'gray', 0, '');
        return;
    }
    const res = await apiCall('/api/analyze-password', {
        method: 'POST',
        body: JSON.stringify({ password: pwd })
    });
    if (res && res.status === 200) {
        const data = await res.json();
        updateStrengthDisplay('chg', data.strength, data.color, data.entropy, '');
    }
}

async function handleChangePassword(event) {
    event.preventDefault();
    const old_password = document.getElementById('chg-old-pwd').value;
    const new_password = document.getElementById('chg-new-pwd').value;
    const confirm = document.getElementById('chg-new-pwd-confirm').value;
    
    if (new_password !== confirm) {
        showToast("New passwords do not match!", "error");
        return;
    }
    
    const res = await apiCall('/api/security/change-password', {
        method: 'POST',
        body: JSON.stringify({ old_password, new_password })
    });
    
    if (res && res.status === 200) {
        showToast("Master Password changed. Vault successfully re-encrypted!");
        document.getElementById('change-pwd-form').reset();
        updateStrengthDisplay('chg', 'None', 'gray', 0, '');
        resetSessionTimerLocal();
    } else if (res) {
        const err = await res.json();
        showToast(err.detail || "Failed to change password", "error");
    }
}

async function updateTimeout() {
    const minutes = parseInt(document.getElementById('settings-timeout').value);
    if (isNaN(minutes) || minutes < 0) {
        showToast("Timeout must be a non-negative number", "error");
        return;
    }
    
    const res = await apiCall('/api/security/timeout', {
        method: 'POST',
        body: JSON.stringify({ timeout_minutes: minutes })
    });
    
    if (res && res.status === 200) {
        showToast(`Inactivity timeout updated to ${minutes} minutes.`);
        totalTimeoutSeconds = minutes * 60;
        resetSessionTimerLocal();
    } else if (res) {
        const err = await res.json();
        showToast(err.detail || "Failed to update timeout", "error");
    }
}

// Reset Local auto-lock countdown timer on interactions
function resetSessionTimerLocal() {
    if (unlockedState && totalTimeoutSeconds > 0) {
        secondsRemaining = totalTimeoutSeconds;
        updateTimerDisplay();
    }
}

// Detect user interactions to extend session
window.addEventListener('click', resetSessionTimerLocal);
window.addEventListener('keypress', resetSessionTimerLocal);
window.addEventListener('mousemove', resetSessionTimerLocal);

// --- Helpers ---
function escapeHTML(str) {
    if (!str) return '';
    return str.replace(/[&<>'"]/g, 
        tag => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            "'": '&#39;',
            '"': '&quot;'
        }[tag] || tag)
    );
}

function escapeJSString(str) {
    if (!str) return '';
    return str.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/"/g, '\\"');
}
