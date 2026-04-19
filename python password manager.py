""" This is a secure password manager application implemented in Python using Tkinter for the GUI and the cryptography library for encryption. 
It features a master password, encrypted vault storage, password generation, clipboard handling, and an auto-lock mechanism. 
The code is structured with clear separation of concerns and includes error handling for various edge cases."""
import os
import json
import base64
import secrets
import string
import hashlib
import hmac
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from pathlib import Path
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, InvalidToken

# ------------------ Configuration ------------------
DATA_FILE = "passwords.dat"
SALT_FILE = "salt.bin"
VAULT_MARKER = b"VALID_VAULT_MARKER_2025"
AUTO_LOCK_TIMEOUT = 300  # seconds (5 minutes)
CLIPBOARD_CLEAR_DELAY = 30  # seconds

# ------------------ Security Utilities ------------------
def generate_salt():
    """Generate a random 16-byte salt for key derivation."""
    return os.urandom(16)

def load_or_create_salt():
    """Load salt from file or create a new one."""
    salt_path = Path(SALT_FILE)
    if salt_path.exists():
        return salt_path.read_bytes()
    salt = generate_salt()
    salt_path.write_bytes(salt)
    return salt

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 32-byte key from master password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390_000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

def derive_hmac_key(master_password: str, salt: bytes) -> bytes:
    """Derive a separate key for HMAC-ing the salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt + b"hmac",  # domain separation
        iterations=390_000,
        backend=default_backend()
    )
    return kdf.derive(master_password.encode())

def compute_salt_hmac(salt: bytes, hmac_key: bytes) -> bytes:
    """Compute HMAC-SHA256 of the salt using the derived HMAC key."""
    # FIXED: use hashlib.sha256 instead of cryptography hash object
    return hmac.new(hmac_key, salt, hashlib.sha256).digest()

def verify_salt_integrity(salt: bytes, expected_hmac: bytes, hmac_key: bytes) -> bool:
    """Verify that the salt file has not been tampered with."""
    computed = compute_salt_hmac(salt, hmac_key)
    return hmac.compare_digest(computed, expected_hmac)

def create_vault_structure(data: dict, salt_hmac: bytes) -> dict:
    """Wrap data with integrity marker and salt HMAC."""
    return {
        "marker": base64.b64encode(VAULT_MARKER).decode(),
        "salt_hmac": base64.b64encode(salt_hmac).decode(),
        "accounts": data
    }

def load_vault(fernet: Fernet) -> tuple[dict | None, str | None]:
    """
    Decrypt and validate the vault file.
    Returns (data_dict, error_message).
    If successful, error_message is None.
    """
    vault_path = Path(DATA_FILE)
    if not vault_path.exists():
        return {}, None  # New vault

    try:
        encrypted = vault_path.read_bytes()
        decrypted = fernet.decrypt(encrypted)
        vault = json.loads(decrypted.decode())

        # Verify marker
        marker = base64.b64decode(vault.get("marker", ""))
        if marker != VAULT_MARKER:
            return None, "Vault integrity check failed (wrong marker)."

        return vault.get("accounts", {}), None

    except InvalidToken:
        return None, "Incorrect master password or corrupted vault."
    except (json.JSONDecodeError, KeyError, ValueError):
        return None, "Vault data is malformed."

def save_vault(accounts: dict, salt_hmac: bytes, fernet: Fernet):
    """Encrypt and atomically write the vault file."""
    vault = create_vault_structure(accounts, salt_hmac)
    plaintext = json.dumps(vault).encode()
    encrypted = fernet.encrypt(plaintext)

    # Atomic write: write to temp file then rename
    temp_path = Path(DATA_FILE + ".tmp")
    try:
        temp_path.write_bytes(encrypted)
        temp_path.replace(DATA_FILE)
    finally:
        if temp_path.exists():
            temp_path.unlink(missing_ok=True)

# ------------------ Password Generator ------------------
def generate_password(length=16, use_upper=True, use_lower=True,
                      use_digits=True, use_symbols=True) -> str:
    """Generate a cryptographically strong random password."""
    chars = ""
    if use_upper:
        chars += string.ascii_uppercase
    if use_lower:
        chars += string.ascii_lowercase
    if use_digits:
        chars += string.digits
    if use_symbols:
        chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"

    if not chars:
        chars = string.ascii_letters + string.digits

    return ''.join(secrets.choice(chars) for _ in range(length))

# ------------------ Clipboard Handling ------------------
def set_clipboard(root: tk.Tk, text: str):
    """
    Copy text to clipboard and schedule clearing after delay.
    Uses the existing Tk root – no extra mainloop.
    """
    try:
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update_idletasks()

        def clear():
            try:
                root.clipboard_clear()
            except Exception:
                pass

        root.after(CLIPBOARD_CLEAR_DELAY * 1000, clear)
    except Exception:
        pass  # Clipboard not available (e.g., headless environment)

# ------------------ Auto-Lock Timer ------------------
class AutoLockManager:
    """Tracks user inactivity and triggers auto-lock callback."""
    def __init__(self, root, timeout_seconds, callback):
        self.root = root
        self.timeout = timeout_seconds * 1000  # ms
        self.callback = callback
        self.timer_id = None
        self._reset_timer()

    def _reset_timer(self):
        if self.timer_id:
            self.root.after_cancel(self.timer_id)
        self.timer_id = self.root.after(self.timeout, self._timeout_reached)

    def _timeout_reached(self):
        self.callback()

    def activity_detected(self, event=None):
        """Call this on any user interaction (key, mouse)."""
        self._reset_timer()

# ------------------ GUI Application ------------------
class PasswordManagerApp:
    """Main GUI application for the password manager."""
    def __init__(self, root, fernet: Fernet, salt_hmac: bytes, accounts: dict):
        """Initialize the password manager application with GUI and data."""
        self.root = root
        self.fernet = fernet
        self.salt_hmac = salt_hmac
        self.accounts = accounts

        self.root.title("🔐 Secure Password Manager")
        self.root.geometry("500x400")
        self.root.resizable(False, False)

        # Auto-lock setup
        self.auto_lock = AutoLockManager(root, AUTO_LOCK_TIMEOUT, self.lock_app)
        self.root.bind("<Key>", self.auto_lock.activity_detected)
        self.root.bind("<Button>", self.auto_lock.activity_detected)
        self.root.bind("<Motion>", self.auto_lock.activity_detected)

        # Build UI
        self.create_widgets()

    def create_widgets(self):
        """Create and layout the main GUI widgets."""
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main_frame, text="Secure Password Manager",
                  font=("TkDefaultFont", 14, "bold")).pack(pady=5)

        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(pady=10)

        ttk.Button(btn_frame, text="➕ Add", command=self.add_password,
                   width=18).grid(row=0, column=0, padx=5, pady=5)
        ttk.Button(btn_frame, text="🔍 Retrieve", command=self.retrieve_password,
                   width=18).grid(row=0, column=1, padx=5, pady=5)
        ttk.Button(btn_frame, text="📋 List", command=self.list_accounts,
                   width=18).grid(row=1, column=0, padx=5, pady=5)
        ttk.Button(btn_frame, text="✏️ Edit", command=self.edit_account,
                   width=18).grid(row=1, column=1, padx=5, pady=5)
        ttk.Button(btn_frame, text="🗑️ Delete", command=self.delete_account,
                   width=18).grid(row=2, column=0, padx=5, pady=5)
        ttk.Button(btn_frame, text="🎲 Generate", command=self.generate_and_show,
                   width=18).grid(row=2, column=1, padx=5, pady=5)
        ttk.Button(btn_frame, text="🔒 Lock", command=self.lock_app,
                   width=18).grid(row=3, column=0, padx=5, pady=5)
        ttk.Button(btn_frame, text="🚪 Exit", command=self.root.quit,
                   width=18).grid(row=3, column=1, padx=5, pady=5)

        # Status bar
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var,
                               relief=tk.SUNKEN, anchor=tk.W)
        status_bar.pack(fill=tk.X, side=tk.BOTTOM, pady=(10, 0))

    def save(self):
        """Persist accounts to encrypted vault."""
        try:
            save_vault(self.accounts, self.salt_hmac, self.fernet)
            self.status("Vault saved.")
        except Exception as e:
            messagebox.showerror("Save Error", f"Failed to save vault: {e}")

    def status(self, msg):
        """Update the status bar with a message."""
        self.status_var.set(msg)
        self.root.update_idletasks()

    def add_password(self):
        """Open a dialog to add a new account with username and password."""
        dialog = tk.Toplevel(self.root)
        dialog.title("Add Account")
        dialog.geometry("350x250")
        dialog.resizable(False, False)
        dialog.grab_set()

        ttk.Label(dialog, text="Account name:").pack(pady=(10,0))
        account_entry = ttk.Entry(dialog, width=30)
        account_entry.pack(pady=5)

        ttk.Label(dialog, text="Username:").pack()
        user_entry = ttk.Entry(dialog, width=30)
        user_entry.pack(pady=5)

        ttk.Label(dialog, text="Password:").pack()
        pass_entry = ttk.Entry(dialog, width=30, show="•")
        pass_entry.pack(pady=5)

        def generate():
            pwd = generate_password()
            pass_entry.delete(0, tk.END)
            pass_entry.insert(0, pwd)

        ttk.Button(dialog, text="Generate Password", command=generate).pack(pady=5)

        def save():
            account = account_entry.get().strip()
            username = user_entry.get().strip()
            password = pass_entry.get()

            if not account:
                messagebox.showwarning("Warning", "Account name is required.")
                return
            if account in self.accounts:
                if not messagebox.askyesno("Overwrite?", f"Account '{account}' exists. Overwrite?"):
                    return

            self.accounts[account] = {"username": username, "password": password}
            self.save()
            dialog.destroy()
            messagebox.showinfo("Success", f"Account '{account}' saved.")
            self.status(f"Added {account}")

        ttk.Button(dialog, text="Save", command=save).pack(pady=10)
        account_entry.focus()

    def retrieve_password(self):
        """Prompt for account name and display credentials, optionally copy password to clipboard."""
        account = simpledialog.askstring("Retrieve", "Enter account name:")
        if not account:
            return
        account = account.strip()

        if account in self.accounts:
            creds = self.accounts[account]
            msg = f"Username: {creds['username']}\nPassword: {creds['password']}"
            if messagebox.askyesno("Credentials", msg + "\n\nCopy password to clipboard?"):
                set_clipboard(self.root, creds['password'])  # FIXED: pass root
                self.status(f"Password for {account} copied to clipboard (clears in {CLIPBOARD_CLEAR_DELAY}s).")
        else:
            messagebox.showerror("Not Found", f"Account '{account}' not found.")

    def list_accounts(self):
        """Display a list of all stored accounts in a new window."""
        if not self.accounts:
            messagebox.showinfo("No Accounts", "No accounts stored.")
            return

        list_win = tk.Toplevel(self.root)
        list_win.title("Stored Accounts")
        list_win.geometry("350x400")
        list_win.grab_set()

        ttk.Label(list_win, text="Accounts (double-click to view)").pack(pady=5)

        listbox = tk.Listbox(list_win, height=15)
        listbox.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        scrollbar = ttk.Scrollbar(listbox)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        listbox.config(yscrollcommand=scrollbar.set)
        scrollbar.config(command=listbox.yview)

        for acc in sorted(self.accounts.keys()):
            listbox.insert(tk.END, acc)

        def on_select(event):
            selection = listbox.curselection()
            if selection:
                acc = listbox.get(selection[0])
                creds = self.accounts[acc]
                detail = f"Account: {acc}\nUsername: {creds['username']}\nPassword: {creds['password']}"
                if messagebox.askyesno("Account Details", detail + "\n\nCopy password to clipboard?"):
                    set_clipboard(self.root, creds['password'])  # FIXED
                    self.status(f"Password for {acc} copied to clipboard.")

        listbox.bind("<Double-Button-1>", on_select)

    def edit_account(self):
        """Open a dialog to edit an existing account's username and password."""
        account = simpledialog.askstring("Edit", "Enter account name to edit:")
        if not account or account not in self.accounts:
            messagebox.showerror("Error", "Account not found.")
            return

        creds = self.accounts[account]

        dialog = tk.Toplevel(self.root)
        dialog.title(f"Edit {account}")
        dialog.geometry("350x250")
        dialog.grab_set()

        ttk.Label(dialog, text=f"Editing: {account}").pack(pady=5)
        ttk.Label(dialog, text="Username:").pack()
        user_entry = ttk.Entry(dialog, width=30)
        user_entry.insert(0, creds['username'])
        user_entry.pack(pady=5)

        ttk.Label(dialog, text="Password:").pack()
        pass_entry = ttk.Entry(dialog, width=30, show="•")
        pass_entry.insert(0, creds['password'])
        pass_entry.pack(pady=5)

        def generate():
            pwd = generate_password()
            pass_entry.delete(0, tk.END)
            pass_entry.insert(0, pwd)

        ttk.Button(dialog, text="Generate New Password", command=generate).pack(pady=5)

        def save():
            new_user = user_entry.get().strip()
            new_pass = pass_entry.get()
            self.accounts[account] = {"username": new_user, "password": new_pass}
            self.save()
            dialog.destroy()
            messagebox.showinfo("Success", f"Account '{account}' updated.")
            self.status(f"Updated {account}")

        ttk.Button(dialog, text="Save Changes", command=save).pack(pady=10)

    def delete_account(self):
        """Prompt for account name and delete it after confirmation."""
        account = simpledialog.askstring("Delete", "Enter account name to delete:")
        if not account:
            return
        if account not in self.accounts:
            messagebox.showerror("Error", "Account not found.")
            return

        if messagebox.askyesno("Confirm Delete", f"Permanently delete '{account}'?"):
            del self.accounts[account]
            self.save()
            self.status(f"Deleted {account}")
            messagebox.showinfo("Deleted", f"Account '{account}' has been deleted.")

    def generate_and_show(self):
        """Generate a random password and optionally copy it to clipboard."""
        pwd = generate_password()
        if messagebox.askyesno("Generated Password", f"Password:\n{pwd}\n\nCopy to clipboard?"):
            set_clipboard(self.root, pwd)  # FIXED
            self.status("Generated password copied to clipboard.")

    def lock_app(self):
        """Return to login screen, clearing sensitive data."""
        if hasattr(self, 'fernet'):
            del self.fernet
        self.root.destroy()
        login_screen()

# ------------------ Login Screen ------------------
def login_screen():
    """Display the master password login screen and handle vault loading/creation."""
    salt = load_or_create_salt()

    def attempt_login():
        """Attempt to unlock the vault with the entered master password."""
        master_password = entry.get()
        if not master_password:
            messagebox.showerror("Error", "Master password cannot be empty.")
            return

        key = derive_key(master_password, salt)
        fernet = Fernet(key)
        hmac_key = derive_hmac_key(master_password, salt)

        vault_exists = Path(DATA_FILE).exists()

        if not vault_exists:
            # New vault: require confirmation
            confirm = simpledialog.askstring("Confirm Master Password",
                                             "Re-enter master password to confirm:",
                                             show="*", parent=login)
            if confirm != master_password:
                messagebox.showerror("Error", "Passwords do not match.")
                return
            salt_hmac = compute_salt_hmac(salt, hmac_key)
            accounts = {}
            save_vault(accounts, salt_hmac, fernet)
            messagebox.showinfo("Setup Complete", "New password vault created.")
        else:
            # Existing vault: verify integrity and load
            try:
                encrypted = Path(DATA_FILE).read_bytes()
                decrypted = fernet.decrypt(encrypted)
                vault = json.loads(decrypted.decode())
                stored_salt_hmac = base64.b64decode(vault["salt_hmac"])
                salt_hmac = stored_salt_hmac  # FIXED: assign before use
            except (InvalidToken, json.JSONDecodeError, KeyError, ValueError):
                messagebox.showerror("Error", "Incorrect master password or corrupted vault.")
                return

            if not verify_salt_integrity(salt, stored_salt_hmac, hmac_key):
                messagebox.showerror("Error", "Salt file tampering detected! Vault may be compromised.")
                return

            accounts, error = load_vault(fernet)
            if error:
                messagebox.showerror("Error", error)
                return

        # Success: launch main app
        login.destroy()
        root = tk.Tk()
        app = PasswordManagerApp(root, fernet, salt_hmac, accounts)
        root.mainloop()

    login = tk.Tk()
    login.title("Master Password")
    login.geometry("350x200")
    login.resizable(False, False)

    ttk.Label(login, text="Enter Master Password", font=("TkDefaultFont", 12)).pack(pady=20)
    entry = ttk.Entry(login, show="•", width=30)
    entry.pack(pady=10)
    entry.focus()

    ttk.Button(login, text="Unlock Vault", command=attempt_login).pack(pady=15)
    login.bind("<Return>", lambda e: attempt_login())
    login.mainloop()

# ------------------ Main ------------------
if __name__ == "__main__":
    login_screen()