# Python Password Manager

This is a secure password manager application implemented in Python using Tkinter for the GUI and the cryptography library for encryption.

It features a master password, encrypted vault storage, password generation, clipboard handling, and an auto-lock mechanism.

The code is structured with clear separation of concerns and includes error handling for various edge cases.

## Features

- Master password protection
- Encrypted password vault
- Password generation
- Clipboard integration with auto-clear
- Auto-lock after inactivity
- GUI interface

## Requirements

- Python 3.x
- cryptography library
- tkinter (usually included with Python)

## Installation

1. Install dependencies:
   ```
   pip install cryptography
   ```

2. Run the application:
   ```
   python "python password manager.py"
   ```

## Usage

1. Run the script
2. Set a master password
3. Add, retrieve, edit, or delete accounts
4. Use the generate feature for strong passwords

## Security Notes

- Uses PBKDF2 for key derivation
- Fernet encryption for vault
- HMAC for salt integrity verification
- Auto-lock after 5 minutes of inactivity