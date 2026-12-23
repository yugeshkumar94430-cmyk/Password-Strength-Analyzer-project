# Password Strength Analyzer

A command-line tool that rates password strength.

## Features
- Checks length, complexity and uniqueness
- Detects common words and sequences
- Suggests random passwords (`secrets` module)
- Prevents reuse with an SQLite history of salted PBKDF2 hashes

## Run
    python password_analyzer.py

Requires Python 3.8+. No installs needed.

## Concepts
- **Hashing:** passwords are never stored as plain text.
- **Salt:** random data that makes identical passwords hash differently.
- **Entropy:** an upper-bound estimate of how hard a random password is to guess.

Note: this is a learning project. Don't test your real passwords.
