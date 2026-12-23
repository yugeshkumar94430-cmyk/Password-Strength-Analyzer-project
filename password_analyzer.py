"""Password Strength Analyzer (Python 3.8+, no extra libraries)."""
import getpass
import hashlib
import hmac
import math
import os
import secrets
import sqlite3
import string

DB_FILE = "password_history.db"
COMMON = {"password", "123456", "123456789", "qwerty", "abc123", "111111",
          "iloveyou", "admin", "welcome", "letmein", "monkey", "dragon"}
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789",
             "qwertyuiop", "asdfghjkl", "zxcvbnm")


def analyze(password):
    """Return (score 0-100, rating, entropy in bits, list of tips)."""
    tips = []
    length = len(password)
    score = min(length * 4, 48)
    if length < 12:
        tips.append("Use at least 12 characters.")

    groups = [
        (string.ascii_lowercase, "lowercase letters"),
        (string.ascii_uppercase, "uppercase letters"),
        (string.digits, "numbers"),
        (string.punctuation + " ", "symbols"),
    ]
    pool = 0
    for chars, name in groups:
        if any(c in chars for c in password):
            score += 10
            pool += len(chars)
        else:
            tips.append(f"Add {name}.")

    unique = len(set(password))
    score += min(unique, 12)
    if length and unique / length < 0.6:
        score -= 15
        tips.append("Avoid repeating the same characters.")

    lower = password.lower()
    if any(seq[i:i + 3] in lower or seq[i:i + 3][::-1] in lower
           for seq in SEQUENCES for i in range(len(seq) - 2)):
        score -= 15
        tips.append("Avoid sequences like 'abc', '123' or 'qwe'.")

    # Catch disguises such as P@ssw0rd123!
    plain = lower.translate(str.maketrans("@$01!3", "asoiie"))
    if lower in COMMON or any(w in lower or w in plain
                              for w in COMMON if w.isalpha()):
        score = min(score, 25)
        tips.append("This contains a very common password or word.")

    score = max(0, min(score, 100))
    if length < 8:
        score = min(score, 35)
    rating = ("Weak" if score < 40 else "Moderate" if score < 70
              else "Strong" if score < 90 else "Very strong")
    entropy = length * math.log2(pool) if pool else 0.0
    return score, rating, entropy, tips


def suggest(length=16):
    """Generate a random password using a cryptographically secure source."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+?"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if analyze(candidate)[0] >= 90:
            return candidate


def open_db(path=DB_FILE):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS history "
               "(username TEXT, salt BLOB, hash BLOB)")
    return db


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def is_reused(db, username, password):
    rows = db.execute("SELECT salt, hash FROM history WHERE username = ?",
                      (username,))
    return any(hmac.compare_digest(hash_password(password, s), h)
               for s, h in rows)


def save_password(db, username, password):
    salt = os.urandom(16)
    with db:
        db.execute("INSERT INTO history VALUES (?, ?, ?)",
                   (username, salt, hash_password(password, salt)))


def main():
    print("=== Password Strength Analyzer ===")
    username = input("Username: ").strip() or "guest"
    db = open_db()
    while True:
        password = getpass.getpass("\nPassword (hidden, Enter to quit): ")
        if not password:
            break
        score, rating, entropy, tips = analyze(password)
        print(f"Strength: {rating} ({score}/100)")
        print(f"Estimated entropy (if random): {entropy:.0f} bits")
        for tip in tips:
            print(" -", tip)

        reused = is_reused(db, username, password)
        if reused:
            print("You have used this password before. Choose a new one.")
        if score < 70 or reused:
            print("Suggested alternatives:")
            for _ in range(3):
                print("  ", suggest())
        elif input("Save to history? (y/n): ").lower() == "y":
            save_password(db, username, password)
            print("Saved (only a salted hash is stored).")
    db.close()


if __name__ == "__main__":
    main()
