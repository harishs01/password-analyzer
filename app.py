from flask import Flask, render_template, request
import sqlite3
import bcrypt
import re

app = Flask(__name__)

# Database setup
def init_db():
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS password_history(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        password_hash TEXT
    )
    """)

    conn.commit()
    conn.close()

init_db()

COMMON_PASSWORDS = [
    "123456",
    "password",
    "qwerty",
    "admin",
    "welcome"
]

def analyze_password(password):

    score = 0
    feedback = []

    # Length
    if len(password) >= 12:
        score += 25
        feedback.append("Good password length")
    else:
        feedback.append("Use at least 12 characters")

    # Uppercase
    if re.search(r"[A-Z]", password):
        score += 15
    else:
        feedback.append("Add uppercase letters")

    # Lowercase
    if re.search(r"[a-z]", password):
        score += 15
    else:
        feedback.append("Add lowercase letters")

    # Number
    if re.search(r"\d", password):
        score += 15
    else:
        feedback.append("Add numbers")

    # Special Character
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 15
    else:
        feedback.append("Add special characters")

    # Common password check
    if password.lower() not in COMMON_PASSWORDS:
        score += 15
    else:
        feedback.append("Common password detected")

    # Strength level
    if score < 40:
        strength = "Weak"
    elif score < 70:
        strength = "Medium"
    else:
        strength = "Strong"

    return score, strength, feedback

@app.route("/", methods=["GET", "POST"])
def home():

    result = None

    if request.method == "POST":

        password = request.form["password"]

        score, strength, feedback = analyze_password(password)

        # Store hash
        hashed = bcrypt.hashpw(
            password.encode(),
            bcrypt.gensalt()
        )

        conn = sqlite3.connect("database.db")
        cur = conn.cursor()

        cur.execute(
            "INSERT INTO password_history(password_hash) VALUES(?)",
            (hashed.decode(),)
        )

        conn.commit()
        conn.close()

        result = {
            "score": score,
            "strength": strength,
            "feedback": feedback
        }

    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(debug=True)