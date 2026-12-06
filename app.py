import os
import re
import hashlib
import secrets
from functools import wraps

from flask import (
    Flask, Blueprint, request, jsonify, url_for, session,
    render_template, redirect, flash
)
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.security import check_password_hash
from models import insert_user, get_connection
from crypto_utils import generate_secret, encrypt_message, decrypt_message
from dotenv import load_dotenv
load_dotenv()  # Load environment variables from .env file
app = Flask(__name__)
app.secret_key = os.getenv("mailsense_secret_key")
if not app.secret_key:
    raise RuntimeError("mailsense_secret_key environment variable is not set")

# CSRF protection for every POST form (login, register, create/revoke key).
# Any future JSON API route that uses Bearer keys must be exempted with @csrf.exempt
csrf = CSRFProtect(app)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH = 8
MAX_ACTIVE_KEYS = 5          # active keys allowed per user
MAX_KEY_NAME_LENGTH = 80

web = Blueprint('web', __name__)


# ---------------------------------------------------------------- helpers

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            # JSON/API routes get a 401, everything else goes to the login page
            if request.path.startswith('/api/'):
                return jsonify({'error': 'User not logged in'}), 401
            flash("Please log in to continue.", "error")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper


def rows_to_dicts(cursor):
    """Turn cursor results into dicts so templates can use k.name, k.is_active, etc."""
    columns = [col[0] for col in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def generate_api_key():
    """Returns (raw_key, prefix, sha256_hash). Only the prefix and hash are stored."""
    raw_key = "cy_" + secrets.token_urlsafe(32)
    prefix = raw_key[:8]
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    return raw_key, prefix, key_hash


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Security token missing or expired. Refresh the page and try again.'}), 400
    flash("Your form expired or was invalid. Please try again.", "error")
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


# ----------------------------------------------------------------- auth

@app.route("/")
def home():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template("index.html")


@app.route('/login', methods=['GET', 'POST'])
def login():
    # already logged in? no need to see the login page
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        email = (request.form.get('email') or '').strip().lower()
        password = request.form.get('password') or ''

        if not email or not password:
            flash("Email and password are required.", "error")
            return render_template("login.html", email=email), 400

        conn = get_connection()
        if not conn:
            flash("Could not reach the database. Please try again shortly.", "error")
            return render_template("login.html", email=email), 503

        try:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
            user = cursor.fetchone()
        except Exception as e:
            app.logger.error("Login query failed: %s", e)
            flash("Something went wrong. Please try again.", "error")
            return render_template("login.html", email=email), 500
        finally:
            conn.close()

        # same message for "no such user" and "wrong password" so
        # attackers can't tell which emails are registered
        # user row layout assumed: (id, email, password_hash, ...)
        if user is None or not check_password_hash(user[2], password):
            flash("Email or password is incorrect.", "error")
            return render_template("login.html", email=email), 401

        session.clear()  # drop any stale session data
        session['user_id'] = user[0]
        session['email'] = user[1]
        session.permanent = False

        return redirect(url_for('dashboard'))

    return render_template("login.html")


@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        email = (request.form.get('email') or '').strip().lower()
        password = request.form.get('password') or ''
        confirm_password = request.form.get('confirm-password') or ''

        # --- validation: collect every problem so the user sees them all ---
        errors = []
        if not EMAIL_REGEX.match(email):
            errors.append("Please enter a valid email address.")
        if len(password) < MIN_PASSWORD_LENGTH:
            errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
        if password != confirm_password:
            errors.append("Passwords do not match.")

        if errors:
            for err in errors:
                flash(err, "error")
            return render_template("register.html", email=email), 400

        conn = get_connection()
        if not conn:
            flash("Could not reach the database. Please try again shortly.", "error")
            return render_template("register.html", email=email), 503

        try:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM users WHERE email = %s", (email,))
            exists = cursor.fetchone()
        except Exception as e:
            app.logger.error("Register lookup failed: %s", e)
            flash("Something went wrong. Please try again.", "error")
            return render_template("register.html", email=email), 500
        finally:
            conn.close()

        if exists:
            flash("An account with this email already exists.", "error")
            return render_template("register.html", email=email), 409

        try:
            # insert_user() hashes the password internally
            insert_user(email, password)
        except Exception as e:
            app.logger.error("insert_user failed: %s", e)
            flash("Could not create your account. Please try again.", "error")
            return render_template("register.html", email=email), 500

        flash("Account created successfully. You can now log in.", "success")
        return redirect(url_for('login'))

    return render_template("register.html")


@app.route('/logout')
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for('login'))


# ------------------------------------------------------------ dashboard

@app.route("/dashboard")
@login_required
def dashboard():
    user_id = session['user_id']
    keys = []

    conn = get_connection()
    if not conn:
        flash("Could not load your API keys. Please try again shortly.", "error")
    else:
        try:
            cursor = conn.cursor()
            cursor.execute(
                """SELECT id, name, key_prefix, created_at, last_used_at,
                          request_count, is_active
                   FROM api_keys
                   WHERE user_id = %s
                   ORDER BY is_active DESC, created_at DESC""",
                (user_id,),
            )
            keys = rows_to_dicts(cursor)
        except Exception as e:
            app.logger.error("Loading keys failed: %s", e)
            flash("Could not load your API keys. Please try again.", "error")
        finally:
            conn.close()

    return render_template(
        "dashboard.html",
        keys=keys,
        active_count=sum(1 for k in keys if k['is_active']),
        max_keys=MAX_ACTIVE_KEYS,
        new_key=session.pop('new_key', None),   # shown once, then gone
        base_url=request.host_url.rstrip('/'),
    )


# ------------------------------------------------------------- API keys

@web.route('/keys/create', methods=['POST'])
@login_required
def create_key():
    user_id = session['user_id']
    name = (request.form.get('name') or '').strip()

    if not name:
        flash("Give your key a name.", "error")
        return redirect(url_for('dashboard'))
    if len(name) > MAX_KEY_NAME_LENGTH:
        flash(f"Key name must be {MAX_KEY_NAME_LENGTH} characters or fewer.", "error")
        return redirect(url_for('dashboard'))

    conn = get_connection()
    if not conn:
        flash("Could not reach the database. Please try again shortly.", "error")
        return redirect(url_for('dashboard'))

    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT COUNT(*) FROM api_keys WHERE user_id = %s AND is_active = TRUE",
            (user_id,),
        )
        if cursor.fetchone()[0] >= MAX_ACTIVE_KEYS:
            flash(f"You can only have {MAX_ACTIVE_KEYS} active keys. Revoke one first.", "error")
            return redirect(url_for('dashboard'))

        raw_key, prefix, key_hash = generate_api_key()
        cursor.execute(
            "INSERT INTO api_keys (user_id, name, key_prefix, key_hash) VALUES (%s, %s, %s, %s)",
            (user_id, name, prefix, key_hash),
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        app.logger.error("create_key failed: %s", e)
        flash("Could not create the key. Please try again.", "error")
        return redirect(url_for('dashboard'))
    finally:
        conn.close()

    # the raw key is never stored; hand it to the next page load once
    session['new_key'] = raw_key
    flash("API key created. Copy it now, it won't be shown again.", "success")
    return redirect(url_for('dashboard'))


@web.route('/keys/<int:key_id>/revoke', methods=['POST'])
@login_required
def revoke_key(key_id):
    conn = get_connection()
    if not conn:
        flash("Could not reach the database. Please try again shortly.", "error")
        return redirect(url_for('dashboard'))

    try:
        cursor = conn.cursor()
        # user_id in the WHERE clause stops people revoking each other's keys
        cursor.execute(
            "UPDATE api_keys SET is_active = FALSE "
            "WHERE id = %s AND user_id = %s AND is_active = TRUE",
            (key_id, session['user_id']),
        )
        revoked = cursor.rowcount
        conn.commit()
    except Exception as e:
        conn.rollback()
        app.logger.error("revoke_key failed: %s", e)
        flash("Could not revoke the key. Please try again.", "error")
        return redirect(url_for('dashboard'))
    finally:
        conn.close()

    if revoked:
        flash("Key revoked. Apps using it will stop working.", "success")
    else:
        flash("Key not found or already revoked.", "error")
    return redirect(url_for('dashboard'))


app.register_blueprint(web)
from api import init_api
init_api(app, csrf)


if __name__ == "__main__":
    app.run()
