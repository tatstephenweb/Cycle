"""
Encrypt / decrypt API.

  /api/v1/*       Bearer API-key auth, 60 requests per minute per key
  /api/sandbox/*  logged-in dashboard users (session cookie + CSRF header)

Both groups share the same handler functions, so the sandbox on the
dashboard behaves exactly like the real API.
"""
import hashlib
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request, session
from werkzeug.exceptions import HTTPException

from models import get_connection
from crypto_utils import generate_secret, encrypt_message, decrypt_message

RATE_LIMIT = 60                      # requests allowed per key...
RATE_WINDOW_SECONDS = 60             # ...per this many seconds
MAX_TEXT_LENGTH = 100_000            # characters of plaintext
MAX_CIPHERTEXT_LENGTH = 1_000_000    # characters of ciphertext
MAX_EXPIRES_IN = 365 * 24 * 3600     # one year, in seconds

api_v1 = Blueprint("api_v1", __name__, url_prefix="/api/v1")
sandbox = Blueprint("sandbox", __name__, url_prefix="/api/sandbox")


# ---------------------------------------------------------------- helpers

def json_error(message, status=400, headers=None):
    response = jsonify({"error": message})
    response.status_code = status
    for name, value in (headers or {}).items():
        response.headers[name] = value
    return response


# One atomic statement: checks the key, counts the request, and keeps a
# per-key fixed window counter in the database. (An in-memory counter would
# not work on Vercel, where each request can hit a different instance.)
RATE_LIMIT_SQL = f"""
    UPDATE api_keys SET
        window_count = CASE WHEN window_start IS NULL
                              OR window_start < NOW() - INTERVAL '{RATE_WINDOW_SECONDS} seconds'
                            THEN 1 ELSE window_count + 1 END,
        window_start = CASE WHEN window_start IS NULL
                              OR window_start < NOW() - INTERVAL '{RATE_WINDOW_SECONDS} seconds'
                            THEN NOW() ELSE window_start END,
        request_count = request_count + 1,
        last_used_at = NOW()
    WHERE key_hash = %s AND is_active = TRUE
    RETURNING user_id, window_count,
              GREATEST(1, CEIL({RATE_WINDOW_SECONDS} - EXTRACT(EPOCH FROM (NOW() - window_start))))::int
"""


def api_key_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            return json_error(
                "Missing API key. Send the header 'Authorization: Bearer YOUR_API_KEY'.", 401
            )

        key_hash = hashlib.sha256(token.encode()).hexdigest()

        conn = get_connection()
        if not conn:
            return json_error("Service temporarily unavailable. Try again shortly.", 503)
        try:
            cursor = conn.cursor()
            cursor.execute(RATE_LIMIT_SQL, (key_hash,))
            row = cursor.fetchone()
            conn.commit()
        except Exception as e:
            conn.rollback()
            current_app.logger.error("API key check failed: %s", e)
            return json_error("Service temporarily unavailable. Try again shortly.", 503)
        finally:
            conn.close()

        if row is None:
            return json_error("Invalid or revoked API key.", 401)

        user_id, window_count, retry_after = row
        if window_count > RATE_LIMIT:
            return json_error(
                f"Rate limit exceeded ({RATE_LIMIT} requests per minute). "
                f"Try again in {retry_after} seconds.",
                429,
                {"Retry-After": str(retry_after)},
            )

        g.user_id = user_id
        return f(*args, **kwargs)
    return wrapper


def session_required(f):
    """For the dashboard sandbox: needs a logged-in session, answers in JSON."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return json_error("Your session has ended. Please log in again.", 401)
        g.user_id = session["user_id"]
        return f(*args, **kwargs)
    return wrapper


# ------------------------------------------------- shared request handlers

def handle_secret():
    return jsonify({"secret_key": generate_secret()})


def handle_encrypt(data):
    if not isinstance(data, dict):
        return json_error("Send a JSON body, e.g. {\"text\": \"...\", \"secret_key\": \"...\"}.")

    text = data.get("text")
    secret = data.get("secret_key")
    expires_in = data.get("expires_in")

    if not isinstance(text, str) or not text:
        return json_error("'text' is required and must be a non-empty string.")
    if len(text) > MAX_TEXT_LENGTH:
        return json_error(f"'text' is too long (max {MAX_TEXT_LENGTH:,} characters).", 413)
    if not isinstance(secret, str) or not secret.strip():
        return json_error("'secret_key' is required. Get one from GET /api/v1/secret.")

    if expires_in is not None:
        # bool is a subclass of int in Python, so reject it explicitly
        if isinstance(expires_in, bool) or not isinstance(expires_in, int) \
                or not 1 <= expires_in <= MAX_EXPIRES_IN:
            return json_error(
                f"'expires_in' must be a whole number of seconds between 1 and {MAX_EXPIRES_IN}."
            )

    try:
        ciphertext = encrypt_message(text, secret.strip(), expires_in)
    except (ValueError, TypeError):
        return json_error("'secret_key' is not a valid secret key.")

    return jsonify({"ciphertext": ciphertext})


def handle_decrypt(data):
    if not isinstance(data, dict):
        return json_error("Send a JSON body, e.g. {\"ciphertext\": \"...\", \"secret_key\": \"...\"}.")

    ciphertext = data.get("ciphertext")
    secret = data.get("secret_key")

    if not isinstance(ciphertext, str) or not ciphertext.strip():
        return json_error("'ciphertext' is required and must be a non-empty string.")
    if len(ciphertext) > MAX_CIPHERTEXT_LENGTH:
        return json_error("'ciphertext' is too long.", 413)
    if not isinstance(secret, str) or not secret.strip():
        return json_error("'secret_key' is required.")

    try:
        text = decrypt_message(ciphertext.strip(), secret.strip())
    except ValueError as e:
        # messages from crypto_utils are safe to show:
        # "Wrong secret key or corrupted message" / "This message has expired"
        return json_error(str(e))

    return jsonify({"text": text})


# ------------------------------------------------------- /api/v1 (API keys)

@api_v1.route("/secret", methods=["GET"])
@api_key_required
def v1_secret():
    return handle_secret()


@api_v1.route("/encrypt", methods=["POST"])
@api_key_required
def v1_encrypt():
    return handle_encrypt(request.get_json(silent=True))


@api_v1.route("/decrypt", methods=["POST"])
@api_key_required
def v1_decrypt():
    return handle_decrypt(request.get_json(silent=True))


# ------------------------------------------- /api/sandbox (dashboard, login)

@sandbox.route("/secret", methods=["GET"])
@session_required
def sandbox_secret():
    return handle_secret()


@sandbox.route("/encrypt", methods=["POST"])
@session_required
def sandbox_encrypt():
    return handle_encrypt(request.get_json(silent=True))


@sandbox.route("/decrypt", methods=["POST"])
@session_required
def sandbox_decrypt():
    return handle_decrypt(request.get_json(silent=True))


# ------------------------------------------------------------------ setup

def init_api(app, csrf):
    """Call once from app.py, after `csrf = CSRFProtect(app)`."""
    csrf.exempt(api_v1)      # Bearer-key requests carry no CSRF token
    app.register_blueprint(api_v1)
    app.register_blueprint(sandbox)   # NOT exempt: needs the X-CSRFToken header

    @app.errorhandler(HTTPException)
    def api_http_errors(e):
        # JSON errors for API paths (404, 405, 500...), normal pages elsewhere
        if request.path.startswith("/api/"):
            return json_error(e.description or e.name, e.code or 500)
        return e
