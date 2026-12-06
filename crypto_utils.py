"""
Encryption logic. Nothing here touches the database or Flask.
We use Fernet (from the 'cryptography' library): it is safe, and it handles
random IVs, authentication and Base64 for us. Never write your own cipher.
"""
import json
import time
from cryptography.fernet import Fernet


def generate_secret():
    """Make a new secret key that users can use to encrypt/decrypt."""
    return Fernet.generate_key().decode()


def encrypt_message(text, secret, expires_in=None):
    """
    Encrypt text with the secret.
    expires_in = number of seconds the message stays readable (optional).
    The expiry time is placed INSIDE the encrypted data, so the sender
    controls it and nobody can change it without breaking the message.
    """
    expires_at = int(time.time()) + expires_in if expires_in else None
    payload = json.dumps({"text": text, "exp": expires_at})
    token = Fernet(secret.encode()).encrypt(payload.encode())
    return token.decode()


def decrypt_message(ciphertext, secret):
    """Decrypt a message. Raises ValueError with a safe, simple message."""
    try:
        raw = Fernet(secret.encode()).decrypt(ciphertext.encode())
    except Exception:
        # Wrong key, bad key format, or the ciphertext was changed
        raise ValueError("Wrong secret key or corrupted message")

    payload = json.loads(raw)
    if payload["exp"] is not None and time.time() > payload["exp"]:
        raise ValueError("This message has expired")
    return payload["text"]
