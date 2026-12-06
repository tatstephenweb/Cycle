"""Database table for API keys."""
import psycopg2, os, secrets, hashlib
from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import UserMixin

db = SQLAlchemy()

from dotenv import load_dotenv

load_dotenv()   # loads .env when running locally; does nothing on Render/Railway

DATABASE_URL = os.getenv("DATABASE_URL")


def hash_key(raw_key):
    """Turn a raw API key into a SHA-256 hash (this is what we store)."""
    return hashlib.sha256(raw_key.encode()).hexdigest()


def get_connection():
    if not DATABASE_URL:
        print("Error: DATABASE_URL is not set")
        return None
    try:
        return psycopg2.connect(DATABASE_URL, connect_timeout=10)
    except Exception as e:
        print(f"Error: {e}")
        return None

def create_users_table():
    conn = get_connection()
    if conn:
        cursor = conn.cursor()
        try:
            # token_expiry is BIGINT because the code stores a Unix timestamp (int)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            conn.commit()
            print("Table 'users' created successfully.")
        except Exception as e:
            conn.rollback()
            print(f"Error: {e}")
        conn.close()

def create_api_keys_table():
    conn = get_connection()
    if conn:
        cursor = conn.cursor()
        try:
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS api_keys (
                    id            SERIAL PRIMARY KEY,
                    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    name          VARCHAR(80) NOT NULL,
                    key_prefix    VARCHAR(16) NOT NULL,
                    key_hash      CHAR(64) NOT NULL UNIQUE,
                    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    last_used_at  TIMESTAMPTZ,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    is_active     BOOLEAN NOT NULL DEFAULT TRUE
                    )
            ''')
            conn.commit()
            print("Table 'api_keys' created successfully.")
        except Exception as e:
            conn.rollback()
            print(f"Error: {e}")
        conn.close()

def insert_user(email, password):
    user_id = None
    conn = get_connection()
    if conn:
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
            account_exists = cursor.fetchone()
            if account_exists: #CHECK IF THE USER ALREADY EXISTS IN THE DATABASE
                print(f"User with {email} already exists.")
                conn.commit()
                user_id = account_exists[0]

            else:
                #Inserting a new user into the database if he does not exist
                password_hash = generate_password_hash(password)

                cursor.execute('''
                    INSERT INTO users (email, password_hash)
                    VALUES (%s, %s)
                    RETURNING id
                ''', (email, password_hash))
                user_id = cursor.fetchone()[0]
                conn.commit()
                print (user_id)
                print(f"User {email} inserted successfully.")

        except Exception as e:
            conn.rollback()
            print(f"Error: {e}")
        conn.close()

    return user_id

if __name__ == "__main__":
    create_users_table()
    create_api_keys_table()
    insert_user("tatstephen@gmail.com", "wawawawa")
