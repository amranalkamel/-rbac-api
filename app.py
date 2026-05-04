import jwt
import os
from dotenv import load_dotenv
import logging
import sqlite3
from datetime import datetime, timezone, timedelta
from flask import Flask, request, jsonify, redirect, url_for, render_template, g, session
from flask_bcrypt import Bcrypt
from functools import wraps

app = Flask(__name__)
bcrypt = Bcrypt(app)
load_dotenv()

# --- CONFIGURATION ---
SECRET_KEY = os.environ.get('SECRET_KEY')
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY environment variable is not set. Refusing to start.")

app.config['SECRET_KEY'] = SECRET_KEY
app.config['ALGORITHM'] = 'HS256'
app.config['DATABASE'] = os.environ.get('DATABASE_PATH', 'users.db')

# --- LOGGING ---
logging.basicConfig(
    filename='security.log',
    level=logging.WARNING,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# --- DATABASE HELPERS ---

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(
            app.config['DATABASE'],
            detect_types=sqlite3.PARSE_DECLTYPES
        )
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(error=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

def init_db():
    conn = sqlite3.connect(app.config['DATABASE'])
    c = conn.cursor()

    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            email    TEXT UNIQUE,
            password TEXT NOT NULL,
            role     TEXT NOT NULL DEFAULT 'User'
        )
    ''')

    c.execute('''
        CREATE TABLE IF NOT EXISTS token_blacklist (
            token      TEXT PRIMARY KEY,
            revoked_at TEXT NOT NULL
        )
    ''')

    conn.commit()
    conn.close()

init_db()

# --- JWT VALIDATION DECORATOR (Task 3) ---

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')

        if not token:
            return jsonify({'message': 'Token is missing!'}), 401

        # Task 5: Check blacklist before decoding
        db = get_db()
        row = db.execute(
            'SELECT 1 FROM token_blacklist WHERE token = ?', (token,)
        ).fetchone()
        if row:
            return jsonify({'message': 'Token has been revoked!'}), 401

        try:
            data = jwt.decode(
                token,
                app.config['SECRET_KEY'],
                algorithms=[app.config['ALGORITHM']]
            )
            current_user = data
        except jwt.ExpiredSignatureError:
            return jsonify({'message': 'Token has expired!'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'message': 'Token is invalid!'}), 401

        return f(current_user, *args, **kwargs)
    return decorated

# --- SESSION AUTH GUARD FOR BROWSER VIEWS ---

def login_required_session(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'username' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

# --- ROUTES ---

@app.route('/', methods=['GET'])
def home():
    return redirect(url_for('login'))


# Task 1: Secure Password Storage
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html')

    username = request.form.get('username', '').strip()
    email    = request.form.get('email', '').strip()
    password = request.form.get('password', '').strip()

    if not username or not password or not email:
        return render_template('register.html', error="All fields are required.")

    # bcrypt salt + hash — never stored as plaintext
    hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')

    try:
        db = get_db()
        db.execute(
            'INSERT INTO users (username, email, password, role) VALUES (?,?,?,?)',
            (username, email, hashed_pw, 'User')
        )
        db.commit()
        return redirect(url_for('login'))
    except sqlite3.IntegrityError:
        return render_template('register.html', error="Username or email already exists.")


# Task 2: JWT Issuance
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html')

    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()

    if not username or not password:
        return render_template('login.html', error="Both fields are required.")

    db = get_db()
    row = db.execute(
        'SELECT password, role FROM users WHERE username=?',
        (username,)
    ).fetchone()

    if row and bcrypt.check_password_hash(row['password'], password):
        session['username'] = username
        session['role'] = row['role']

        # Issue JWT containing username and role
        token = jwt.encode(
            {
                'username': username,
                'role': row['role'],
                'exp': datetime.now(timezone.utc) + timedelta(hours=1)
            },
            app.config['SECRET_KEY'],
            algorithm=app.config['ALGORITHM']
        )
        session['token'] = token

        # Return JSON for Postman / API clients
        if request.is_json or request.headers.get('Accept') == 'application/json':
            return jsonify({
                'message': 'Login successful',
                'token': token,
                'username': username,
                'role': row['role']
            })

        # Redirect browser to profile page
        return redirect(url_for('profile', username=username))

    return render_template('login.html', error="Invalid username or password.")


# Task 4: GET /profile — accessible by both User and Admin (JWT-protected API)
@app.route('/profile', methods=['GET'])
@token_required
def api_profile(current_user):
    db = get_db()
    user = db.execute(
        'SELECT username, email, role FROM users WHERE username = ?',
        (current_user['username'],)
    ).fetchone()

    if not user:
        return jsonify({'message': 'User not found.'}), 404

    return jsonify({
        'username': user['username'],
        'email':    user['email'],
        'role':     user['role']
    })


# Browser profile view (session-protected)
@app.route('/profile/<username>')
@login_required_session
def profile(username):
    if session.get('username') != username and session.get('role') != 'Admin':
        return redirect(url_for('profile', username=session['username']))

    db = get_db()
    user = db.execute(
        'SELECT username, email, role FROM users WHERE username=?',
        (username,)
    ).fetchone()

    if not user:
        return "User not found.", 404

    return render_template('profile.html', user=user)


# Task 4: DELETE /user/<username> — Admin only
@app.route('/user/<string:username>', methods=['DELETE'])
@token_required
def delete_user(current_user, username):
    if current_user['role'] != 'Admin':
        # Task 6: Log unauthorized 403 attempt to security.log
        logger.warning(
            f"Unauthorized DELETE attempt on user '{username}' "
            f"by '{current_user['username']}' at {datetime.now(timezone.utc).isoformat()}"
        )
        return jsonify({'message': 'Permission denied!'}), 403

    db = get_db()
    result = db.execute('DELETE FROM users WHERE username = ?', (username,))
    db.commit()

    if result.rowcount == 0:
        return jsonify({'message': f"User '{username}' not found."}), 404

    logger.warning(
        f"Admin '{current_user['username']}' deleted user '{username}'"
    )
    return jsonify({'message': f"User '{username}' deleted successfully."})


# Task 5: Token Revocation — browser logout (clears session + blacklists token)
@app.route('/logout', methods=['POST'])
def logout():
    token = session.pop('token', None)
    session.clear()

    if token:
        db = get_db()
        try:
            db.execute(
                'INSERT OR IGNORE INTO token_blacklist (token, revoked_at) VALUES (?, ?)',
                (token, datetime.now(timezone.utc).isoformat())
            )
            db.commit()
        except Exception as e:
            logger.error(f"Failed to blacklist token: {e}")

    return redirect(url_for('login'))


# Task 5: API logout — for Postman (sends Authorization header, returns JSON)
@app.route('/api/logout', methods=['POST'])
@token_required
def api_logout(current_user):
    token = request.headers.get('Authorization')
    db = get_db()
    try:
        db.execute(
            'INSERT OR IGNORE INTO token_blacklist (token, revoked_at) VALUES (?, ?)',
            (token, datetime.now(timezone.utc).isoformat())
        )
        db.commit()
    except Exception as e:
        logger.error(f"Failed to blacklist token for {current_user['username']}: {e}")

    return jsonify({'message': 'Logged out successfully. Token has been revoked.'})


# Admin-only: promote a user to Admin role
@app.route('/admin/promote/<string:username>', methods=['POST'])
@token_required
def promote_user(current_user, username):
    if current_user['role'] != 'Admin':
        logger.warning(
            f"Unauthorized PROMOTE attempt on '{username}' "
            f"by '{current_user['username']}' at {datetime.now(timezone.utc).isoformat()}"
        )
        return jsonify({'message': 'Permission denied!'}), 403

    db = get_db()
    result = db.execute(
        "UPDATE users SET role = 'Admin' WHERE username = ?", (username,)
    )
    db.commit()

    if result.rowcount == 0:
        return jsonify({'message': f"User '{username}' not found."}), 404

    logger.warning(
        f"Admin '{current_user['username']}' promoted '{username}' to Admin"
    )
    return jsonify({'message': f"User '{username}' promoted to Admin."})


if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(debug=debug_mode)