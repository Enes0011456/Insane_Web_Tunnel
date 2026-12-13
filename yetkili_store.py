#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
yetkili_store.py — ortak yetkili depolama ve şifreleme katmanı

Hem server.py hem db_ayarla.py (ve TUI/API) bu modülü kullanır.
Böylece SQL şeması, PBKDF2 ve Fernet mantığı tek yerde kalır.
"""

import base64,hashlib,hmac,os,secrets,sqlite3

try:
    from cryptography.fernet import Fernet, InvalidToken
except Exception:  # cryptography yoksa düz metin yedeğine düşer
    Fernet = None
    InvalidToken = Exception

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.environ.get('SITE_USERS_DB') or os.path.join(BASE_DIR, 'yetkililer.db')
LEGACY_TXT = os.environ.get('SITE_USERS_FILE') or os.path.join(BASE_DIR, 'yetkililer.txt')
KEY_FILE = os.environ.get('SITE_KEY_FILE') or os.path.join(BASE_DIR, '.yetkili_key')
PBKDF2_ITERATIONS = 240_000
VALID_ROLES = ('user', 'admin')

_fernet_cache = None


# Şifre hash
def hash_password(password):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, PBKDF2_ITERATIONS)
    return f'pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}'


def verify_password(password, stored):
    if not password or not stored:
        return False
    try:
        algo, iterations, salt_hex, hash_hex = stored.split('$')
        if algo != 'pbkdf2_sha256':
            return False
        dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'),
                                 bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


#  Okunabilir (şifreli) şifre kopyası
def _get_fernet():
    global _fernet_cache
    if _fernet_cache is not None:
        return _fernet_cache
    if Fernet is None:
        return None
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, 'wb') as f:
            f.write(secrets.token_bytes(32))
        try:
            os.chmod(KEY_FILE, 0o600)
        except OSError:
            pass
    with open(KEY_FILE, 'rb') as f:
        raw = f.read()[:32].ljust(32, b'\0')
    _fernet_cache = Fernet(base64.urlsafe_b64encode(raw))
    return _fernet_cache


def encrypt_password(password):
    if not password:
        return ''
    if Fernet is None:
        return 'plain$' + password
    return 'fernet$' + _get_fernet().encrypt(password.encode('utf-8')).decode('ascii')


def decrypt_password(token):
    if not token:
        return ''
    if token.startswith('plain$'):
        return token[len('plain$'):]
    if token.startswith('fernet$'):
        if Fernet is None:
            return ''
        try:
            return _get_fernet().decrypt(token[len('fernet$'):].encode('ascii')).decode('utf-8')
        except (InvalidToken, ValueError):
            return ''
    return ''


# Kullanıcı veritabanı 
class UserDB:
    def __init__(self, path=None):
        self.path = os.path.abspath(path or os.environ.get('SITE_USERS_DB') or DEFAULT_DB)
        self._init()

    def connect(self):
        con = sqlite3.connect(self.path, timeout=10)
        con.row_factory = sqlite3.Row
        return con

    def _init(self):
        created = not os.path.exists(self.path)
        con = self.connect()
        try:
            con.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    password_enc TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'user',
                    active INTEGER NOT NULL DEFAULT 1,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT (datetime('now')),
                    last_login TEXT
                )
            ''')
            cols = [r['name'] for r in con.execute('PRAGMA table_info(users)').fetchall()]
            if 'password_enc' not in cols:
                con.execute("ALTER TABLE users ADD COLUMN password_enc TEXT NOT NULL DEFAULT ''")
            con.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)')
            con.commit()

            count = con.execute('SELECT COUNT(*) AS n FROM users').fetchone()['n']
            flag = con.execute("SELECT value FROM meta WHERE key = 'legacy_imported'").fetchone()
            if count == 0 and not flag and os.path.exists(LEGACY_TXT):
                imported = self._import_legacy(con)
                con.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('legacy_imported', ?)",
                            (str(imported),))
                con.commit()
                if imported:
                    print(f'  ✓ {imported} kayıt {LEGACY_TXT} → {os.path.basename(self.path)} aktarıldı.')
        finally:
            con.close()
        if created:
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    @staticmethod
    def _import_legacy(con):
        imported = 0
        try:
            with open(LEGACY_TXT, 'r', encoding='utf-8') as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith('#'):
                        continue
                    parts = line.split(':')
                    if len(parts) < 2:
                        continue
                    username, password = parts[0].strip(), parts[1].strip()
                    role = (parts[2].strip().lower() if len(parts) > 2 else 'user') or 'user'
                    if role not in VALID_ROLES:
                        role = 'user'
                    if not username or not password:
                        continue
                    hashed = password.startswith('pbkdf2_sha256$')
                    pw_hash = password if hashed else hash_password(password)
                    pw_enc = '' if hashed else encrypt_password(password)
                    con.execute(
                        'INSERT OR IGNORE INTO users (username, password_hash, password_enc, role, active) VALUES (?, ?, ?, ?, 1)',
                        (username, pw_hash, pw_enc, role))
                    imported += 1
            con.commit()
        except OSError:
            pass
        return imported

    # ── okuma ──
    def list_users(self, include_inactive=True):
        con = self.connect()
        try:
            q = 'SELECT username, role, active, note, created_at, last_login FROM users'
            if not include_inactive:
                q += ' WHERE active = 1'
            rows = con.execute(q + ' ORDER BY id').fetchall()
            return [{
                'username': r['username'],
                'role': r['role'],
                'active': bool(r['active']),
                'hashed': True,
                'note': r['note'],
                'created_at': r['created_at'],
                'last_login': r['last_login'],
            } for r in rows]
        finally:
            con.close()

    def get(self, username):
        con = self.connect()
        try:
            row = con.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
            return dict(row) if row else None
        finally:
            con.close()

    def count_active_admins(self):
        con = self.connect()
        try:
            return con.execute(
                "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND active = 1"
            ).fetchone()['n']
        finally:
            con.close()

    def get_password(self, username):
        existing = self.get(username)
        return decrypt_password(existing.get('password_enc', '')) if existing else ''

    # ── yazma ──
    def upsert(self, username, password=None, role='user', active=True, note=''):
        existing = self.get(username)
        if existing is None and not password:
            raise ValueError('Yeni kullanıcı için şifre gerekli.')
        if password and len(password) < 4:
            raise ValueError('Şifre en az 4 karakter olmalı.')
        role = role if role in VALID_ROLES else 'user'
        if existing and existing['role'] == 'admin' and existing['active']:
            if (role != 'admin' or not active) and self.count_active_admins() <= 1:
                raise ValueError('Son aktif admin pasife alınamaz / rolü düşürülemez.')
        pw_hash = hash_password(password) if password else existing['password_hash']
        pw_enc = encrypt_password(password) if password else existing.get('password_enc', '')
        self._write(username, pw_hash, pw_enc, role, active, note, existing)

    def set_hashed(self, username, password_hash, role='user', active=True, note=''):
        """Hazır bir hash yazar; plaintext yoksa mevcut okunabilir kopyayı korur."""
        existing = self.get(username)
        if existing is None and not password_hash:
            raise ValueError('Yeni kullanıcı için şifre gerekli.')
        role = role if role in VALID_ROLES else 'user'
        if existing and existing['role'] == 'admin' and existing['active']:
            if (role != 'admin' or not active) and self.count_active_admins() <= 1:
                raise ValueError('Son aktif admin pasife alınamaz / rolü düşürülemez.')
        pw_enc = existing.get('password_enc', '') if existing else ''
        self._write(username, password_hash, pw_enc, role, active, note, existing)

    def update_meta(self, username, role='user', active=True, note=''):
        """Şifreye dokunmadan rol/durum/not günceller."""
        existing = self.get(username)
        if not existing:
            raise ValueError('Kullanıcı bulunamadı.')
        role = role if role in VALID_ROLES else 'user'
        if existing['role'] == 'admin' and existing['active']:
            if (role != 'admin' or not active) and self.count_active_admins() <= 1:
                raise ValueError('Son aktif admin pasife alınamaz / rolü düşürülemez.')
        con = self.connect()
        try:
            con.execute('UPDATE users SET role = ?, active = ?, note = ? WHERE username = ?',
                        (role, 1 if active else 0, note, username))
            con.commit()
        finally:
            con.close()

    def _write(self, username, pw_hash, pw_enc, role, active, note, existing):
        con = self.connect()
        try:
            if existing:
                con.execute(
                    'UPDATE users SET password_hash = ?, password_enc = ?, role = ?, active = ?, note = ? WHERE username = ?',
                    (pw_hash, pw_enc, role, 1 if active else 0, note, username))
            else:
                con.execute(
                    'INSERT INTO users (username, password_hash, password_enc, role, active, note) VALUES (?, ?, ?, ?, ?, ?)',
                    (username, pw_hash, pw_enc, role, 1 if active else 0, note))
            con.commit()
        finally:
            con.close()

    def delete(self, username):
        existing = self.get(username)
        if not existing:
            raise ValueError('Kullanıcı bulunamadı.')
        if existing['role'] == 'admin' and existing['active'] and self.count_active_admins() <= 1:
            raise ValueError('Son aktif admin silinemez. Önce başka bir admin ekleyin.')
        con = self.connect()
        try:
            con.execute('DELETE FROM users WHERE username = ?', (username,))
            con.commit()
        finally:
            con.close()

    def set_active(self, username, active):
        existing = self.get(username)
        if not existing:
            raise ValueError('Kullanıcı bulunamadı.')
        if not active and existing['role'] == 'admin' and existing['active'] and self.count_active_admins() <= 1:
            raise ValueError('Son aktif admin pasife alınamaz.')
        con = self.connect()
        try:
            con.execute('UPDATE users SET active = ? WHERE username = ?', (1 if active else 0, username))
            con.commit()
        finally:
            con.close()

    def touch_login(self, username):
        con = self.connect()
        try:
            con.execute("UPDATE users SET last_login = datetime('now') WHERE username = ?", (username,))
            con.commit()
        finally:
            con.close()

    def sync_readable_password(self, username, password):
        existing = self.get(username)
        if not existing or not verify_password(password, existing['password_hash']):
            return False
        con = self.connect()
        try:
            con.execute('UPDATE users SET password_enc = ? WHERE username = ?',
                        (encrypt_password(password), username))
            con.commit()
        finally:
            con.close()
        return True

    def authenticate(self, username, password):
        """Doğruysa {'username','role'} döndürür; last_login ve okunabilir kopyayı günceller."""
        u = self.get(username)
        if not u or not u['active']:
            return None
        if not verify_password(password, u['password_hash']):
            return None
        self.touch_login(u['username'])
        self.sync_readable_password(u['username'], password)
        return {'username': u['username'], 'role': u['role']}
