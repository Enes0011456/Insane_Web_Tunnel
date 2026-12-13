#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
api_server.py — yetkililer.db için FastAPI yönetim API'si

Başlatma:
    python3 api_server.py                       # 127.0.0.1:8787
    python3 api_server.py --host 0.0.0.0 --port 8787
    python3 api_server.py --show-key            # API anahtarını yazdır

API anahtarı:
    YETKILI_API_KEY ortam değişkeni veya .yetkili_api_key dosyası (otomatik üretilir).
    Her istekte  X-API-Key: <anahtar>  başlığı gönderilmelidir.

Örnek:
    curl -H "X-API-Key: $KEY" http://127.0.0.1:8787/api/users
    curl -X POST -H "X-API-Key: $KEY" -H "Content-Type: application/json" \\
         -d '{"username":"ali","password":"gizli123","role":"user"}' \\
         http://127.0.0.1:8787/api/users

Dokümantasyon: http://127.0.0.1:8787/docs  (anahtar gerektirmez, şema görünümü)
"""

import argparse,hmac,os,secrets,sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from db_ayarla import UserDB, VALID_ROLES, DEFAULT_DB, verify_password, hash_password  # noqa: E402

API_KEY_FILE = os.environ.get('YETKILI_API_KEY_FILE') or os.path.join(BASE_DIR, '.yetkili_api_key')

try:
    from fastapi import FastAPI, Depends, Header, HTTPException, status
    from pydantic import BaseModel
    _FASTAPI_OK = True
except ImportError:
    _FASTAPI_OK = False
    FastAPI = None
    BaseModel = object
    Depends = Header = None


def load_api_key(create=True):
    env_key = os.environ.get('YETKILI_API_KEY', '').strip()
    if env_key:
        return env_key, False
    if os.path.exists(API_KEY_FILE):
        with open(API_KEY_FILE, 'r', encoding='utf-8') as f:
            key = f.read().strip()
        if key:
            return key, False
    if not create:
        return '', False
    key = secrets.token_urlsafe(32)
    with open(API_KEY_FILE, 'w', encoding='utf-8') as f:
        f.write(key + '\n')
    try:
        os.chmod(API_KEY_FILE, 0o600)
    except OSError:
        pass
    return key, True


_db = None


def get_db():
    global _db
    if _db is None:
        _db = UserDB(os.environ.get('SITE_USERS_DB', DEFAULT_DB))
    return _db


if _FASTAPI_OK:

    class UserPayload(BaseModel):
        username: str
        password: str | None = None
        role: str = 'user'
        active: bool = True
        note: str = ''

    class PasswordPayload(BaseModel):
        password: str

    class TogglePayload(BaseModel):
        active: bool | None = None

    app = FastAPI(
        title='Yetkili Veritabanı API',
        description='yetkililer.db üzerinde kullanıcı ekleme, listeleme, silme ve doğrulama API\'si.',
        version='1.0.0',
    )

    def require_key(x_api_key: str | None = Header(default=None, alias='X-API-Key')):
        expected, _ = load_api_key(create=False)
        if not expected:
            raise HTTPException(status_code=503, detail='API anahtarı tanımlı değil.')
        if not x_api_key or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail='Geçersiz veya eksik API anahtarı.',
                headers={'WWW-Authenticate': 'X-API-Key'},
            )
        return True

    def user_to_dict(u, include_password=True):
        db = get_db()
        return {
            'username': u['username'],
            'password': db.get_password(u['username']) if include_password else None,
            'role': u['role'],
            'active': bool(u['active']),
            'note': u['note'],
            'created_at': u['created_at'],
            'last_login': u['last_login'],
        }

    @app.get('/')
    def root():
        return {'service': 'yetkili-db-api', 'docs': '/docs', 'health': '/health'}

    @app.get('/health')
    def health():
        db = get_db()
        return {'ok': True, 'users': len(db.list_users()), 'db': db.path}

    @app.get('/api/users', dependencies=[Depends(require_key)])
    def list_users():
        db = get_db()
        return {'users': [user_to_dict(u) for u in db.list_users()], 'count': len(db.list_users())}

    @app.get('/api/users/{username}', dependencies=[Depends(require_key)])
    def get_user(username: str):
        u = get_db().get(username)
        if not u:
            raise HTTPException(404, 'Kullanıcı bulunamadı.')
        return user_to_dict(u)

    @app.post('/api/users', dependencies=[Depends(require_key)])
    def upsert_user(payload: UserPayload):
        db = get_db()
        username = payload.username.strip()
        if not username or ':' in username or any(c.isspace() for c in username):
            raise HTTPException(400, 'Geçersiz kullanıcı adı.')
        role = payload.role.strip().lower()
        if role not in VALID_ROLES:
            raise HTTPException(400, 'Rol "user" veya "admin" olmalı.')
        try:
            db.upsert(username, payload.password or None, role, payload.active, payload.note)
        except ValueError as e:
            raise HTTPException(400, str(e))
        u = db.get(username)
        return {'ok': True, 'user': user_to_dict(u)}

    @app.delete('/api/users/{username}', dependencies=[Depends(require_key)])
    def delete_user(username: str):
        try:
            get_db().delete(username)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return {'ok': True, 'deleted': username}

    @app.post('/api/users/{username}/password', dependencies=[Depends(require_key)])
    def set_password(username: str, payload: PasswordPayload):
        db = get_db()
        if not db.get(username):
            raise HTTPException(404, 'Kullanıcı bulunamadı.')
        try:
            db.upsert(username, payload.password)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return {'ok': True, 'username': username}

    @app.post('/api/users/{username}/toggle', dependencies=[Depends(require_key)])
    def toggle_user(username: str, payload: TogglePayload | None = None):
        db = get_db()
        u = db.get(username)
        if not u:
            raise HTTPException(404, 'Kullanıcı bulunamadı.')
        new_active = (not u['active']) if (payload is None or payload.active is None) else bool(payload.active)
        try:
            db.set_active(username, new_active)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return {'ok': True, 'username': username, 'active': new_active}

    @app.post('/api/users/{username}/verify', dependencies=[Depends(require_key)])
    def verify(username: str, payload: PasswordPayload):
        db = get_db()
        u = db.get(username)
        if not u:
            raise HTTPException(404, 'Kullanıcı bulunamadı.')
        matches = verify_password(payload.password, u['password_hash'])
        if matches:
            db.sync_readable_password(username, payload.password)
        return {
            'username': username,
            'matches': matches,
            'active': bool(u['active']),
        }

else:
    app = None


def main():
    parser = argparse.ArgumentParser(description='Yetkili DB FastAPI sunucusu')
    parser.add_argument('--host', default=os.environ.get('YETKILI_API_HOST', '127.0.0.1'))
    parser.add_argument('--port', type=int, default=int(os.environ.get('YETKILI_API_PORT', '8787')))
    parser.add_argument('--db', default=os.environ.get('SITE_USERS_DB', DEFAULT_DB), help='Veritabanı yolu')
    parser.add_argument('--show-key', action='store_true', help='API anahtarını yazdır ve çık')
    args = parser.parse_args()

    key, created = load_api_key(create=True)
    if args.show_key:
        print(key)
        return 0

    if not _FASTAPI_OK:
        print('FastAPI/uvicorn kurulu değil. Kurmak için:')
        print('  python3 -m pip install fastapi uvicorn')
        print('  veya proje içi ortamla: ./api_baslat.sh')
        return 1

    os.environ['SITE_USERS_DB'] = os.path.abspath(args.db)
    global _db
    _db = None
    init_db = UserDB(os.environ['SITE_USERS_DB'])

    print()
    print('  Yetkili DB API')
    print(f'  DB       : {init_db.path}')
    print(f'  Anahtar  : {API_KEY_FILE} (chmod 600)')
    if created:
        print(f'  Yeni API anahtarı: {key}')
    print(f'  Adres    : http://{args.host}:{args.port}')
    print(f'  Docs     : http://{args.host}:{args.port}/docs')
    print()

    try:
        import uvicorn
    except ImportError:
        print('uvicorn kurulu değil. Kurmak için:')
        print('  python3 -m pip install fastapi uvicorn')
        return 1
    uvicorn.run(app, host=args.host, port=args.port, log_level='info')
    return 0


if __name__ == '__main__':
    sys.exit(main())
