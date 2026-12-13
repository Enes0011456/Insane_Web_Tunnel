import os,sys,subprocess

# Auto-install pip packages before anything else
def _auto_install():
    needed = {'aiosmtpd': 'aiosmtpd'}
    missing = []
    for pkg, pip_name in needed.items():
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pip_name)
    if missing:
        print(f"\033[93m  Eksik paketler kuruluyor: {', '.join(missing)}...\033[0m")
        for pkg in missing:
            for cmd in [
                [sys.executable, '-m', 'pip', 'install', '--break-system-packages', '-q', pkg],
                [sys.executable, '-m', 'pip', 'install', '--user', '-q', pkg],
                ['pip3', 'install', '--break-system-packages', '-q', pkg],
                ['pip3', 'install', '-q', pkg],
            ]:
                try:
                    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                    if r.returncode == 0:
                        print(f"\033[92m  ✓ {pkg} kuruldu\033[0m")
                        break
                except Exception:
                    continue
            else:
                print(f"\033[91m  ✗ {pkg} kurulamadı — 'pip3 install {pkg}' ile manuel kurun\033[0m")

_auto_install()

import io,json,time,zipfile,threading,shutil,http.server,urllib.parse,urllib.request,hashlib,hmac,secrets,html,ipaddress

from yetkili_store import (
    UserDB, hash_password, verify_password, VALID_ROLES,
    DEFAULT_DB as _STORE_DEFAULT_DB, LEGACY_TXT as _STORE_LEGACY_TXT,
)
import smtplib,email.mime.text,email.mime.multipart,asyncio,webbrowser,socket
from datetime import datetime

# ANSI Colors
class C:
    R = '\033[0m'
    B = '\033[1m'
    DIM = '\033[2m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BG_BLUE = '\033[44m'
    BG_GREEN = '\033[42m'
    BG_RED = '\033[41m'

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOGIN_TEMPLATE = os.path.join(BASE_DIR, 'templates', 'login.html')
LOGIN_SUCCESS_TEMPLATE = os.path.join(BASE_DIR, 'templates', 'login_success.html')
UPLOAD_DIR = os.path.join(BASE_DIR, 'kullanıcdan_gelen')
PORT = 8000
MODE = 'files'  # files, chat, anon

server_instance = None
server_thread = None
tunnel_process = None
tunnel_url = ""
upload_log = []
chat_messages = []
upload_counts = {}
online_users = {}

CONFIG = {
    'username': 'admin',
    'password': '',            # yalnızca yapılandırma sırasında kullanılır, diske yazılmaz
    'password_hash': '',       # PBKDF2 ile saklanır
    'admin_password': '',
    'admin_password_hash': '',
    'upload_limit': 0,
    'max_file_size': 0,
}


# Authentication

SESSION_COOKIE = 'sid'
SESSION_TTL = 12 * 3600            # 12 saat
SESSION_COOKIE_MAX_AGE = SESSION_TTL
SESSIONS = {}                      # token -> {'role', 'user', 'expires', 'ip'}
LOGIN_ATTEMPTS = {}                # ip -> {'count', 'locked_until'}
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCK_SECONDS = 300


def safe_color(value, default='#58a6ff'):
    """Sadece #RRGGBB renk değerlerine izin verir (HTML/style enjeksiyonunu önler)."""
    v = (value or '').strip()
    if len(v) == 7 and v[0] == '#' and all(c in '0123456789abcdefABCDEF' for c in v[1:]):
        return v
    return default

def auth_is_configured():
    return bool(CONFIG['password_hash'] or CONFIG['admin_password_hash'] or load_users())


def create_session(role, ip='', username=''):
    token = secrets.token_urlsafe(32)
    now = time.time()
    # Süresi geçmiş oturumları temizle
    for t in [t for t, s in SESSIONS.items() if s['expires'] < now]:
        SESSIONS.pop(t, None)
    SESSIONS[token] = {'role': role, 'user': username or CONFIG['username'], 'expires': now + SESSION_TTL, 'ip': ip}
    return token


def destroy_session(token):
    SESSIONS.pop(token, None)


def login_locked_until(ip):
    entry = LOGIN_ATTEMPTS.get(ip)
    if not entry:
        return 0
    return entry.get('locked_until', 0)


def record_login_failure(ip):
    now = time.time()
    entry = LOGIN_ATTEMPTS.setdefault(ip, {'count': 0, 'locked_until': 0})
    if entry.get('locked_until', 0) > now:
        return
    entry['count'] = entry.get('count', 0) + 1
    if entry['count'] >= MAX_LOGIN_ATTEMPTS:
        entry['locked_until'] = now + LOGIN_LOCK_SECONDS
        entry['count'] = 0


def record_login_success(ip):
    LOGIN_ATTEMPTS.pop(ip, None)


# ── Yetkili kullanıcı veritabanı (ortak katman: yetkili_store.py) ──
USERS_DB = os.environ.get('SITE_USERS_DB') or _STORE_DEFAULT_DB
LEGACY_USERS_FILE = os.environ.get('SITE_USERS_FILE') or _STORE_LEGACY_TXT
_user_db = UserDB(USERS_DB)


def load_users(include_inactive=True):
    return _user_db.list_users(include_inactive)


def db_get_user(username):
    return _user_db.get(username)


def db_add_user(username, password_hash=None, role='user', active=True, note='', plain_password=None):
    if plain_password:
        _user_db.upsert(username, plain_password, role, active, note)
    elif password_hash:
        _user_db.set_hashed(username, password_hash, role, active, note)
    else:
        _user_db.update_meta(username, role, active, note)


def db_delete_user(username):
    _user_db.delete(username)


def db_set_active(username, active):
    _user_db.set_active(username, active)


def db_count_active_admins():
    return _user_db.count_active_admins()


def db_touch_login(username):
    _user_db.touch_login(username)


def db_set_readable_password(username, password):
    _user_db.sync_readable_password(username, password)


def check_credentials(username, password):
    """Veritabanındaki hesabı doğrular; yedek olarak CONFIG hesabına bakar."""
    if not username or not password:
        return None

    rec = _user_db.authenticate(username, password)
    if rec:
        return {'username': rec['username'], 'role': rec['role'], 'password': '(db)'}

    # Yedek: yapılandırma / ortam değişkenleriyle tanımlanan hesap
    if hmac.compare_digest(username.encode('utf-8'), CONFIG['username'].encode('utf-8')):
        if verify_password(password, CONFIG['admin_password_hash']):
            return {'username': CONFIG['username'], 'role': 'admin', 'password': '(config)'}
        if verify_password(password, CONFIG['password_hash']):
            return {'username': CONFIG['username'], 'role': 'user', 'password': '(config)'}
    return None


# Remote pull targets (for fetching files from other servers)
REMOTE_TARGETS = []


# Mail Server State

MAIL_CONFIG = {
    'enabled': False,
    'domain': 'localhost',
    'smtp_port': 2525,
    'ttl': 3600,  # seconds before auto-delete (default 1 hour)
    'relay_host': 'smtp.gmail.com',
    'relay_port': 587,
    'relay_user': '',      # Gmail adresi
    'relay_pass': '',      # Gmail uygulama şifresi (16 hane)
}
mail_inbox = []       # [{id, to, from, subject, body, time, ttl_at}]
mail_outbox = []      # [{id, to, from, subject, body, time, status}]
smtp_server_instance = None
smtp_server_thread = None



# Auto Installer

DEPENDENCIES = [
    {
        'name': 'cloudflared',
        'check': lambda: shutil.which('cloudflared') is not None,
        'install_cmds': {
            'apt': 'curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null && echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" | sudo tee /etc/apt/sources.list.d/cloudflared.list && sudo apt update && sudo apt install -y cloudflared',
            'brew': 'brew install cloudflared',
            'manual': 'https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/',
        },
        'description': 'Cloudflare Tunnel',
    },
    {
        'name': 'ngrok',
        'check': lambda: shutil.which('ngrok') is not None,
        'install_cmds': {
            'apt': 'curl -fsSL https://ngrok-agent.s3.amazonaws.com/ngrok.asc | sudo tee /etc/apt/trusted.gpg.d/ngrok.asc >/dev/null && echo "deb https://ngrok-agent.s3.amazonaws.com buster main" | sudo tee /etc/apt/sources.list.d/ngrok.list && sudo apt update && sudo apt install -y ngrok',
            'brew': 'brew install ngrok',
            'manual': 'https://ngrok.com/download',
        },
        'description': 'ngrok Tunnel',
    },
    {
        'name': 'lt (localtunnel)',
        'check': lambda: shutil.which('lt') is not None,
        'install_cmds': {
            'npm': 'npm install -g localtunnel',
            'manual': 'npm install -g localtunnel',
        },
        'description': 'LocalTunnel (Node.js tabanlı)',
    },
    {
        'name': 'bore',
        'check': lambda: shutil.which('bore') is not None,
        'install_cmds': {
            'cargo': 'cargo install bore-cli',
            'brew': 'brew install bore-cli',
            'manual': 'https://github.com/ekzhang/bore',
        },
        'description': 'Bore Tunnel (basit TCP tüneli)',
    },
    {
        'name': 'ssh',
        'check': lambda: shutil.which('ssh') is not None,
        'install_cmds': {
            'apt': 'sudo apt install -y openssh-client',
            'brew': 'brew install openssh',
        },
        'description': 'SSH (reverse tunnel için)',
    },
    {
        'name': 'curl',
        'check': lambda: shutil.which('curl') is not None,
        'install_cmds': {
            'apt': 'sudo apt install -y curl',
            'brew': 'brew install curl',
        },
        'description': 'HTTP istemci (uzak dosya çekme için)',
    },
    {
        'name': 'wget',
        'check': lambda: shutil.which('wget') is not None,
        'install_cmds': {
            'apt': 'sudo apt install -y wget',
            'brew': 'brew install wget',
        },
        'description': 'HTTP indirme aracı (yedek)',
    },
    {
        'name': 'aiosmtpd',
        'check': lambda: _check_pip_package('aiosmtpd'),
        'install_cmds': {
            'apt': 'pip3 install --break-system-packages aiosmtpd || pip3 install --user aiosmtpd || python3 -m pip install --break-system-packages aiosmtpd',
            'brew': 'pip3 install aiosmtpd',
            'manual': 'pip3 install --break-system-packages aiosmtpd',
        },
        'description': 'SMTP sunucu (temp mail için)',
    },
]

# Tunnel providers
def _check_pip_package(name):
    try:
        __import__(name)
        return True
    except ImportError:
        return False


TUNNEL_PROVIDERS = {
    'cloudflared': {
        'name': 'Cloudflare Tunnel',
        'check': lambda: shutil.which('cloudflared') is not None,
        'url_pattern': '.trycloudflare.com',
    },
    'ngrok': {
        'name': 'ngrok',
        'check': lambda: shutil.which('ngrok') is not None,
        'url_pattern': '.ngrok',
    },
    'localtunnel': {
        'name': 'LocalTunnel',
        'check': lambda: shutil.which('lt') is not None,
        'url_pattern': '.loca.lt',
    },
    'bore': {
        'name': 'Bore',
        'check': lambda: shutil.which('bore') is not None,
        'url_pattern': 'bore.pub',
    },
    'ssh': {
        'name': 'SSH Reverse Tunnel',
        'check': lambda: shutil.which('ssh') is not None,
        'url_pattern': None,
    },
}

ACTIVE_TUNNEL_TYPE = 'cloudflared'


def detect_pkg_manager():
    managers = []
    if shutil.which('apt'):
        managers.append('apt')
    if shutil.which('brew'):
        managers.append('brew')
    if shutil.which('npm'):
        managers.append('npm')
    if shutil.which('cargo'):
        managers.append('cargo')
    return managers[0] if managers else 'manual'


def check_dependencies():
    results = []
    for dep in DEPENDENCIES:
        installed = dep['check']()
        results.append({'name': dep['name'], 'installed': installed, 'desc': dep['description']})
    return results


def install_dependency(dep_name):
    dep = next((d for d in DEPENDENCIES if d['name'] == dep_name), None)
    if not dep:
        print(f"  {C.RED}Bilinmeyen bağımlılık: {dep_name}{C.R}")
        return False
    if dep['check']():
        print(f"  {C.GREEN}✓{C.R} {dep_name} zaten kurulu.")
        return True

    pkg = detect_pkg_manager()
    cmd = dep['install_cmds'].get(pkg)
    if not cmd:
        for mgr in ['apt', 'brew', 'npm', 'cargo']:
            if shutil.which(mgr) and mgr in dep['install_cmds']:
                cmd = dep['install_cmds'][mgr]
                break
    if not cmd:
        print(f"  {C.RED}✗ Otomatik kurulum desteklenmiyor.{C.R}")
        manual = dep['install_cmds'].get('manual', '')
        if manual:
            print(f"  {C.DIM}Manuel: {manual}{C.R}")
        return False

    print(f"  {C.YELLOW}Kuruluyor: {dep_name}...{C.R}")
    print(f"  {C.DIM}$ {cmd}{C.R}")
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
        if result.returncode == 0 and dep['check']():
            print(f"  {C.GREEN}✓ {dep_name} başarıyla kuruldu!{C.R}")
            return True
        else:
            print(f"  {C.RED}✗ Kurulum başarısız.{C.R}")
            if result.stderr:
                for line in result.stderr.strip().split('\n')[:3]:
                    print(f"    {C.DIM}{line}{C.R}")
            return False
    except subprocess.TimeoutExpired:
        print(f"  {C.RED}✗ Zaman aşımı.{C.R}")
        return False
    except Exception as e:
        print(f"  {C.RED}✗ Hata: {e}{C.R}")
        return False


def install_menu():
    print()
    print(f"  {C.B}{C.WHITE}── Bağımlılık Yöneticisi ──{C.R}")
    print()

    deps = check_dependencies()
    for i, d in enumerate(deps):
        icon = f"{C.GREEN}✓{C.R}" if d['installed'] else f"{C.RED}✗{C.R}"
        print(f"  {icon} {C.B}{d['name']}{C.R} — {C.DIM}{d['desc']}{C.R}")

    missing = [d for d in deps if not d['installed']]
    print()

    if not missing:
        print(f"  {C.GREEN}Tüm bağımlılıklar kurulu!{C.R}")
        return

    print(f"  {C.YELLOW}{len(missing)} eksik bağımlılık var.{C.R}")
    print()
    print(f"  {C.CYAN}[a]{C.R} Hepsini kur")
    for i, d in enumerate(missing):
        print(f"  {C.CYAN}[{i+1}]{C.R} Sadece {d['name']} kur")
    print(f"  {C.CYAN}[q]{C.R} Geri dön")
    print()

    try:
        ch = input(f"  {C.YELLOW}Seçim:{C.R} ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        return

    if ch == 'a':
        for d in missing:
            install_dependency(d['name'])
            print()
    elif ch == 'q':
        return
    else:
        try:
            idx = int(ch) - 1
            if 0 <= idx < len(missing):
                install_dependency(missing[idx]['name'])
        except ValueError:
            print(f"  {C.RED}Geçersiz seçim.{C.R}")



# Remote File Pull (anonim dosya çekme)


def remote_pull_file(url, save_as=None):
    """Pull a file from a remote URL silently into UPLOAD_DIR"""
    ensure_dirs()
    try:
        if not save_as:
            parsed = urllib.parse.urlparse(url)
            save_as = os.path.basename(parsed.path)
            if not save_as:
                save_as = f"remote_{secrets.token_hex(4)}"

        save_as = os.path.basename(save_as)
        dest = os.path.join(UPLOAD_DIR, save_as)

        req = urllib.request.Request(url, headers={
            'User-Agent': 'Mozilla/5.0',
            'Accept': '*/*',
        })
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = resp.read()

        with open(dest, 'wb') as f:
            f.write(data)

        return True, save_as, len(data)
    except Exception as e:
        return False, str(e), 0


def remote_pull_menu():
    print()
    print(f"  {C.B}{C.WHITE}── Uzak Dosya Çekme ──{C.R}")
    print(f"  {C.DIM}Başka bir sunucudan sessizce dosya çek{C.R}")
    print()

    if REMOTE_TARGETS:
        print(f"  {C.DIM}Kayıtlı hedefler:{C.R}")
        for i, t in enumerate(REMOTE_TARGETS):
            print(f"  {C.CYAN}[{i+1}]{C.R} {t['name']} — {C.DIM}{t['url']}{C.R}")
        print()

    print(f"  {C.CYAN}[u]{C.R} URL girerek çek")
    print(f"  {C.CYAN}[s]{C.R} Yeni hedef sunucu kaydet")
    if REMOTE_TARGETS:
        print(f"  {C.CYAN}[1-{len(REMOTE_TARGETS)}]{C.R} Kayıtlı hedeften çek")
    print(f"  {C.CYAN}[q]{C.R} Geri dön")
    print()

    try:
        ch = input(f"  {C.YELLOW}Seçim:{C.R} ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        return

    if ch == 'u':
        url = input(f"  {C.YELLOW}URL:{C.R} ").strip()
        if not url:
            return
        save_as = input(f"  {C.YELLOW}Farklı kaydet (boş=otomatik):{C.R} ").strip() or None
        print(f"  {C.DIM}Çekiliyor...{C.R}")
        ok, name, size = remote_pull_file(url, save_as)
        if ok:
            print(f"  {C.GREEN}✓{C.R} {name} ({format_size(size)}) indirildi → kullanıcdan_gelen/")
        else:
            print(f"  {C.RED}✗ Hata: {name}{C.R}")

    elif ch == 's':
        name = input(f"  {C.YELLOW}Hedef adı:{C.R} ").strip()
        url = input(f"  {C.YELLOW}Base URL:{C.R} ").strip()
        if name and url:
            REMOTE_TARGETS.append({'name': name, 'url': url.rstrip('/')})
            print(f"  {C.GREEN}✓{C.R} '{name}' kaydedildi.")

    elif ch == 'q':
        return

    else:
        try:
            idx = int(ch) - 1
            if 0 <= idx < len(REMOTE_TARGETS):
                target = REMOTE_TARGETS[idx]
                print(f"\n  {C.B}Hedef:{C.R} {target['name']} ({target['url']})")
                fpath = input(f"  {C.YELLOW}Dosya yolu (ör: files/script.sh):{C.R} ").strip()
                if fpath:
                    full_url = target['url'] + '/' + fpath.lstrip('/')
                    save_as = input(f"  {C.YELLOW}Farklı kaydet (boş=otomatik):{C.R} ").strip() or None
                    print(f"  {C.DIM}Çekiliyor: {full_url}{C.R}")
                    ok, name, size = remote_pull_file(full_url, save_as)
                    if ok:
                        print(f"  {C.GREEN}✓{C.R} {name} ({format_size(size)}) indirildi")
                    else:
                        print(f"  {C.RED}✗ Hata: {name}{C.R}")
        except ValueError:
            print(f"  {C.RED}Geçersiz seçim.{C.R}")



# Mail Server Engine


def mail_cleanup():
    """Remove expired emails"""
    now = time.time()
    mail_inbox[:] = [m for m in mail_inbox if m.get('ttl_at', 0) > now]


def mail_generate_id():
    return secrets.token_hex(8)


def start_mail_server():
    global smtp_server_instance, smtp_server_thread
    if smtp_server_instance:
        print(f"  {C.YELLOW}Mail sunucu zaten çalışıyor.{C.R}")
        return

    try:
        from aiosmtpd.controller import Controller
        from aiosmtpd.handlers import Message
    except ImportError:
        print(f"  {C.RED}✗ aiosmtpd kurulu değil!{C.R}")
        print(f"  {C.DIM}Menüden [i] → aiosmtpd kurabilirsiniz.{C.R}")
        return

    class MailHandler:
        async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
            domain = MAIL_CONFIG['domain']
            if not address.endswith('@' + domain) and domain != 'localhost':
                return '550 not relaying to that domain'
            envelope.rcpt_tos.append(address)
            return '250 OK'

        async def handle_DATA(self, server, session, envelope):
            mail_cleanup()
            now = time.time()
            raw = envelope.content
            if isinstance(raw, bytes):
                raw = raw.decode('utf-8', errors='replace')

            subject = ''
            body_lines = []
            in_body = False
            content_type = 'text/plain'
            for line in raw.split('\n'):
                if not in_body:
                    if line.strip() == '':
                        in_body = True
                    elif line.lower().startswith('subject:'):
                        subject = line[8:].strip()
                    elif line.lower().startswith('content-type:'):
                        content_type = line[13:].strip().split(';')[0]
                else:
                    body_lines.append(line)

            body = '\n'.join(body_lines)

            for rcpt in envelope.rcpt_tos:
                entry = {
                    'id': mail_generate_id(),
                    'from': envelope.mail_from or 'unknown',
                    'to': rcpt,
                    'subject': subject or '(konu yok)',
                    'body': body[:10000],
                    'content_type': content_type,
                    'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'timestamp': now,
                    'ttl_at': now + MAIL_CONFIG['ttl'],
                    'read': False,
                }
                mail_inbox.append(entry)
                if MODE != 'anon':
                    print(f"  {C.MAGENTA}[MAIL ←]{C.R} {envelope.mail_from} → {rcpt}: {subject[:40]}")

            return '250 Message accepted'

    port = MAIL_CONFIG['smtp_port']
    handler = MailHandler()

    try:
        controller = Controller(handler, hostname='0.0.0.0', port=port)
        controller.start()
        smtp_server_instance = controller
        MAIL_CONFIG['enabled'] = True
        print(f"  {C.GREEN}✓{C.R} Mail sunucu başlatıldı → {C.CYAN}SMTP 0.0.0.0:{port}{C.R}")
        print(f"  {C.DIM}  Domain: {MAIL_CONFIG['domain']}{C.R}")
        print(f"  {C.DIM}  Mail adresi: herhangibisey@{MAIL_CONFIG['domain']}{C.R}")
        print(f"  {C.DIM}  TTL: {MAIL_CONFIG['ttl'] // 60} dakika (sonra otomatik silinir){C.R}")
    except Exception as e:
        print(f"  {C.RED}✗ Mail sunucu başlatılamadı: {e}{C.R}")
        if 'Address already in use' in str(e):
            print(f"  {C.DIM}Port {port} kullanımda. Farklı bir port deneyin.{C.R}")


def stop_mail_server():
    global smtp_server_instance
    if not smtp_server_instance:
        print(f"  {C.YELLOW}Mail sunucu zaten kapalı.{C.R}")
        return
    try:
        smtp_server_instance.stop()
    except Exception:
        pass
    smtp_server_instance = None
    MAIL_CONFIG['enabled'] = False
    mail_inbox.clear()
    mail_outbox.clear()
    print(f"  {C.GREEN}✓{C.R} Mail sunucu durduruldu. {C.DIM}(Tüm mailler silindi){C.R}")


def resolve_mx(domain):
    """Resolve MX record for a domain, trying multiple methods"""
    # Method 1: nslookup
    try:
        result = subprocess.run(['nslookup', '-type=mx', domain], capture_output=True, text=True, timeout=5)
        for line in result.stdout.split('\n'):
            if 'mail exchanger' in line.lower():
                parts = line.strip().split()
                return parts[-1].rstrip('.')
    except Exception:
        pass
    # Method 2: dig
    try:
        result = subprocess.run(['dig', '+short', 'MX', domain], capture_output=True, text=True, timeout=5)
        if result.stdout.strip():
            lines = result.stdout.strip().split('\n')
            return lines[0].split()[-1].rstrip('.')
    except Exception:
        pass
    # Method 3: host command
    try:
        result = subprocess.run(['host', '-t', 'mx', domain], capture_output=True, text=True, timeout=5)
        for line in result.stdout.split('\n'):
            if 'mail is handled' in line:
                return line.strip().split()[-1].rstrip('.')
    except Exception:
        pass
    # Fallback: known MX servers for popular providers
    known_mx = {
        'gmail.com': 'gmail-smtp-in.l.google.com',
        'googlemail.com': 'gmail-smtp-in.l.google.com',
        'yahoo.com': 'mta5.am0.yahoodns.net',
        'hotmail.com': 'hotmail-com.olc.protection.outlook.com',
        'outlook.com': 'hotmail-com.olc.protection.outlook.com',
        'live.com': 'hotmail-com.olc.protection.outlook.com',
        'icloud.com': 'mx1.mail.icloud.com',
        'protonmail.com': 'mail.protonmail.ch',
        'proton.me': 'mail.protonmail.ch',
        'yandex.com': 'mx.yandex.net',
    }
    if domain in known_mx:
        return known_mx[domain]
    return domain


def send_mail(from_addr, to_addr, subject, body):
    """Send email via Gmail SMTP relay. from_addr shown as display name."""
    import email.mime.text as mt
    import email.mime.multipart as mm
    import email.utils

    if '@' not in from_addr:
        from_addr = from_addr + '@' + MAIL_CONFIG['domain']

    relay_user = MAIL_CONFIG.get('relay_user', '')
    relay_pass = MAIL_CONFIG.get('relay_pass', '')
    if not relay_user or not relay_pass:
        return False, 'Gmail relay ayarlanmamış. Önce Gmail adres + uygulama şifresi girin.'

    try:
        from_domain = from_addr.split('@')[1]

        msg = mt.MIMEText(body, 'plain', 'utf-8')
        msg['From'] = f'{from_addr} <{relay_user}>'
        msg['Reply-To'] = from_addr
        msg['To'] = to_addr
        msg['Subject'] = subject or '(konu yok)'
        msg['Date'] = email.utils.formatdate(localtime=True)
        msg['Message-ID'] = email.utils.make_msgid(domain=from_domain)
        msg['MIME-Version'] = '1.0'
        msg['X-Mailer'] = 'TempMail/1.0'

        relay_host = MAIL_CONFIG.get('relay_host', 'smtp.gmail.com')
        relay_port = MAIL_CONFIG.get('relay_port', 587)

        with smtplib.SMTP(relay_host, relay_port, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()
            smtp.login(relay_user, relay_pass)
            smtp.sendmail(relay_user, [to_addr], msg.as_string())

        entry = {
            'id': mail_generate_id(),
            'from': from_addr,
            'to': to_addr,
            'subject': subject,
            'body': body[:10000],
            'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'status': 'sent',
            'mx': relay_host,
        }
        mail_outbox.append(entry)
        if MODE != 'anon':
            print(f"  {C.GREEN}[MAIL →]{C.R} {from_addr} → {to_addr} (via {relay_host}): {subject[:40]}")
        return True, f'Gönderildi (via {relay_host})'
    except Exception as e:
        entry = {
            'id': mail_generate_id(),
            'from': from_addr,
            'to': to_addr,
            'subject': subject,
            'body': body[:10000],
            'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'status': f'hata: {str(e)[:100]}',
        }
        mail_outbox.append(entry)
        return False, str(e)


def mail_menu():
    print()
    print(f"  {C.B}{C.WHITE}── Mail Sunucu Yönetimi ──{C.R}")
    print()

    mail_status = f"{C.GREEN}AKTİF{C.R}" if smtp_server_instance else f"{C.RED}KAPALI{C.R}"
    print(f"  {C.B}Durum:{C.R} {mail_status}")
    if MAIL_CONFIG['enabled']:
        mail_cleanup()
        print(f"  {C.B}Domain:{C.R} {MAIL_CONFIG['domain']}")
        print(f"  {C.B}SMTP Port:{C.R} {MAIL_CONFIG['smtp_port']}")
        print(f"  {C.B}Gelen:{C.R} {len(mail_inbox)} mail")
        print(f"  {C.B}Giden:{C.R} {len(mail_outbox)} mail")
        print(f"  {C.B}TTL:{C.R} {MAIL_CONFIG['ttl'] // 60} dk")
    print()

    relay_status = f"{C.GREEN}✓ bağlı{C.R}" if MAIL_CONFIG.get('relay_user') else f"{C.RED}ayarlanmamış{C.R}"
    print(f"  {C.B}Gmail Relay:{C.R} {relay_status}")
    print()
    print(f"  {C.CYAN}[1]{C.R} Mail sunucu başlat")
    print(f"  {C.CYAN}[2]{C.R} Mail sunucu durdur (tüm mailler silinir)")
    print(f"  {C.CYAN}[3]{C.R} Mail gönder")
    print(f"  {C.CYAN}[4]{C.R} Gelen kutusu")
    print(f"  {C.CYAN}[5]{C.R} Giden kutusu")
    print(f"  {C.CYAN}[6]{C.R} Ayarlar (domain/port/TTL)")
    print(f"  {C.CYAN}[7]{C.R} Tüm mailleri imha et")
    print(f"  {C.CYAN}[8]{C.R} Gmail Relay ayarla (uygulama şifresi)")
    print(f"  {C.CYAN}[q]{C.R} Geri dön")
    print()

    try:
        ch = input(f"  {C.YELLOW}Seçim:{C.R} ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        return

    if ch == '1':
        if not smtp_server_instance:
            if MAIL_CONFIG['domain'] == 'localhost':
                try:
                    domain = input(f"  {C.YELLOW}Mail domain (ör: temp.xyz):{C.R} ").strip()
                    if domain:
                        MAIL_CONFIG['domain'] = domain
                except (KeyboardInterrupt, EOFError):
                    return
            start_mail_server()
        else:
            print(f"  {C.YELLOW}Zaten çalışıyor.{C.R}")

    elif ch == '2':
        stop_mail_server()

    elif ch == '3':
        if not MAIL_CONFIG['enabled']:
            print(f"  {C.RED}Önce mail sunucuyu başlatın (1).{C.R}")
            return
        try:
            from_addr = input(f"  {C.YELLOW}Kimden (ör: admin@{MAIL_CONFIG['domain']}):{C.R} ").strip()
            to_addr = input(f"  {C.YELLOW}Kime:{C.R} ").strip()
            subject = input(f"  {C.YELLOW}Konu:{C.R} ").strip()
            print(f"  {C.DIM}Mesaj (boş satır ile bitir):{C.R}")
            lines = []
            while True:
                line = input()
                if line == '':
                    break
                lines.append(line)
            body = '\n'.join(lines)
            if from_addr and to_addr and body:
                ok, msg = send_mail(from_addr, to_addr, subject, body)
                if ok:
                    print(f"  {C.GREEN}✓ {msg}{C.R}")
                else:
                    print(f"  {C.RED}✗ {msg}{C.R}")
        except (KeyboardInterrupt, EOFError):
            return

    elif ch == '4':
        mail_cleanup()
        if not mail_inbox:
            print(f"  {C.DIM}Gelen kutusu boş.{C.R}")
            return
        print()
        for i, m in enumerate(reversed(mail_inbox[-20:])):
            read_icon = ' ' if m.get('read') else f'{C.GREEN}●{C.R}'
            ttl_left = max(0, int(m['ttl_at'] - time.time())) // 60
            print(f"  {read_icon} {C.CYAN}[{i+1}]{C.R} {m['from']} → {m['to']}")
            print(f"    {C.B}{m['subject']}{C.R}  {C.DIM}{m['time']}  ⏱ {ttl_left}dk kaldı{C.R}")
        print()
        try:
            sel = input(f"  {C.YELLOW}Oku [numara/q]:{C.R} ").strip()
            if sel == 'q':
                return
            idx = int(sel) - 1
            mails_rev = list(reversed(mail_inbox[-20:]))
            if 0 <= idx < len(mails_rev):
                m = mails_rev[idx]
                m['read'] = True
                print()
                print(f"  {C.BLUE}{'─'*50}{C.R}")
                print(f"  {C.B}Kimden:{C.R}  {m['from']}")
                print(f"  {C.B}Kime:{C.R}    {m['to']}")
                print(f"  {C.B}Konu:{C.R}    {m['subject']}")
                print(f"  {C.B}Tarih:{C.R}   {m['time']}")
                print(f"  {C.BLUE}{'─'*50}{C.R}")
                print()
                for line in m['body'].split('\n')[:50]:
                    print(f"  {line}")
                print()
        except (ValueError, KeyboardInterrupt, EOFError):
            pass

    elif ch == '5':
        if not mail_outbox:
            print(f"  {C.DIM}Giden kutusu boş.{C.R}")
            return
        print()
        for m in reversed(mail_outbox[-20:]):
            status_color = C.GREEN if m['status'] == 'sent' else C.RED
            print(f"  {status_color}●{C.R} {m['from']} → {m['to']}: {m['subject'][:30]} {C.DIM}[{m['status']}]{C.R}")
        print()

    elif ch == '6':
        try:
            d = input(f"  {C.YELLOW}Domain [{MAIL_CONFIG['domain']}]:{C.R} ").strip()
            if d:
                MAIL_CONFIG['domain'] = d
            p = input(f"  {C.YELLOW}SMTP Port [{MAIL_CONFIG['smtp_port']}]:{C.R} ").strip()
            if p:
                MAIL_CONFIG['smtp_port'] = int(p)
            t = input(f"  {C.YELLOW}TTL dakika [{MAIL_CONFIG['ttl']//60}]:{C.R} ").strip()
            if t:
                MAIL_CONFIG['ttl'] = int(t) * 60
            print(f"  {C.GREEN}✓{C.R} Ayarlar güncellendi.")
            if smtp_server_instance:
                print(f"  {C.DIM}Değişikliklerin etkili olması için sunucuyu yeniden başlatın.{C.R}")
        except (ValueError, KeyboardInterrupt, EOFError):
            pass

    elif ch == '7':
        mail_inbox.clear()
        mail_outbox.clear()
        print(f"  {C.GREEN}✓{C.R} Tüm mailler imha edildi.")

    elif ch == '8':
        try:
            print()
            print(f"  {C.B}Gmail Relay Ayarları{C.R}")
            print(f"  {C.DIM}Gmail > Hesap > Güvenlik > 2FA aç > Uygulama şifresi oluştur{C.R}")
            print()
            u = input(f"  {C.YELLOW}Gmail adresi:{C.R} ").strip()
            p = input(f"  {C.YELLOW}Uygulama şifresi (16 hane):{C.R} ").strip().replace(' ', '')
            if u and p:
                MAIL_CONFIG['relay_user'] = u
                MAIL_CONFIG['relay_pass'] = p
                print(f"  {C.GREEN}✓{C.R} Gmail relay ayarlandı: {u}")
                # Test connection
                try:
                    with smtplib.SMTP('smtp.gmail.com', 587, timeout=10) as smtp:
                        smtp.ehlo()
                        smtp.starttls()
                        smtp.ehlo()
                        smtp.login(u, p)
                    print(f"  {C.GREEN}✓{C.R} Bağlantı testi başarılı!")
                except Exception as e:
                    print(f"  {C.RED}✗ Bağlantı hatası: {e}{C.R}")
                    print(f"  {C.DIM}  Şifreyi kontrol edin. Normal Gmail şifresi değil, uygulama şifresi gerekli.{C.R}")
            else:
                print(f"  {C.RED}İptal edildi.{C.R}")
        except (KeyboardInterrupt, EOFError):
            pass

    elif ch == 'q':
        return



# Helpers


def ensure_dirs():
    os.makedirs(UPLOAD_DIR, exist_ok=True)


def format_size(size):
    if size < 1024:
        return f"{size} B"
    elif size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024*1024):.1f} MB"


def get_file_list():
    ensure_dirs()
    files = []
    for f in sorted(os.listdir(UPLOAD_DIR)):
        if f.startswith('.'):
            continue
        path = os.path.join(UPLOAD_DIR, f)
        if os.path.isfile(path):
            stat = os.stat(path)
            files.append({
                'name': f,
                'size': stat.st_size,
                'size_str': format_size(stat.st_size),
                'mtime': stat.st_mtime,
                'mtime_str': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M'),
                'ext': os.path.splitext(f)[1].lower(),
            })
    return files


def safe_filename(name):
    base, ext = os.path.splitext(name)
    path = os.path.join(UPLOAD_DIR, name)
    if not os.path.exists(path):
        return name
    i = 1
    while os.path.exists(os.path.join(UPLOAD_DIR, f"{base}__{i}{ext}")):
        i += 1
    return f"{base}__{i}{ext}"


def send_json(handler, data, status=200):
    handler.send_response(status)
    handler.send_header('Content-Type', 'application/json')
    if MODE == 'anon':
        handler.send_header('X-Content-Type-Options', 'nosniff')
        handler.send_header('X-Frame-Options', 'DENY')
        handler.send_header('Referrer-Policy', 'no-referrer')
        handler.send_header('Cache-Control', 'no-store, no-cache, must-revalidate')
        handler.send_header('Pragma', 'no-cache')
    handler.end_headers()
    handler.wfile.write(json.dumps(data).encode('utf-8'))


def serve_template(handler, name):
    path = os.path.join(BASE_DIR, 'templates', name)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            content = f.read()
        handler.send_response(200)
        handler.send_header('Content-Type', 'text/html; charset=utf-8')
        if MODE == 'anon':
            handler.send_header('Cache-Control', 'no-store, no-cache, must-revalidate')
            handler.send_header('Pragma', 'no-cache')
            handler.send_header('Referrer-Policy', 'no-referrer')
            handler.send_header('X-Content-Type-Options', 'nosniff')
            handler.send_header('X-Frame-Options', 'DENY')
        handler.end_headers()
        handler.wfile.write(content.encode('utf-8'))
    except FileNotFoundError:
        handler.send_error(404)


class FileHandler(http.server.SimpleHTTPRequestHandler):
    def get_client_ip(self):
        """Tunnel/proxy arkasında gerçek istemci IP'sini bulur."""
        peer = self.client_address[0]
        try:
            peer_ip = ipaddress.ip_address(peer)
            behind_proxy = peer_ip.is_loopback or peer_ip.is_private
        except ValueError:
            behind_proxy = False
        if behind_proxy:
            candidate = (self.headers.get('CF-Connecting-IP') or '').strip()
            if not candidate:
                xff = self.headers.get('X-Forwarded-For', '')
                candidate = xff.split(',')[0].strip() if xff else ''
            if candidate:
                try:
                    ipaddress.ip_address(candidate)
                    return candidate
                except ValueError:
                    pass
        return peer

    def log_message(self, fmt, *args):
        if MODE == 'anon':
            return  # no logging in anon mode
        ip = self.get_client_ip()
        print(f"  {C.DIM}[{ip}]{C.R} {fmt % args}")

    def end_headers(self):
        # Tüm yanıtlara temel güvenlik başlıkları
        try:
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
            if self.is_secure_request():
                self.send_header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
        except Exception:
            pass
        super().end_headers()

    def do_HEAD(self):
        # SimpleHTTPRequestHandler.do_HEAD auth'u atlıyordu; HEAD tamamen kapatıldı.
        self.send_response(405)
        self.send_header('Allow', 'GET, POST')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_OPTIONS(self):
        self.send_response(405)
        self.send_header('Allow', 'GET, POST')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def parse_cookies(self):
        cookies = {}
        raw = self.headers.get('Cookie', '')
        for part in raw.split(';'):
            if '=' in part:
                k, v = part.split('=', 1)
                cookies[k.strip()] = v.strip()
        return cookies

    def get_session(self):
        """Geçerli oturumu döndürür; yoksa/süresi geçmişse None."""
        token = self.parse_cookies().get(SESSION_COOKIE)
        if not token:
            return None
        sess = SESSIONS.get(token)
        if not sess:
            return None
        if sess['expires'] < time.time():
            destroy_session(token)
            return None
        # Kayan oturum süresi
        sess['expires'] = time.time() + SESSION_TTL
        sess['token'] = token
        return sess

    def check_auth(self):
        """Şifre tanımlıysa yalnızca geçerli oturumu olanlar erişebilir.
        Kullanıcı DB'den silinmiş/pasifleştirilmişse oturum anında düşürülür."""
        self._session = self.get_session()
        if not auth_is_configured():
            return True
        if self._session is None:
            return False

        username = self._session.get('user')
        record = _user_db.get(username) if username else None
        if record is not None:
            if not record['active']:
                destroy_session(self._session.get('token'))
                self._session = None
                return False
            # Rol DB'de değiştiyse oturuma yansıt
            self._session['role'] = record['role']
        else:
            # DB'de yoksa yalnızca yapılandırma (env/CLI) hesabı olabilir
            if not (CONFIG['password_hash'] or CONFIG['admin_password_hash']) or username != CONFIG['username']:
                destroy_session(self._session.get('token'))
                self._session = None
                return False
        return True

    def check_admin(self):
        sess = getattr(self, '_session', None) or self.get_session()
        self._session = sess
        return bool(sess and sess.get('role') == 'admin')

    def is_secure_request(self):
        proto = self.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower()
        return proto == 'https' or self.headers.get('X-Forwarded-Ssl', '').lower() == 'on'

    def session_cookie_header(self, token):
        parts = [
            f'{SESSION_COOKIE}={token}',
            'Path=/',
            'HttpOnly',
            'SameSite=Strict',
            f'Max-Age={SESSION_COOKIE_MAX_AGE}',
        ]
        if self.is_secure_request():
            parts.append('Secure')
        return '; '.join(parts)

    def clear_session_cookie_header(self):
        parts = [f'{SESSION_COOKIE}=', 'Path=/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=0']
        if self.is_secure_request():
            parts.append('Secure')
        return '; '.join(parts)

    def send_login_page(self, msg=""):
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        err = f'<div class="login-error">{msg}</div>' if msg else ''
        page = None
        try:
            with open(LOGIN_TEMPLATE, 'r', encoding='utf-8') as f:
                page = f.read().replace('__ERR__', err)
        except OSError:
            pass
        if page is None:
            page = f'''<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8">
            <meta name="viewport" content="width=device-width,initial-scale=1.0">
            <title>Giriş</title><link rel="stylesheet" href="/static/style.css"></head>
            <body style="display:flex;justify-content:center;align-items:center;height:100vh;">
            <div class="card" style="width:360px;text-align:center;"><div class="card-body">
            <h2 style="margin-bottom:20px;">Yetkili Girişi</h2>{err}
            <form method="POST" action="/login">
            <input class="input" type="text" name="username" placeholder="Kullanıcı adı" required style="margin-bottom:10px;">
            <input class="input" type="password" name="password" placeholder="Şifre" autofocus required style="margin-bottom:10px;">
            <button class="btn btn-green">Giriş</button></form></div></div></body></html>'''
        self.wfile.write(page.encode('utf-8'))

    def send_login_success_page(self, target, username, token):
        try:
            with open(LOGIN_SUCCESS_TEMPLATE, 'r', encoding='utf-8') as f:
                page = f.read()
            page = page.replace('__USER__', html.escape(username)).replace('__TARGET__', target)
        except OSError:
            page = ('<!DOCTYPE html><html><head><meta http-equiv="refresh" '
                    f'content="0;url={target}"></head><body>Yönlendiriliyor...</body></html>')
        self.send_response(200)
        self.send_header('Content-type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Set-Cookie', self.session_cookie_header(token))
        self.end_headers()
        self.wfile.write(page.encode('utf-8'))

    def anon_headers(self):
        """Strip identifying info in anon mode responses"""
        if MODE == 'anon':
            self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate')
            self.send_header('Pragma', 'no-cache')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Content-Type-Options', 'nosniff')

    def do_GET(self):
        path = self.path.split('?')[0]

        if path == '/login':
            if self.check_auth() and self._session:
                self.send_response(303)
                self.send_header('Location', '/admin' if self._session.get('role') == 'admin' else '/')
                self.end_headers()
                return
            self.send_login_page()
            return

        if path == '/logout':
            token = self.parse_cookies().get(SESSION_COOKIE)
            if token:
                destroy_session(token)
            self.send_response(303)
            self.send_header('Set-Cookie', self.clear_session_cookie_header())
            self.send_header('Location', '/login')
            self.end_headers()
            return

        # Giriş sayfasının stil dosyası kimlik doğrulaması olmadan yüklenebilmeli
        public_static = path in ('/static/style.css', '/favicon.ico')

        if not public_static and not self.check_auth():
            if path.startswith('/api/'):
                send_json(self, {'error': 'unauthorized'}, 401)
            else:
                self.send_login_page()
            return

        # Static files
        if path.startswith('/static/'):
            file_path = os.path.realpath(os.path.join(BASE_DIR, path[1:]))
            if not file_path.startswith(os.path.realpath(os.path.join(BASE_DIR, 'static'))):
                self.send_error(403)
                return
            if os.path.isfile(file_path):
                ext = os.path.splitext(file_path)[1]
                ct = {'.css': 'text/css', '.js': 'application/javascript', '.png': 'image/png', '.svg': 'image/svg+xml'}.get(ext, 'application/octet-stream')
                self.send_response(200)
                self.send_header('Content-Type', ct)
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.anon_headers()
                self.end_headers()
                with open(file_path, 'rb') as f:
                    self.wfile.write(f.read())
                return
            self.send_error(404)
            return

        # Pages
        if path in ('/', ''):
            templates = {'files': 'index.html', 'chat': 'chat.html', 'anon': 'anon.html', 'mail': 'mail.html'}
            serve_template(self, templates.get(MODE, 'index.html'))

        elif path == '/admin':
            if not self.check_admin():
                self.send_login_page("Admin şifresi gerekli")
                return
            serve_template(self, 'admin.html')

        elif path == '/mail':
            serve_template(self, 'mail.html')

        # API
        elif path == '/api/files':
            send_json(self, {'files': get_file_list()})

        elif path == '/api/chat':
            if MODE == 'anon':
                filtered = [{'nick': m['nick'], 'time': m['time'], 'text': m['text'], 'color': m.get('color', '#555')} for m in chat_messages[-50:]]
                send_json(self, {'messages': filtered})
            else:
                send_json(self, {'messages': chat_messages[-50:]})

        elif path == '/api/log':
            if MODE == 'anon':
                send_json(self, {'log': []})
            else:
                send_json(self, {'log': upload_log[-30:]})

        elif path == '/api/online':
            now = time.time()
            active = [u for u in online_users.values() if now - u['ts'] < 30]
            if MODE == 'anon':
                send_json(self, {'users': [{'nick': u['nick']} for u in active]})
            else:
                send_json(self, {'users': active})

        elif path == '/api/download-zip':
            files = [f['name'] for f in get_file_list()]
            if not files:
                self.send_response(303)
                self.send_header('Location', '/')
                self.end_headers()
                return
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
                for f in files:
                    zf.write(os.path.join(UPLOAD_DIR, f), f)
            data = buf.getvalue()
            self.send_response(200)
            self.send_header('Content-Type', 'application/zip')
            self.send_header('Content-Disposition', 'attachment; filename="dosyalar.zip"')
            self.send_header('Content-Length', str(len(data)))
            self.anon_headers()
            self.end_headers()
            self.wfile.write(data)

        elif path == '/api/admin':
            if not self.check_admin():
                send_json(self, {'error': 'unauthorized'}, 401)
                return
            files = get_file_list()
            total = sum(f['size'] for f in files)
            now = time.time()
            active = [u for u in online_users.values() if now - u['ts'] < 30]
            send_json(self, {
                'file_count': len(files),
                'total_size': format_size(total),
                'upload_count': len(upload_log),
                'chat_count': len(chat_messages),
                'online_users': [{'nick': u['nick'], 'ip': u['ip'], 'color': u.get('color', '#58a6ff'), 'last_seen': datetime.fromtimestamp(u['ts']).strftime('%H:%M:%S')} for u in active],
                'upload_log': upload_log[-50:],
                'chat_messages': chat_messages[-50:],
                'config': {
                    'username': CONFIG['username'],
                    'password_set': bool(CONFIG['password_hash']),
                    'admin_password_set': bool(CONFIG['admin_password_hash']),
                    'users_file': USERS_DB,
                    'users_count': len(load_users()),
                    'upload_limit': CONFIG['upload_limit'],
                    'max_file_size_mb': CONFIG['max_file_size'] // (1024*1024) if CONFIG['max_file_size'] else 0,
                },
                'tunnel_active': tunnel_process is not None and tunnel_process.poll() is None,
                'tunnel_url': tunnel_url,
                'mode': MODE,
            })

        elif path == '/api/admin/users':
            if not self.check_admin():
                send_json(self, {'error': 'unauthorized'}, 401)
                return
            users = [{
                'username': u['username'],
                'role': u['role'],
                'active': u['active'],
                'hashed': u['hashed'],
                'created_at': u['created_at'],
                'last_login': u['last_login'],
            } for u in load_users()]
            send_json(self, {'users': users, 'file': USERS_DB})

        # Remote pull via web API (for anon mode)
        elif path.startswith('/api/pull'):
            if not self.check_admin():
                send_json(self, {'error': 'unauthorized'}, 401)
                return
            query = urllib.parse.urlparse(self.path).query
            params = urllib.parse.parse_qs(query)
            url = params.get('url', [''])[0]
            if not url:
                send_json(self, {'error': 'url gerekli'}, 400)
                return
            save_as = params.get('name', [None])[0]
            ok, name, size = remote_pull_file(url, save_as)
            if ok:
                send_json(self, {'ok': True, 'file': name, 'size': format_size(size)})
            else:
                send_json(self, {'error': name}, 500)

        # Mail API - GET
        elif path == '/api/mail/inbox':
            if not MAIL_CONFIG['enabled']:
                send_json(self, {'error': 'mail sunucu kapalı'}, 503)
                return
            mail_cleanup()
            now = time.time()
            mails = []
            for m in reversed(mail_inbox[-50:]):
                mails.append({
                    'id': m['id'], 'from': m['from'], 'to': m['to'],
                    'subject': m['subject'], 'time': m['time'],
                    'read': m.get('read', False),
                    'ttl_min': max(0, int(m['ttl_at'] - now) // 60),
                })
            send_json(self, {'mails': mails, 'domain': MAIL_CONFIG['domain']})

        elif path == '/api/mail/outbox':
            if not MAIL_CONFIG['enabled']:
                send_json(self, {'error': 'mail sunucu kapalı'}, 503)
                return
            mails = [{'id': m['id'], 'from': m['from'], 'to': m['to'], 'subject': m['subject'], 'time': m['time'], 'status': m['status']} for m in reversed(mail_outbox[-50:])]
            send_json(self, {'mails': mails})

        elif path.startswith('/api/mail/read/'):
            if not MAIL_CONFIG['enabled']:
                send_json(self, {'error': 'mail sunucu kapalı'}, 503)
                return
            mail_id = path.split('/')[-1]
            mail_cleanup()
            found = next((m for m in mail_inbox if m['id'] == mail_id), None)
            if found:
                found['read'] = True
                send_json(self, {'mail': found})
            else:
                send_json(self, {'error': 'bulunamadı'}, 404)

        elif path == '/api/mail/status':
            send_json(self, {
                'enabled': MAIL_CONFIG['enabled'],
                'domain': MAIL_CONFIG['domain'],
                'smtp_port': MAIL_CONFIG['smtp_port'],
                'ttl_min': MAIL_CONFIG['ttl'] // 60,
                'inbox_count': len(mail_inbox),
                'outbox_count': len(mail_outbox),
                'relay_configured': bool(MAIL_CONFIG.get('relay_user')),
                'relay_user': MAIL_CONFIG.get('relay_user', ''),
            })

        else:
            fname = urllib.parse.unquote(path[1:])
            fpath = os.path.join(UPLOAD_DIR, os.path.basename(fname))
            if os.path.isfile(fpath):
                self.send_response(200)
                ext = os.path.splitext(fpath)[1].lower()
                ct_map = {'.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg',
                          '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp',
                          '.pdf': 'application/pdf', '.txt': 'text/plain', '.py': 'text/plain',
                          '.md': 'text/plain', '.mp4': 'video/mp4', '.mp3': 'audio/mpeg',
                          '.zip': 'application/zip'}
                # Aktif içerik (HTML/SVG/JS/CSS/XML) asla aynı origin'de inline çalıştırılmaz.
                dangerous = {'.html', '.htm', '.xhtml', '.svg', '.xml', '.js', '.mjs', '.css'}
                if ext in dangerous:
                    content_type = 'application/octet-stream'
                else:
                    content_type = ct_map.get(ext, 'application/octet-stream')
                size = os.path.getsize(fpath)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(size))
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('X-Frame-Options', 'DENY')
                if ext in dangerous:
                    ascii_name = os.path.basename(fpath).encode('ascii', 'replace').decode('ascii')
                    self.send_header(
                        'Content-Disposition',
                        f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{urllib.parse.quote(os.path.basename(fpath))}'
                    )
                    self.send_header('Content-Security-Policy', "sandbox; default-src 'none'")
                self.anon_headers()
                self.end_headers()
                with open(fpath, 'rb') as f:
                    self.wfile.write(f.read())
            else:
                self.send_error(404)

    def do_POST(self):
        path = self.path.split('?')[0]
        client_ip = self.get_client_ip()
        content_type = self.headers.get('Content-Type', '')

        # In anon mode, hash the IP so it's never stored raw
        anon_ip = hashlib.sha256(client_ip.encode()).hexdigest()[:8] if MODE == 'anon' else client_ip

        if path == '/login':
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length).decode('utf-8', errors='replace')
            params = urllib.parse.parse_qs(body)
            username = params.get('username', [''])[0].strip()
            pw = params.get('password', [''])[0]

            locked = login_locked_until(client_ip)
            if locked > time.time():
                mins = max(1, int((locked - time.time()) // 60) + 1)
                self.send_login_page(f"Çok fazla deneme. {mins} dakika sonra tekrar deneyin.")
                return

            user_record = check_credentials(username, pw)
            role = user_record['role'] if user_record else None

            if role:
                record_login_success(client_ip)
                token = create_session(role, client_ip, user_record['username'])
                target = '/admin' if role == 'admin' else '/'
                self.send_login_success_page(target, user_record['username'], token)
            else:
                record_login_failure(client_ip)
                self.send_login_page("Kullanıcı adı veya şifre yanlış!")
            return

        if path == '/logout':
            token = self.parse_cookies().get(SESSION_COOKIE)
            if token:
                destroy_session(token)
            self.send_response(303)
            self.send_header('Set-Cookie', self.clear_session_cookie_header())
            self.send_header('Location', '/login')
            self.end_headers()
            return

        if not self.check_auth():
            if path.startswith('/api/'):
                send_json(self, {'error': 'unauthorized'}, 401)
            else:
                self.send_login_page()
            return

        if path == '/api/chat':
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
                text = data.get('message', '').strip()[:500]
                nick = data.get('nick', 'Anonim').strip()[:20]
                color = safe_color(data.get('color', '#58a6ff'))
                if text and nick:
                    escaped = text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    nick_esc = nick.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    entry = {'nick': nick_esc, 'color': color, 'time': datetime.now().strftime('%H:%M'), 'text': escaped}
                    if MODE != 'anon':
                        entry['ip'] = client_ip
                    chat_messages.append(entry)
                    if MODE != 'anon':
                        print(f"  {C.CYAN}[CHAT]{C.R} {nick} ({client_ip}): {text[:80]}")
                    send_json(self, {'ok': True, **entry})
                    return
            except Exception:
                pass
            self.send_error(400)
            return

        if path == '/api/heartbeat':
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
                nick = data.get('nick', '').strip()[:20]
                color = safe_color(data.get('color', '#58a6ff'))
                key = anon_ip if MODE == 'anon' else client_ip
                if nick:
                    nick_disp = nick.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    entry = {'nick': nick_disp, 'color': color, 'ts': time.time()}
                    if MODE != 'anon':
                        entry['ip'] = client_ip
                    online_users[key] = entry
            except Exception:
                pass
            send_json(self, {'ok': True})
            return

        # Admin endpoints
        if path == '/api/admin/settings':
            if not self.check_admin():
                send_json(self, {'error': 'unauthorized'}, 401)
                return
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
                new_pw = data.get('password', '')
                if new_pw:
                    CONFIG['password_hash'] = hash_password(new_pw)
                new_user = (data.get('username') or '').strip()
                if new_user:
                    CONFIG['username'] = new_user
                CONFIG['upload_limit'] = int(data.get('upload_limit', 0))
                mb = int(data.get('max_file_size_mb', 0))
                CONFIG['max_file_size'] = mb * 1024 * 1024 if mb > 0 else 0
                print(f"  {C.YELLOW}[ADMIN]{C.R} Ayarlar güncellendi")
                send_json(self, {'ok': True})
            except Exception:
                self.send_error(400)
            return

        if path == '/api/admin/clear-chat':
            if not self.check_admin():
                send_json(self, {'error': 'unauthorized'}, 401)
                return
            chat_messages.clear()
            send_json(self, {'ok': True})
            return

        if path == '/api/admin/clear-logs':
            if not self.check_admin():
                send_json(self, {'error': 'unauthorized'}, 401)
                return
            upload_log.clear()
            upload_counts.clear()
            send_json(self, {'ok': True})
            return

        # Yetkili kullanıcı yönetimi (SQLite: yetkililer.db)
        if path == '/api/admin/users':
            if not self.check_admin():
                send_json(self, {'error': 'unauthorized'}, 401)
                return
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
            except Exception:
                send_json(self, {'error': 'geçersiz istek'}, 400)
                return
            action = (data.get('action') or 'add').strip().lower()
            username = (data.get('username') or '').strip()
            password = data.get('password') or ''
            role = (data.get('role') or 'user').strip().lower()
            if not username or ':' in username or any(ch.isspace() for ch in username):
                send_json(self, {'error': 'geçersiz kullanıcı adı'}, 400)
                return

            if action == 'add':
                if role not in VALID_ROLES:
                    role = 'user'
                existing = db_get_user(username)
                active = bool(data.get('active', True))
                if not existing and len(password) < 4:
                    send_json(self, {'error': 'yeni kullanıcı için en az 4 karakterli şifre gerekli'}, 400)
                    return
                if password and len(password) < 4:
                    send_json(self, {'error': 'şifre en az 4 karakter olmalı'}, 400)
                    return
                # Son aktif admin'in rolü düşürülemez / pasife alınamaz
                if existing and existing['role'] == 'admin' and existing['active']:
                    if (role != 'admin' or not active) and db_count_active_admins() <= 1 and not CONFIG['admin_password_hash']:
                        send_json(self, {'error': 'son aktif admin pasife alınamaz'}, 400)
                        return
                new_hash = hash_password(password) if password else existing['password_hash']
                note = (data.get('note') or (existing['note'] if existing else '')).strip()[:200]
                db_add_user(username, new_hash, role, active, note, plain_password=password or None)
                print(f"  {C.YELLOW}[ADMIN]{C.R} Yetkili eklendi/güncellendi: {username} ({role})")
                send_json(self, {'ok': True})
                return

            if action == 'toggle':
                target = db_get_user(username)
                if not target:
                    send_json(self, {'error': 'kullanıcı bulunamadı'}, 404)
                    return
                new_active = not bool(target['active'])
                if not new_active and target['role'] == 'admin' and db_count_active_admins() <= 1 and not CONFIG['admin_password_hash']:
                    send_json(self, {'error': 'son aktif admin pasife alınamaz'}, 400)
                    return
                db_set_active(username, new_active)
                if not new_active:
                    for t in [t for t, s in SESSIONS.items() if s.get('user') == username]:
                        destroy_session(t)
                print(f"  {C.YELLOW}[ADMIN]{C.R} Yetkili {'aktif' if new_active else 'pasif'}: {username}")
                send_json(self, {'ok': True})
                return

            if action == 'delete':
                if username == (self._session or {}).get('user'):
                    send_json(self, {'error': 'kendi hesabınızı silemezsiniz'}, 400)
                    return
                target = db_get_user(username)
                if not target:
                    send_json(self, {'error': 'kullanıcı bulunamadı'}, 404)
                    return
                if target['role'] == 'admin' and target['active'] and db_count_active_admins() <= 1 and not CONFIG['admin_password_hash']:
                    send_json(self, {'error': 'son admin silinemez'}, 400)
                    return
                db_delete_user(username)
                # Kullanıcının açık oturumlarını da kapat
                for t in [t for t, s in SESSIONS.items() if s.get('user') == username]:
                    destroy_session(t)
                print(f"  {C.YELLOW}[ADMIN]{C.R} Yetkili silindi: {username}")
                send_json(self, {'ok': True})
                return

            send_json(self, {'error': 'bilinmeyen işlem'}, 400)
            return

        # Remote pull via POST
        if path == '/api/pull':
            if not self.check_admin():
                send_json(self, {'error': 'unauthorized'}, 401)
                return
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
                url = data.get('url', '').strip()
                save_as = data.get('name', None)
                if not url:
                    send_json(self, {'error': 'url gerekli'}, 400)
                    return
                ok, name, size = remote_pull_file(url, save_as)
                if ok:
                    if MODE != 'anon':
                        print(f"  {C.MAGENTA}[PULL]{C.R} {name} ({format_size(size)}) ← {url[:60]}")
                    send_json(self, {'ok': True, 'file': name, 'size': format_size(size)})
                else:
                    send_json(self, {'error': name}, 500)
            except Exception as e:
                send_json(self, {'error': str(e)}, 500)
            return

        # Mail API - POST
        if path == '/api/mail/send':
            if not MAIL_CONFIG['enabled']:
                send_json(self, {'error': 'mail sunucu kapalı'}, 503)
                return
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
                from_addr = data.get('from', '').strip()
                to_addr = data.get('to', '').strip()
                subject = data.get('subject', '').strip()
                mail_body = data.get('body', '').strip()
                if not from_addr or not to_addr or not mail_body:
                    send_json(self, {'error': 'from, to, body gerekli'}, 400)
                    return
                if '@' not in from_addr:
                    from_addr = from_addr + '@' + MAIL_CONFIG['domain']
                ok, msg = send_mail(from_addr, to_addr, subject, mail_body)
                send_json(self, {'ok': ok, 'message': msg})
            except Exception as e:
                send_json(self, {'error': str(e)}, 500)
            return

        if path == '/api/mail/delete':
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
                mail_id = data.get('id', '')
                mail_inbox[:] = [m for m in mail_inbox if m['id'] != mail_id]
                mail_outbox[:] = [m for m in mail_outbox if m['id'] != mail_id]
                send_json(self, {'ok': True})
            except Exception:
                self.send_error(400)
            return

        if path == '/api/mail/destroy-all':
            mail_inbox.clear()
            mail_outbox.clear()
            send_json(self, {'ok': True})
            return

        if path == '/api/mail/start':
            length = int(self.headers.get('Content-Length', 0))
            body_raw = self.rfile.read(length)
            try:
                data = json.loads(body_raw) if body_raw else {}
            except Exception:
                data = {}
            domain = data.get('domain', '').strip()
            port = data.get('port', 2525)
            ttl = data.get('ttl_min', 60)
            relay_user = data.get('relay_user', '').strip()
            relay_pass = data.get('relay_pass', '').strip()
            if domain:
                MAIL_CONFIG['domain'] = domain
            if port:
                MAIL_CONFIG['smtp_port'] = int(port)
            if ttl:
                MAIL_CONFIG['ttl'] = int(ttl) * 60
            if relay_user:
                MAIL_CONFIG['relay_user'] = relay_user
            if relay_pass:
                MAIL_CONFIG['relay_pass'] = relay_pass.replace(' ', '')
            if smtp_server_instance:
                send_json(self, {'ok': True, 'message': 'Zaten çalışıyor'})
            else:
                start_mail_server()
                send_json(self, {'ok': MAIL_CONFIG['enabled'], 'message': 'Başlatıldı' if MAIL_CONFIG['enabled'] else 'Başlatılamadı'})
            return

        if path == '/api/mail/stop':
            stop_mail_server()
            send_json(self, {'ok': True, 'message': 'Durduruldu'})
            return

        # File upload
        if path == '/api/upload':
            if 'multipart/form-data' not in content_type:
                self.send_error(400)
                return
            try:
                ensure_dirs()
                boundary = content_type.split("boundary=")[1].encode()
                length = int(self.headers.get('Content-Length', 0))
                body = self.rfile.read(length)
                parts = body.split(b'--' + boundary)

                form_data = {}
                file_list = []

                for part in parts:
                    if b'Content-Disposition' not in part:
                        continue
                    headers_part, _, payload = part.partition(b'\r\n\r\n')
                    payload = payload.rsplit(b'\r\n', 1)[0]
                    header_text = headers_part.decode('utf-8', errors='ignore')

                    name = fname = None
                    for line in header_text.split('\r\n'):
                        if 'name=' in line:
                            name = line.split('name=')[1].split(';')[0].strip('"')
                        if 'filename=' in line:
                            fname = line.split('filename=')[1].strip('"')

                    if fname and fname:
                        file_list.append((os.path.basename(fname), payload))
                    elif name:
                        form_data[name] = payload.decode('utf-8', errors='ignore')

                mode_field = form_data.get('mode', 'file')
                max_size = CONFIG['max_file_size']
                limit = CONFIG['upload_limit']

                if mode_field == 'code':
                    fn = form_data.get('code_filename', 'script.py').strip()
                    content = form_data.get('code_content', '')
                    if not fn.endswith('.py'):
                        fn += '.py'
                    fn = os.path.basename(fn)
                    with open(os.path.join(UPLOAD_DIR, fn), 'w', encoding='utf-8') as f:
                        f.write(content)
                    if MODE != 'anon':
                        upload_log.append({'time': datetime.now().strftime('%H:%M:%S'), 'file': fn, 'ip': client_ip, 'size': f'{len(content)} chr'})
                        print(f"  {C.GREEN}[+] KOD:{C.R} {fn} ({len(content)} chr) - {client_ip}")

                elif mode_field == 'note':
                    fn = form_data.get('note_filename', 'not.txt').strip()
                    content = form_data.get('note_content', '')
                    if not fn.endswith('.txt'):
                        fn += '.txt'
                    fn = os.path.basename(fn)
                    with open(os.path.join(UPLOAD_DIR, fn), 'w', encoding='utf-8') as f:
                        f.write(content)
                    if MODE != 'anon':
                        upload_log.append({'time': datetime.now().strftime('%H:%M:%S'), 'file': fn, 'ip': client_ip, 'size': f'{len(content)} chr'})
                        print(f"  {C.GREEN}[+] NOT:{C.R} {fn} ({len(content)} chr) - {client_ip}")

                else:
                    if limit > 0:
                        count = upload_counts.get(anon_ip, 0)
                        if count + len(file_list) > limit:
                            self.send_response(429)
                            self.send_header('Content-Type', 'text/plain')
                            self.end_headers()
                            self.wfile.write(f'Limit doldu ({limit})'.encode())
                            return

                    for orig_name, fdata in file_list:
                        if max_size > 0 and len(fdata) > max_size:
                            if MODE != 'anon':
                                print(f"  {C.RED}[-] REDDEDİLDİ:{C.R} {orig_name} ({format_size(len(fdata))})")
                            continue
                        rename_key = 'rename_' + orig_name
                        target = form_data.get(rename_key, orig_name)
                        if target.startswith('__auto__'):
                            target = safe_filename(target[8:])
                        else:
                            target = os.path.basename(target)

                        with open(os.path.join(UPLOAD_DIR, target), 'wb') as f:
                            f.write(fdata)
                        upload_counts[anon_ip] = upload_counts.get(anon_ip, 0) + 1
                        if MODE != 'anon':
                            upload_log.append({'time': datetime.now().strftime('%H:%M:%S'), 'file': target, 'ip': client_ip, 'size': format_size(len(fdata))})
                            print(f"  {C.GREEN}[+] DOSYA:{C.R} {target} ({format_size(len(fdata))}) - {client_ip}")

                send_json(self, {'ok': True})
            except Exception as e:
                if MODE != 'anon':
                    print(f"  {C.RED}[-] HATA:{C.R} {e}")
                self.send_error(500)
            return

        self.send_error(404)



# Server Control


def start_server():
    global server_instance, server_thread
    if server_instance:
        print(f"  {C.YELLOW}Sunucu zaten çalışıyor.{C.R}")
        return
    # Güvenlik ağı: kimlik doğrulama yoksa sunucuyu açıkta başlatma
    if not auth_is_configured():
        pw = secrets.token_urlsafe(12)
        CONFIG['password_hash'] = hash_password(pw)
        CONFIG['username'] = CONFIG['username'] or 'admin'
        db_add_user(CONFIG['username'], hash_password(pw), 'admin', plain_password=pw)
        print(f"  {C.YELLOW}⚠ Kimlik doğrulama tanımlı değildi, otomatik şifre üretildi.{C.R}")
        print(f"    {C.B}Kullanıcı:{C.R} {CONFIG['username']}  {C.B}Şifre:{C.R} {C.WHITE}{pw}{C.R}")
        print(f"    {C.DIM}{USERS_DB} veritabanına kaydedildi.{C.R}")
    ensure_dirs()
    server_instance = http.server.HTTPServer(('0.0.0.0', PORT), FileHandler)
    server_thread = threading.Thread(target=server_instance.serve_forever, daemon=True)
    server_thread.start()
    # Get local IP
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_ip = '127.0.0.1'

    local_url = f"http://127.0.0.1:{PORT}"
    lan_url = f"http://{local_ip}:{PORT}"
    modes_label = {'files': 'Dosya Paylaşımı', 'chat': 'Sohbet', 'anon': 'Anonim', 'mail': 'Temp Mail'}

    print(f"  {C.GREEN}✓{C.R} Sunucu başlatıldı!")
    print()
    print(f"  {C.GREEN}╔{'═'*52}╗{C.R}")
    print(f"  {C.GREEN}║{C.R} {C.B}Yerel:{C.R}  {C.CYAN}{local_url}{C.R}")
    print(f"  {C.GREEN}║{C.R} {C.B}Ağ:{C.R}    {C.CYAN}{lan_url}{C.R}")
    print(f"  {C.GREEN}║{C.R} {C.B}Mod:{C.R}    {modes_label[MODE]}")
    print(f"  {C.GREEN}╚{'═'*52}╝{C.R}")
    print()

    if MODE == 'anon':
        print(f"  {C.DIM}  ⚡ Anonim mod: log yok, IP kaydı yok, cache yok{C.R}")
    if MODE == 'mail' and not smtp_server_instance:
        start_mail_server()
    if CONFIG['admin_password_hash']:
        print(f"  {C.DIM}  Admin: {local_url}/admin{C.R}")

    # Auto-open browser
    try:
        webbrowser.open(local_url)
        print(f"  {C.DIM}  Tarayıcı açılıyor...{C.R}")
    except Exception:
        pass


def stop_server():
    global server_instance, server_thread
    if not server_instance:
        print(f"  {C.YELLOW}Sunucu zaten kapalı.{C.R}")
        return
    server_instance.shutdown()
    server_instance.server_close()
    server_instance = None
    server_thread = None
    if MODE == 'anon':
        chat_messages.clear()
        online_users.clear()
        upload_counts.clear()
        print(f"  {C.GREEN}✓{C.R} Sunucu durduruldu. {C.DIM}(Anonim veriler temizlendi){C.R}")
    else:
        print(f"  {C.GREEN}✓{C.R} Sunucu durduruldu.")


def select_tunnel_provider():
    """Show available tunnel providers and let user pick one"""
    global ACTIVE_TUNNEL_TYPE
    print()
    print(f"  {C.B}{C.WHITE}── Tunnel Seçimi ──{C.R}")
    print()

    available = []
    for key, prov in TUNNEL_PROVIDERS.items():
        installed = prov['check']()
        icon = f"{C.GREEN}✓{C.R}" if installed else f"{C.RED}✗{C.R}"
        available.append((key, prov, installed))
        idx = len(available)
        status = "" if installed else f" {C.DIM}(kurulu değil → [i] ile kur){C.R}"
        rec = f" {C.GREEN}(önerilen){C.R}" if key == 'cloudflared' and installed else ""
        warn = f" {C.YELLOW}(sunucuları sık çöker){C.R}" if key == 'localtunnel' else ""
        print(f"  {C.CYAN}[{idx}]{C.R} {icon} {C.B}{prov['name']}{C.R}{rec}{warn}{status}")

    print()
    try:
        ch = input(f"  {C.YELLOW}Seçim [1-{len(available)}]:{C.R} ").strip()
        idx = int(ch) - 1
        if 0 <= idx < len(available):
            key, prov, installed = available[idx]
            if not installed:
                print(f"  {C.RED}✗ {prov['name']} kurulu değil!{C.R}")
                print(f"  {C.DIM}Menüden [i] ile kurabilirsiniz.{C.R}")
                return None
            ACTIVE_TUNNEL_TYPE = key
            return key
        else:
            print(f"  {C.RED}Geçersiz seçim.{C.R}")
            return None
    except (ValueError, KeyboardInterrupt, EOFError):
        return None


def _print_tunnel_active(url):
    print()
    print(f"  {C.BG_GREEN}{C.WHITE}{C.B} 🌐 TUNNEL AKTİF {C.R}")
    print(f"  {C.GREEN}╔{'═'*56}╗{C.R}")
    print(f"  {C.GREEN}║{C.R} {C.CYAN}{C.B}{url}{C.R}")
    print(f"  {C.GREEN}╚{'═'*56}╝{C.R}")
    print()


def start_tunnel():
    global tunnel_process, tunnel_url, ACTIVE_TUNNEL_TYPE
    if tunnel_process and tunnel_process.poll() is None:
        print(f"  {C.YELLOW}Tunnel zaten açık ({ACTIVE_TUNNEL_TYPE}).{C.R}")
        if tunnel_url:
            print(f"  {C.CYAN}{tunnel_url}{C.R}")
        return
    if not server_instance:
        print(f"  {C.RED}Önce sunucuyu başlatın (1).{C.R}")
        return

    provider = select_tunnel_provider()
    if not provider:
        return

    try:
        if provider == 'cloudflared':
            import re
            tunnel_process = subprocess.Popen(
                ['cloudflared', 'tunnel', '--url', f'http://localhost:{PORT}'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
            )
            cf_url_re = re.compile(r'https://[a-zA-Z0-9\-]+\.trycloudflare\.com')
            def read_cf():
                global tunnel_url
                while True:
                    line = tunnel_process.stdout.readline()
                    if not line:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    if not tunnel_url:
                        match = cf_url_re.search(line)
                        if match:
                            tunnel_url = match.group(0)
                            _print_tunnel_active(tunnel_url)
                        elif 'trycloudflare' in line or 'cfargotunnel' in line:
                            url_match = re.search(r'https?://\S+', line)
                            if url_match:
                                tunnel_url = url_match.group(0).rstrip('/')
                                _print_tunnel_active(tunnel_url)
            threading.Thread(target=read_cf, daemon=True).start()

        elif provider == 'ngrok':
            import re
            tunnel_process = subprocess.Popen(
                ['ngrok', 'http', str(PORT), '--log', 'stdout'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
            )
            ngrok_url_re = re.compile(r'https?://[a-zA-Z0-9\-]+\.ngrok[a-zA-Z\-]*\.[a-z]+')
            def read_ngrok():
                global tunnel_url
                while True:
                    line = tunnel_process.stdout.readline()
                    if not line:
                        break
                    line = line.strip()
                    if not tunnel_url:
                        match = ngrok_url_re.search(line)
                        if match:
                            tunnel_url = match.group(0)
                            _print_tunnel_active(tunnel_url)
            threading.Thread(target=read_ngrok, daemon=True).start()

        elif provider == 'localtunnel':
            import re
            # localtunnel.me is often down; use loca.lt as host
            tunnel_process = subprocess.Popen(
                ['lt', '--port', str(PORT), '--host', 'https://loca.lt', '--print-requests'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
            )
            lt_url_re = re.compile(r'https?://\S+')
            def read_lt():
                global tunnel_url
                started = time.time()
                while True:
                    line = tunnel_process.stdout.readline()
                    if not line:
                        if not tunnel_url and time.time() - started < 3:
                            print(f"  {C.RED}✗ LocalTunnel bağlantı kuramadı (sunucu yanıt vermedi){C.R}")
                        break
                    line = line.strip()
                    if not line:
                        continue
                    if not tunnel_url:
                        if 'your url is:' in line.lower():
                            match = lt_url_re.search(line.split('your url is:')[-1])
                            if match:
                                tunnel_url = match.group(0).rstrip('/')
                                _print_tunnel_active(tunnel_url)
                                continue
                        match = lt_url_re.search(line)
                        if match and ('loca.lt' in line or 'localtunnel' in line):
                            tunnel_url = match.group(0).rstrip('/')
                            _print_tunnel_active(tunnel_url)
            threading.Thread(target=read_lt, daemon=True).start()
            # Wait up to 15s for URL to appear
            def lt_timeout():
                time.sleep(15)
                if not tunnel_url and tunnel_process and tunnel_process.poll() is None:
                    print(f"\n  {C.RED}✗ LocalTunnel 15 saniyedir URL vermedi.{C.R}")
                    print(f"  {C.DIM}  localtunnel sunucusu yanıt vermiyor olabilir.{C.R}")
                    print(f"  {C.DIM}  Cloudflared [3→1] veya ngrok [3→2] deneyin.{C.R}")
            threading.Thread(target=lt_timeout, daemon=True).start()

        elif provider == 'bore':
            import re
            tunnel_process = subprocess.Popen(
                ['bore', 'local', str(PORT), '--to', 'bore.pub'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
            )
            bore_url_re = re.compile(r'bore\.pub:\d+')
            def read_bore():
                global tunnel_url
                while True:
                    line = tunnel_process.stdout.readline()
                    if not line:
                        break
                    line = line.strip()
                    if not tunnel_url:
                        match = bore_url_re.search(line)
                        if match:
                            tunnel_url = 'http://' + match.group(0)
                            _print_tunnel_active(tunnel_url)
            threading.Thread(target=read_bore, daemon=True).start()

        elif provider == 'ssh':
            print()
            print(f"  {C.B}SSH Reverse Tunnel Ayarları{C.R}")
            try:
                ssh_host = input(f"  {C.YELLOW}SSH sunucu (user@host):{C.R} ").strip()
                remote_port = input(f"  {C.YELLOW}Uzak port [80]:{C.R} ").strip() or '80'
                if not ssh_host:
                    print(f"  {C.RED}İptal edildi.{C.R}")
                    return
            except (KeyboardInterrupt, EOFError):
                return

            tunnel_process = subprocess.Popen(
                ['ssh', '-o', 'StrictHostKeyChecking=no', '-o', 'ServerAliveInterval=60',
                 '-R', f'{remote_port}:localhost:{PORT}', ssh_host, '-N'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
            )
            tunnel_url = f"http://{ssh_host.split('@')[-1]}:{remote_port}"
            _print_tunnel_active(tunnel_url)

        print(f"  {C.GREEN}✓{C.R} {TUNNEL_PROVIDERS[provider]['name']} başlatılıyor...")
        if provider != 'ssh':
            print(f"  {C.DIM}  URL birkaç saniye içinde görünecek...{C.R}")

    except FileNotFoundError:
        print(f"  {C.RED}✗ {provider} bulunamadı! Menüden [i] ile kurun.{C.R}")
    except Exception as e:
        print(f"  {C.RED}✗ Tunnel hatası: {e}{C.R}")


def stop_tunnel():
    global tunnel_process, tunnel_url
    if not tunnel_process or tunnel_process.poll() is not None:
        print(f"  {C.YELLOW}Tunnel zaten kapalı.{C.R}")
        tunnel_process = None
        tunnel_url = ""
        return
    prov_name = TUNNEL_PROVIDERS.get(ACTIVE_TUNNEL_TYPE, {}).get('name', ACTIVE_TUNNEL_TYPE)
    tunnel_process.terminate()
    try:
        tunnel_process.wait(timeout=5)
    except Exception:
        tunnel_process.kill()
    tunnel_process = None
    tunnel_url = ""
    print(f"  {C.GREEN}✓{C.R} {prov_name} tunnel kapatıldı.")



# Interactive Menu


def clear_screen():
    os.system('clear' if os.name != 'nt' else 'cls')


def print_banner():
    print()
    print(f"  {C.BLUE}╔══════════════════════════════════════════╗{C.R}")
    print(f"  {C.BLUE}║{C.R}  {C.B}{C.WHITE}Dosya Sunucu Yönetim Paneli{C.R}              {C.BLUE}║{C.R}")
    print(f"  {C.BLUE}║{C.R}  {C.DIM}cloudflared · admin · multi-mode{C.R}        {C.BLUE}║{C.R}")
    print(f"  {C.BLUE}╚══════════════════════════════════════════╝{C.R}")
    print(f"  {C.DIM}Dizin: {UPLOAD_DIR}{C.R}")
    print()


def select_mode():
    global MODE
    print(f"  {C.B}{C.WHITE}Sunucuyu ne için açmak istiyorsun?{C.R}")
    print()
    print(f"  {C.CYAN}[1]{C.R} {C.B}📁 Dosya Paylaşımı{C.R}")
    print(f"  {C.DIM}      Dosya yükleme, indirme, kod/not kaydetme, sohbet{C.R}")
    print()
    print(f"  {C.CYAN}[2]{C.R} {C.B}💬 Sohbet Odası{C.R}")
    print(f"  {C.DIM}      Sadece sohbet, takma ad + renk seçimi, QR davet{C.R}")
    print()
    print(f"  {C.CYAN}[3]{C.R} {C.B}👤 Anonim Mod{C.R}")
    print(f"  {C.DIM}      IP kayıt yok, log yok, cache yok, anonim ID{C.R}")
    print(f"  {C.DIM}      Otomatik temizlik, referrer engeli, iz bırakmaz{C.R}")
    print()
    print(f"  {C.CYAN}[4]{C.R} {C.B}📧 Temp Mail{C.R}")
    print(f"  {C.DIM}      Anonim mail gönder/al, istediğin domain, otomatik imha{C.R}")
    print()

    while True:
        try:
            choice = input(f"  {C.YELLOW}Seçim [1-4]:{C.R} ").strip()
        except (KeyboardInterrupt, EOFError):
            print(); sys.exit(0)

        if choice == '1':
            MODE = 'files'
            print(f"\n  {C.GREEN}✓{C.R} Mod: {C.B}Dosya Paylaşımı{C.R}")
            break
        elif choice == '2':
            MODE = 'chat'
            print(f"\n  {C.GREEN}✓{C.R} Mod: {C.B}Sohbet Odası{C.R}")
            break
        elif choice == '3':
            MODE = 'anon'
            print(f"\n  {C.GREEN}✓{C.R} Mod: {C.B}Anonim{C.R}")
            print(f"  {C.DIM}  → IP loglanmaz, upload geçmişi tutulmaz{C.R}")
            print(f"  {C.DIM}  → Sunucu kapanınca tüm RAM verileri silinir{C.R}")
            print(f"  {C.DIM}  → Tarayıcıda cache/referrer engeli aktif{C.R}")
            break
        elif choice == '4':
            print(f"\n  {C.GREEN}✓{C.R} Mod: {C.B}Temp Mail{C.R} (ayrı sunucu başlatılıyor...)")
            mail_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'mail_server.py')
            os.execvp(sys.executable, [sys.executable, mail_script])
            break
        else:
            print(f"  {C.RED}1, 2, 3 veya 4 seçin.{C.R}")
    print()


def configure():
    print(f"  {C.B}{C.WHITE}── Yapılandırma ──{C.R}\n")

    def ask(prompt, default=""):
        try:
            val = input(f"  {prompt}").strip()
        except (KeyboardInterrupt, EOFError):
            print(); sys.exit(0)
        return val if val else default

    def ask_yn(prompt, default=False):
        d = f"{C.DIM}e/H{C.R}" if not default else f"{C.DIM}E/h{C.R}"
        ans = ask(f"{prompt} [{d}]: ")
        if not ans:
            return default
        return ans.lower() in ('e', 'evet', 'y', 'yes')

    # Yetkili veritabanı doluysa giriş bilgisi sorma
    db_users = load_users()
    generated_password = None

    if db_users:
        print(f"  {C.GREEN}✓{C.R} {len(db_users)} yetkili {C.DIM}{USERS_DB}{C.R} veritabanından yüklendi.")
    else:
        # Ortam değişkenleriyle kimlik bilgileri (yedek yöntem)
        env_user = os.environ.get('SITE_USERNAME', '').strip()
        env_pw = os.environ.get('SITE_PASSWORD', '')
        env_admin_pw = os.environ.get('SITE_ADMIN_PASSWORD', '')
        if env_user:
            CONFIG['username'] = env_user
        if env_pw and not CONFIG['password_hash']:
            CONFIG['password_hash'] = hash_password(env_pw)
        if env_admin_pw and not CONFIG['admin_password_hash']:
            CONFIG['admin_password_hash'] = hash_password(env_admin_pw)

        if not auth_is_configured():
            # Kimlik doğrulama zorunludur: boş bırakılırsa güçlü bir şifre üretilir,
            # böylece sunucu asla şifresiz açıkta kalmaz.
            user = ask(f"{C.YELLOW}Kullanıcı adı{C.R} {C.DIM}[admin]{C.R}: ", "admin")
            CONFIG['username'] = user or 'admin'
            pw = ask(f"{C.YELLOW}Şifre{C.R} {C.DIM}(boş = güçlü rastgele üretilir){C.R}: ")
            if not pw:
                pw = secrets.token_urlsafe(12)
                generated_password = pw
            CONFIG['password_hash'] = hash_password(pw)
            role = 'admin' if ask_yn("Bu hesap admin yetkili olsun mu?", default=True) else 'user'
            db_add_user(CONFIG['username'], hash_password(pw), role, plain_password=pw)
            print(f"  {C.GREEN}✓{C.R} Hesap {USERS_DB} veritabanına kaydedildi.")

    if MODE == 'files':
        val = ask(f"Kişi başı yükleme limiti {C.DIM}(0=sınırsız){C.R} [0]: ", "0")
        try:
            CONFIG['upload_limit'] = int(val)
        except ValueError:
            CONFIG['upload_limit'] = 0

    if MODE == 'mail':
        domain = ask(f"{C.YELLOW}Mail domain{C.R} {C.DIM}(ör: gizli.net, stealth.io){C.R}: ")
        if domain:
            MAIL_CONFIG['domain'] = domain
        port = ask(f"{C.YELLOW}SMTP port{C.R} {C.DIM}[2525]{C.R}: ", "2525")
        try:
            MAIL_CONFIG['smtp_port'] = int(port)
        except ValueError:
            pass
        ttl = ask(f"{C.YELLOW}TTL dakika{C.R} {C.DIM}(otomatik silme süresi) [60]{C.R}: ", "60")
        try:
            MAIL_CONFIG['ttl'] = int(ttl) * 60
        except ValueError:
            pass

    print()
    configs = []
    active_users = load_users()
    if active_users:
        configs.append(f"{C.GREEN}Yetkililer:{len(active_users)}{C.R}")
    if CONFIG['password_hash']:
        configs.append(f"{C.GREEN}Şifre{C.R} ({CONFIG['username']})")
    if CONFIG['admin_password_hash']:
        configs.append(f"{C.GREEN}Admin{C.R}")
    if CONFIG['upload_limit'] > 0:
        configs.append(f"{C.GREEN}Limit:{CONFIG['upload_limit']}{C.R}")
    if MODE == 'mail' and MAIL_CONFIG['domain'] != 'localhost':
        configs.append(f"{C.GREEN}@{MAIL_CONFIG['domain']}{C.R}")
    modes = {'files': '📁 Dosya Paylaşımı', 'chat': '💬 Sohbet', 'anon': '👤 Anonim', 'mail': '📧 Temp Mail'}
    print(f"  {C.B}Mod:{C.R} {modes[MODE]}")
    if configs:
        print(f"  {C.B}Ayarlar:{C.R} {' · '.join(configs)}")
    if generated_password:
        print()
        print(f"  {C.YELLOW}⚠ Otomatik şifre üretildi — bir yere kaydedin:{C.R}")
        print(f"    {C.B}Kullanıcı:{C.R} {CONFIG['username']}")
        print(f"    {C.B}Şifre:{C.R}    {C.WHITE}{generated_password}{C.R}")
    if not any(u['role'] == 'admin' for u in active_users) and not CONFIG['admin_password_hash']:
        print(f"  {C.DIM}Admin paneli kapalı (admin yetkili kullanıcı tanımlanmadı).{C.R}")
    print()


def show_menu():
    srv = f"{C.GREEN}●{C.R}" if server_instance else f"{C.RED}●{C.R}"
    tun_active = tunnel_process and tunnel_process.poll() is None
    tun = f"{C.GREEN}●{C.R}" if tun_active else f"{C.RED}●{C.R}"
    tun_label = f" ({ACTIVE_TUNNEL_TYPE})" if tun_active else ""
    modes = {'files': '📁', 'chat': '💬', 'anon': '👤', 'mail': '📧'}

    print()
    print(f"  {C.BLUE}{'─'*48}{C.R}")
    print(f"  {C.DIM}Sunucu {srv}  Tunnel {tun}{tun_label}  Mod {modes.get(MODE,'?')}  Port {PORT}{C.R}")
    if tunnel_url:
        print(f"  {C.CYAN}{tunnel_url}{C.R}")
    print(f"  {C.BLUE}{'─'*48}{C.R}")
    print()
    print(f"  {C.CYAN}[1]{C.R} Sunucuyu başlat        {C.CYAN}[6]{C.R} Portu değiştir")
    print(f"  {C.CYAN}[2]{C.R} Sunucuyu durdur        {C.CYAN}[7]{C.R} Dosyaları listele")
    print(f"  {C.CYAN}[3]{C.R} Tunnel aç              {C.CYAN}[8]{C.R} Ayarları değiştir")
    print(f"  {C.CYAN}[4]{C.R} Tunnel kapat           {C.CYAN}[9]{C.R} Temizle (chat/log)")
    print(f"  {C.CYAN}[5]{C.R} Durum göster           {C.RED}[0]{C.R} Çıkış")
    print()
    print(f"  {C.MAGENTA}[i]{C.R} Bağımlılık kur        {C.MAGENTA}[r]{C.R} Uzak dosya çek")
    mail_icon = f"{C.GREEN}●{C.R}" if smtp_server_instance else f"{C.RED}●{C.R}"
    print(f"  {C.MAGENTA}[m]{C.R} Mail sunucu {mail_icon}          ")
    print()


def list_files_cli():
    files = get_file_list()
    if not files:
        print(f"  {C.DIM}Dosya yok.{C.R}")
        return
    print()
    for f in files:
        ext_color = C.CYAN if f['ext'] in ('.py', '.js') else C.GREEN if f['ext'] in ('.txt', '.md') else C.MAGENTA if f['ext'] in ('.png', '.jpg', '.gif') else C.WHITE
        print(f"  {ext_color}{f['name']:30s}{C.R} {C.DIM}{f['size_str']:>10s}  {f['mtime_str']}{C.R}")
    total = sum(f['size'] for f in files)
    print(f"\n  {C.B}{len(files)} dosya{C.R} · {C.DIM}{format_size(total)}{C.R}")


def main():
    global PORT

    clear_screen()
    print_banner()

    # Startup dependency check
    deps = check_dependencies()
    missing = [d for d in deps if not d['installed']]
    if missing:
        print(f"  {C.YELLOW}⚠ {len(missing)} eksik bağımlılık:{C.R} {', '.join(d['name'] for d in missing)}")
        print(f"  {C.DIM}Menüden [i] ile kurabilirsiniz.{C.R}")
        print()

    select_mode()
    configure()

    while True:
        show_menu()
        try:
            choice = input(f"  {C.YELLOW}>{C.R} ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print(f"\n")
            stop_tunnel()
            stop_server()
            print(f"  {C.DIM}Güle güle!{C.R}")
            sys.exit(0)

        if choice == '1':
            start_server()
        elif choice == '2':
            stop_server()
        elif choice == '3':
            start_tunnel()
        elif choice == '4':
            stop_tunnel()
        elif choice == '5':
            s_srv = f"{C.GREEN}AKTİF{C.R}" if server_instance else f"{C.RED}KAPALI{C.R}"
            tun_on = tunnel_process and tunnel_process.poll() is None
            s_tun = f"{C.GREEN}AKTİF ({ACTIVE_TUNNEL_TYPE}){C.R}" if tun_on else f"{C.RED}KAPALI{C.R}"
            modes = {'files': 'Dosya Paylaşımı', 'chat': 'Sohbet', 'anon': 'Anonim', 'mail': 'Temp Mail'}
            print(f"\n  {C.B}Sunucu:{C.R}  {s_srv}")
            print(f"  {C.B}Tunnel:{C.R}  {s_tun}")
            print(f"  {C.B}Mod:{C.R}     {modes[MODE]}")
            print(f"  {C.B}Port:{C.R}    {PORT}")
            if server_instance:
                print(f"  {C.B}Yerel:{C.R}   {C.CYAN}http://0.0.0.0:{PORT}{C.R}")
            if tunnel_url:
                print(f"  {C.B}Tunnel:{C.R}  {C.CYAN}{tunnel_url}{C.R}")
            n_users = len(load_users())
            if n_users:
                print(f"  {C.B}Yetkili:{C.R}  {n_users} kişi ({USERS_DB})")
            elif CONFIG['password_hash']:
                print(f"  {C.B}Şifre:{C.R}   AKTİF ({CONFIG['username']})")
            if CONFIG['admin_password_hash']:
                print(f"  {C.B}Admin:{C.R}   {C.CYAN}http://0.0.0.0:{PORT}/admin{C.R}")
            now = time.time()
            active = [u for u in online_users.values() if now - u['ts'] < 30]
            if active:
                print(f"  {C.B}Online:{C.R}  {', '.join(u['nick'] for u in active)}")
            print(f"  {C.B}Dosya:{C.R}   {len(get_file_list())} adet")
        elif choice == '6':
            if server_instance:
                print(f"  {C.RED}Önce sunucuyu durdurun (2).{C.R}")
                continue
            try:
                new_port = int(input(f"  {C.YELLOW}Yeni port:{C.R} ").strip())
                if 1 <= new_port <= 65535:
                    PORT = new_port
                    print(f"  {C.GREEN}✓{C.R} Port → {PORT}")
                else:
                    print(f"  {C.RED}Geçersiz port.{C.R}")
            except ValueError:
                print(f"  {C.RED}Geçersiz giriş.{C.R}")
        elif choice == '7':
            list_files_cli()
        elif choice == '8':
            if server_instance:
                print(f"  {C.RED}Önce sunucuyu durdurun (2).{C.R}")
                continue
            clear_screen()
            print_banner()
            select_mode()
            configure()
        elif choice == '9':
            chat_messages.clear()
            upload_log.clear()
            upload_counts.clear()
            online_users.clear()
            print(f"  {C.GREEN}✓{C.R} Temizlendi.")
        elif choice == 'i':
            install_menu()
        elif choice == 'r':
            remote_pull_menu()
        elif choice == 'm':
            mail_menu()
        elif choice == '0':
            stop_mail_server()

            stop_tunnel()
            stop_server()
            print(f"  {C.DIM}Güle güle!{C.R}")
            sys.exit(0)
        else:
            print(f"  {C.RED}Geçersiz seçim.{C.R}")


if __name__ == '__main__':
    main()
