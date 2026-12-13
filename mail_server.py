#!/usr/bin/env python3
"""
Temp Mail Server — Tek komut, sıfır oturum, sıfır iz
python3 mail_server.py → her şey otomatik başlar
Ctrl+C → her şey silinir
"""

import sys, os, json, time, threading, subprocess, shutil, re, smtplib, http.server,base64,hmac,urllib.parse, urllib.request, secrets, socket, webbrowser
from datetime import datetime

# Auto-install
def _auto_install():
    pkgs = {'aiosmtpd': 'aiosmtpd', 'socks': 'PySocks'}
    for mod, pip_name in pkgs.items():
        try:
            __import__(mod)
        except ImportError:
            print(f"  [*] {pip_name} kuruluyor...")
            for cmd in [
                [sys.executable, '-m', 'pip', 'install', '--break-system-packages', pip_name],
                [sys.executable, '-m', 'pip', 'install', '--user', pip_name],
                ['pip3', 'install', pip_name],
            ]:
                try:
                    subprocess.check_call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    print(f"  [✓] {pip_name} kuruldu.")
                    break
                except Exception:
                    continue

_auto_install()
import socks


# Colors

class C:
    R='\033[0m';B='\033[1m';DIM='\033[2m'
    RED='\033[91m';GREEN='\033[92m';YELLOW='\033[93m'
    BLUE='\033[94m';MAGENTA='\033[95m';CYAN='\033[96m'
    WHITE='\033[97m';BG_GREEN='\033[42m'

# State — hepsi RAM, disk'e hiçbir şey yazılmaz

PORT = 8025
SMTP_PORT = 2525
WEB_HOST = os.environ.get('MAIL_WEB_HOST', '127.0.0.1')
WEB_USER = os.environ.get('MAIL_WEB_USER', 'admin')
WEB_PASSWORD = os.environ.get('MAIL_WEB_PASSWORD') or os.environ.get('SITE_PASSWORD') or ''
_web_pw_generated = False
DOMAIN = 'tempmail.local'
TTL = 3600

# SMTP relay — mail.tm hesabı otomatik kullanılır, Gmail opsiyonel yedek
RELAY = {'user': '', 'pass': '', 'host': 'smtp.gmail.com', 'port': 587}

mail_inbox = []
mail_outbox = []
smtp_controller = None
server_instance = None
tunnel_process = None
tunnel_url = None
tor_process = None
TOR_SOCKS_PORT = 9150
TOR_CONTROL_PORT = 9151
TOR_CONTROL_PASS = secrets.token_hex(8)

_poller_stop = threading.Event()

# Tüm temp mail hesapları burada — birden fazla provider, birden fazla domain
# Her eleman: {'provider': str, 'address': str, 'token': str, 'password': str, 'id': str, 'active': bool}
temp_accounts = []
_active_index = 0  # aktif hesabın indexi

def mail_id():
    return secrets.token_hex(8)

def _active_account():
    """Şu an aktif olan temp mail hesabını döndür"""
    if not temp_accounts:
        return None
    idx = _active_index % len(temp_accounts)
    return temp_accounts[idx]

def _all_addresses():
    """Tüm temp mail adreslerini döndür"""
    return [a['address'] for a in temp_accounts]


# Çoklu Provider — mail.tm + maildrop + guerrillamail

# --- Generic HTTP helper ---
def _api_req(base_url, path, method='GET', data=None, token=None, timeout=15):
    url = base_url + path
    headers = {'Accept': 'application/json', 'User-Agent': 'Mozilla/5.0'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    body = None
    if data is not None:
        headers['Content-Type'] = 'application/json'
        body = json.dumps(data).encode()
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    r = urllib.request.urlopen(req, timeout=timeout)
    raw = r.read()
    if not raw:
        return {}
    return json.loads(raw)

# --- Provider: mail.tm ---
def _mailtm_get_domains():
    try:
        data = _api_req('https://api.mail.tm', '/domains')
        if isinstance(data, dict):
            data = data.get('hydra:member', data.get('member', []))
        if isinstance(data, list):
            return [d['domain'] for d in data if d.get('isActive', True)]
    except Exception:
        pass
    return []

def _mailtm_create_account(domain):
    user = secrets.token_hex(5)
    addr = f'{user}@{domain}'
    pwd = secrets.token_hex(12)
    acc = _api_req('https://api.mail.tm', '/accounts', method='POST', data={'address': addr, 'password': pwd})
    tok = _api_req('https://api.mail.tm', '/token', method='POST', data={'address': addr, 'password': pwd})
    return {
        'provider': 'mail.tm', 'address': acc.get('address', addr),
        'token': tok.get('token', ''), 'password': pwd,
        'id': acc.get('id', ''), 'active': True,
        'base_url': 'https://api.mail.tm',
        '_all_domains': [],
    }

def _mailtm_poll_account(acc):
    data = _api_req(acc['base_url'], '/messages', token=acc['token'])
    msgs = data if isinstance(data, list) else data.get('hydra:member', [])
    known_ids = {m.get('ext_id') for m in mail_inbox if m.get('ext_id')}
    for msg in msgs:
        mid = msg.get('id', '')
        if mid in known_ids:
            continue
        detail = _api_req(acc['base_url'], f'/messages/{mid}', token=acc['token'])
        from_addr = ''
        if detail.get('from'):
            f = detail['from']
            from_addr = f.get('address', '') if isinstance(f, dict) else str(f)
        subject = detail.get('subject', '(konu yok)')
        body = detail.get('text', '') or detail.get('intro', '')
        entry = {
            'id': mail_id(), 'ext_id': mid,
            'from': from_addr, 'to': acc['address'],
            'subject': subject, 'body': body[:10000],
            'time': datetime.now().strftime('%H:%M:%S'),
            'timestamp': time.time(), 'ttl_at': time.time() + TTL,
            'read': False,
        }
        mail_inbox.append(entry)
        print(f"  {C.MAGENTA}[←]{C.R} {from_addr} → {acc['address']}: {subject[:40]}")

def _mailtm_delete_account(acc):
    try:
        _api_req(acc['base_url'], f'/accounts/{acc["id"]}', method='DELETE', token=acc['token'])
    except Exception:
        pass

# --- Provider: Maildrop ---
# En basit: hesap yok, token yok, sadece isim seç → inbox oku
# GraphQL API: https://api.maildrop.cc/graphql

def _maildrop_get_domains():
    return ['maildrop.cc']

def _maildrop_create_account(domain):
    user = secrets.token_hex(5)
    addr = f'{user}@maildrop.cc'
    return {
        'provider': 'maildrop', 'address': addr,
        'token': '', 'password': '', 'id': user,
        'active': True, 'base_url': 'https://api.maildrop.cc/graphql',
        '_all_domains': ['maildrop.cc'],
    }

def _maildrop_gql(query):
    url = 'https://api.maildrop.cc/graphql'
    data = json.dumps({'query': query}).encode()
    req = urllib.request.Request(url, data=data, headers={
        'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': 'Mozilla/5.0'
    })
    r = urllib.request.urlopen(req, timeout=15)
    return json.loads(r.read())

def _maildrop_poll_account(acc):
    mailbox = acc['id']
    resp = _maildrop_gql(f'{{ inbox(mailbox:"{mailbox}") {{ id headerfrom subject date }} }}')
    msgs = resp.get('data', {}).get('inbox', [])
    known_ids = {m.get('ext_id') for m in mail_inbox if m.get('ext_id')}
    for msg in msgs:
        mid = f"md_{msg.get('id', '')}"
        if mid in known_ids:
            continue
        # Tam içerik al
        body = ''
        try:
            detail = _maildrop_gql(f'{{ message(mailbox:"{mailbox}", id:"{msg["id"]}") {{ id headerfrom subject date body html }} }}')
            m_data = detail.get('data', {}).get('message', {})
            body = m_data.get('body', '') or m_data.get('html', '')
        except Exception:
            pass
        from_addr = msg.get('headerfrom', '')
        subject = msg.get('subject', '(konu yok)')
        entry = {
            'id': mail_id(), 'ext_id': mid,
            'from': from_addr, 'to': acc['address'],
            'subject': subject, 'body': body[:10000],
            'time': datetime.now().strftime('%H:%M:%S'),
            'timestamp': time.time(), 'ttl_at': time.time() + TTL,
            'read': False,
        }
        mail_inbox.append(entry)
        print(f"  {C.MAGENTA}[←]{C.R} {from_addr} → {acc['address']}: {subject[:40]}")

def _maildrop_delete_account(acc):
    pass  # Maildrop'ta hesap silme yok, zaten geçici

# --- Provider: GuerrillaMail ---
GM_BASE = 'https://api.guerrillamail.com/ajax.php'

def _gm_req(**params):
    qs = urllib.parse.urlencode(params)
    url = f'{GM_BASE}?{qs}'
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'Mozilla/5.0'})
    r = urllib.request.urlopen(req, timeout=15)
    return json.loads(r.read())

def _gm_get_domains():
    # GuerrillaMail'in aktif domain'i API'den döner
    return ['guerrillamailblock.com']

def _gm_create_account(domain):
    data = _gm_req(f='get_email_address', lang='en')
    sid = data.get('sid_token', '')
    addr = data.get('email_addr', '')
    return {
        'provider': 'guerrillamail', 'address': addr,
        'token': sid, 'password': '', 'id': sid,
        'active': True, 'base_url': GM_BASE,
        '_all_domains': ['guerrillamailblock.com'],
    }

def _gm_poll_account(acc):
    sid = acc.get('token', '')
    if not sid:
        return
    data = _gm_req(f='check_email', seq=0, sid_token=sid)
    msgs = data.get('list', [])
    known_ids = {m.get('ext_id') for m in mail_inbox if m.get('ext_id')}
    for msg in msgs:
        mid = f"gm_{msg.get('mail_id', '')}"
        if mid in known_ids:
            continue
        from_addr = msg.get('mail_from', '')
        subject = msg.get('mail_subject', '(konu yok)')
        body = msg.get('mail_excerpt', '')
        # Tam içerik için fetch et
        try:
            detail = _gm_req(f='fetch_email', email_id=msg['mail_id'], sid_token=sid)
            body = detail.get('mail_body', body)
        except Exception:
            pass
        entry = {
            'id': mail_id(), 'ext_id': mid,
            'from': from_addr, 'to': acc['address'],
            'subject': subject, 'body': body[:10000],
            'time': datetime.now().strftime('%H:%M:%S'),
            'timestamp': time.time(), 'ttl_at': time.time() + TTL,
            'read': False,
        }
        mail_inbox.append(entry)
        print(f"  {C.MAGENTA}[←]{C.R} {from_addr} → {acc['address']}: {subject[:40]}")

def _gm_delete_account(acc):
    sid = acc.get('token', '')
    if sid:
        try:
            _gm_req(f='forget_me', sid_token=sid)
        except Exception:
            pass

# --- Ortak fonksiyonlar ---
PROVIDERS = {
    'mail.tm': {
        'domains': _mailtm_get_domains,
        'create': _mailtm_create_account,
        'poll': _mailtm_poll_account,
        'delete': _mailtm_delete_account,
    },
    'maildrop': {
        'domains': _maildrop_get_domains,
        'create': _maildrop_create_account,
        'poll': _maildrop_poll_account,
        'delete': _maildrop_delete_account,
    },
    'guerrillamail': {
        'domains': _gm_get_domains,
        'create': _gm_create_account,
        'poll': _gm_poll_account,
        'delete': _gm_delete_account,
    },
}

def tempmail_create_all():
    """Her provider'dan bir hesap oluştur"""
    count = 0
    for name, prov in PROVIDERS.items():
        try:
            domains = prov['domains']()
            if not domains:
                print(f"  {C.YELLOW}⚠ {name}: domain bulunamadı{C.R}")
                continue
            domain = domains[0]
            acc = prov['create'](domain)
            temp_accounts.append(acc)
            count += 1
            print(f"  {C.GREEN}✓{C.R} {name}: {C.CYAN}{C.B}{acc['address']}{C.R}")
            # Diğer domainleri de kaydet (ek hesap oluşturmak için)
            acc['_all_domains'] = domains
        except Exception as e:
            print(f"  {C.RED}✗ {name}: {e}{C.R}")
    return count > 0

def tempmail_add_address(domain):
    """Belirli bir domain'de yeni adres oluştur"""
    for name, prov in PROVIDERS.items():
        try:
            available = prov['domains']()
            if domain in available:
                acc = prov['create'](domain)
                temp_accounts.append(acc)
                print(f"  {C.GREEN}✓{C.R} Yeni adres: {C.CYAN}{C.B}{acc['address']}{C.R}")
                return acc
        except Exception:
            continue
    return None

def tempmail_get_all_domains():
    """Tüm provider'lardan mevcut domainleri döndür"""
    all_doms = []
    for acc in temp_accounts:
        for d in acc.get('_all_domains', []):
            if d not in all_doms:
                all_doms.append(d)
    return all_doms

def tempmail_poll_all():
    """Tüm hesapların inbox'ını kontrol et"""
    for acc in temp_accounts:
        if not acc.get('active'):
            continue
        prov = PROVIDERS.get(acc['provider'])
        if prov:
            try:
                prov['poll'](acc)
            except Exception:
                pass

def _tempmail_poller():
    """Background thread — tüm hesapları 6 saniyede bir kontrol et"""
    while not _poller_stop.is_set():
        if not temp_accounts:
            _poller_stop.wait(6)
            continue
        try:
            tempmail_poll_all()
        except Exception:
            pass
        _poller_stop.wait(6)

def tempmail_destroy_all():
    """Tüm temp mail hesaplarını sil"""
    _poller_stop.set()
    for acc in temp_accounts:
        prov = PROVIDERS.get(acc['provider'])
        if prov:
            try:
                prov['delete'](acc)
            except Exception:
                pass
    temp_accounts.clear()


# MX Resolver

KNOWN_MX = {
    'gmail.com': 'gmail-smtp-in.l.google.com',
    'googlemail.com': 'gmail-smtp-in.l.google.com',
    'yahoo.com': 'mta5.am0.yahoodns.net',
    'outlook.com': 'outlook-com.olc.protection.outlook.com',
    'hotmail.com': 'outlook-com.olc.protection.outlook.com',
    'live.com': 'outlook-com.olc.protection.outlook.com',
    'icloud.com': 'mx01.mail.icloud.com',
    'protonmail.com': 'mail.protonmail.ch',
    'proton.me': 'mail.protonmail.ch',
    'yandex.com': 'mx.yandex.net',
}

def resolve_mx(domain):
    for cmd in [
        ['nslookup', '-type=mx', domain],
        ['dig', '+short', 'MX', domain],
        ['host', '-t', 'mx', domain],
    ]:
        try:
            out = subprocess.check_output(cmd, timeout=5, stderr=subprocess.DEVNULL).decode()
            mxs = re.findall(r'\d+\s+([\w\.\-]+\.[\w]+)', out)
            if mxs:
                return mxs[0].rstrip('.')
        except Exception:
            continue
    return KNOWN_MX.get(domain, domain)


# Tor — otomatik başlat / durdur

def _tor_is_running():
    """Check if Tor SOCKS proxy is responding"""
    s = socket.socket()
    try:
        s.settimeout(2)
        s.connect(('127.0.0.1', TOR_SOCKS_PORT))
        return True
    except Exception:
        return False
    finally:
        s.close()

def start_tor():
    global tor_process, TOR_SOCKS_PORT
    if _tor_is_running():
        print(f"  {C.GREEN}✓{C.R} Tor zaten çalışıyor (:{TOR_SOCKS_PORT})")
        return True

    tor_bin = shutil.which('tor')
    if not tor_bin:
        print(f"  {C.RED}✗ Tor kurulu değil!{C.R}")
        print(f"  {C.DIM}  sudo apt install tor{C.R}")
        return False

    # Port çakışması varsa alternatif dene
    for candidate_port in [9150, 9250, 9350]:
        try:
            ts = socket.socket(); ts.settimeout(1)
            ts.bind(('127.0.0.1', candidate_port)); ts.close()
            TOR_SOCKS_PORT = candidate_port
            break
        except OSError:
            try: ts.close()
            except Exception: pass
            continue

    # Control port — devre rotasyonu için (NEWNYM sinyali)
    global TOR_CONTROL_PORT
    ctrl_port = TOR_SOCKS_PORT + 1
    TOR_CONTROL_PORT = ctrl_port
    # tor --hash-password ile hash oluştur
    hashed = ''
    try:
        hashed = subprocess.check_output([tor_bin, '--hash-password', TOR_CONTROL_PASS],
                                          timeout=5, stderr=subprocess.DEVNULL).decode().strip()
    except Exception:
        pass
    ctrl_lines = ''
    if hashed:
        ctrl_lines = f"ControlPort {ctrl_port}\nHashedControlPassword {hashed}\n"
    torrc = (
        f"SocksPort {TOR_SOCKS_PORT}\n"
        f"{ctrl_lines}"
        f"DataDirectory /tmp/.tor_tempmail_{os.getpid()}\n"
        f"Log notice stderr\n"
    )
    torrc_path = f"/tmp/.torrc_tempmail_{os.getpid()}"
    with open(torrc_path, 'w') as f:
        f.write(torrc)

    print(f"  {C.DIM}Tor başlatılıyor...{C.R}", end=' ', flush=True)
    tor_process = subprocess.Popen(
        [tor_bin, '-f', torrc_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True
    )

    # Bağlantı bekle (max 30sn)
    for i in range(30):
        if _tor_is_running():
            print(f"{C.GREEN}✓ Bağlandı!{C.R}")
            return True
        time.sleep(1)
        if tor_process.poll() is not None:
            err = tor_process.stderr.read()[:200] if tor_process.stderr else ''
            print(f"{C.RED}✗ Tor çöktü: {err}{C.R}")
            return False

    print(f"{C.RED}✗ Tor zaman aşımı{C.R}")
    stop_tor()
    return False

def stop_tor():
    global tor_process
    if tor_process:
        tor_process.terminate()
        try: tor_process.wait(5)
        except Exception: tor_process.kill()
        tor_process = None
    # Geçici dosyaları temizle
    for p in [f"/tmp/.torrc_tempmail_{os.getpid()}", f"/tmp/.tor_tempmail_{os.getpid()}"]:
        try:
            if os.path.isfile(p):
                os.remove(p)
            elif os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
        except Exception:
            pass

def tor_new_circuit():
    """Tor'dan yeni devre iste — farklı çıkış IP'si alır"""
    try:
        s = socket.socket()
        s.settimeout(5)
        s.connect(('127.0.0.1', TOR_CONTROL_PORT))
        s.sendall(f'AUTHENTICATE "{TOR_CONTROL_PASS}"\r\n'.encode())
        resp = s.recv(256).decode()
        if '250' not in resp:
            s.close()
            return False
        s.sendall(b'SIGNAL NEWNYM\r\n')
        resp = s.recv(256).decode()
        s.close()
        return '250' in resp
    except Exception:
        return False


# Mail cleanup

def mail_cleanup():
    now = time.time()
    mail_inbox[:] = [m for m in mail_inbox if m.get('ttl_at', now + 1) > now]


# Send mail — çoklu yöntem, hesap gerekmez


def _send_via_brevo_free(from_addr, to_addr, subject, body):
    """Brevo (eski Sendinblue) ücretsiz SMTP — 300 mail/gün, hesap lazım ama ücretsiz.
    API key environment variable'da veya web UI'dan girilir."""
    api_key = os.environ.get('BREVO_API_KEY', '') or os.environ.get('SENDINBLUE_API_KEY', '')
    if not api_key:
        raise Exception('BREVO_API_KEY yok (ücretsiz: brevo.com → API key al)')

    data = {
        'sender': {'email': from_addr, 'name': from_addr.split('@')[0]},
        'to': [{'email': to_addr}],
        'subject': subject or '(konu yok)',
        'textContent': body,
    }
    body_bytes = json.dumps(data).encode()
    req = urllib.request.Request(
        'https://api.brevo.com/v3/smtp/email',
        data=body_bytes,
        headers={
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'api-key': api_key,
        },
        method='POST'
    )
    r = urllib.request.urlopen(req, timeout=15)
    result = json.loads(r.read())
    if result.get('messageId'):
        return from_addr
    raise Exception(f"Brevo yanıtı: {json.dumps(result)[:200]}")


def _send_via_smtp2go_free(from_addr, to_addr, subject, body):
    """SMTP2GO ücretsiz — 1000 mail/ay, hesap lazım ama ücretsiz."""
    api_key = os.environ.get('SMTP2GO_API_KEY', '')
    if not api_key:
        raise Exception('SMTP2GO_API_KEY yok (ücretsiz: smtp2go.com → API key al)')

    data = {
        'api_key': api_key,
        'sender': from_addr,
        'to': [to_addr],
        'subject': subject or '(konu yok)',
        'text_body': body,
    }
    body_bytes = json.dumps(data).encode()
    req = urllib.request.Request(
        'https://api.smtp2go.com/v3/email/send',
        data=body_bytes,
        headers={'Content-Type': 'application/json'},
        method='POST'
    )
    r = urllib.request.urlopen(req, timeout=15)
    result = json.loads(r.read())
    if result.get('data', {}).get('succeeded'):
        return from_addr
    raise Exception(f"SMTP2GO yanıtı: {json.dumps(result)[:200]}")


def send_mail(from_addr, to_addr, subject, body):
    import email.mime.text as mt
    import email.utils

    if '@' not in from_addr:
        act = _active_account()
        default_domain = act['address'].split('@')[1] if act else DOMAIN
        from_addr = from_addr + '@' + default_domain
    if not to_addr or '@' not in to_addr:
        return False, 'Geçersiz alıcı adresi'

    from_domain = from_addr.split('@')[1]
    to_domain = to_addr.split('@')[1]

    import copy

    # Gönderim yöntemleri — sıralı dene
    methods = []

    # 1. Temp hesap SMTP — en güvenilir, ISP bloğunu bypass eder
    has_mailtm = any(a['provider'] == 'mail.tm' and a.get('token') for a in temp_accounts)
    if has_mailtm:
        methods.append(('temp-smtp', lambda: _send_via_temp_smtp(to_addr, subject, body)))
        methods.append(('mailtm-api', lambda: _send_via_mailtm_api(to_addr, subject, body)))

    # 2. GuerrillaMail API
    has_gm = any(a['provider'] == 'guerrillamail' and a.get('token') for a in temp_accounts)
    if has_gm:
        methods.append(('guerrilla-api', lambda: _send_via_guerrilla_api(to_addr, subject, body)))

    # 3. Tor üzerinden MX
    if _tor_is_running():
        msg_tor = mt.MIMEText(body, 'plain', 'utf-8')
        msg_tor['From'] = from_addr
        msg_tor['Reply-To'] = from_addr
        msg_tor['To'] = to_addr
        msg_tor['Subject'] = subject or '(konu yok)'
        msg_tor['Date'] = email.utils.formatdate(localtime=True)
        msg_tor['Message-ID'] = email.utils.make_msgid(domain=from_domain)
        methods.append(('tor-mx', lambda m=msg_tor: (_send_via_tor(m, from_addr, to_addr, to_domain), from_addr)[1]))

    # 4. Gmail relay varsa
    if RELAY['user'] and RELAY['pass']:
        msg_relay = mt.MIMEText(body, 'plain', 'utf-8')
        msg_relay['From'] = from_addr
        msg_relay['Reply-To'] = from_addr
        msg_relay['To'] = to_addr
        msg_relay['Subject'] = subject or '(konu yok)'
        msg_relay['Date'] = email.utils.formatdate(localtime=True)
        msg_relay['Message-ID'] = email.utils.make_msgid(domain=from_domain)
        methods.append(('gmail-relay', lambda m=msg_relay: (_send_via_relay(m, from_addr, to_addr), from_addr)[1]))

    # 5. Doğrudan MX (son çare)
    msg_direct = mt.MIMEText(body, 'plain', 'utf-8')
    msg_direct['From'] = from_addr
    msg_direct['Reply-To'] = from_addr
    msg_direct['To'] = to_addr
    msg_direct['Subject'] = subject or '(konu yok)'
    msg_direct['Date'] = email.utils.formatdate(localtime=True)
    msg_direct['Message-ID'] = email.utils.make_msgid(domain=from_domain)
    methods.append(('direct-mx', lambda m=msg_direct: (_send_direct(m, from_addr, to_addr, to_domain), from_addr)[1]))

    errors = []
    for name, func in methods:
        try:
            actual_from = func()
            entry = {
                'id': mail_id(), 'from': actual_from or from_addr, 'to': to_addr,
                'subject': subject, 'body': body[:10000],
                'time': datetime.now().strftime('%H:%M:%S'),
                'status': f'sent ({name})',
            }
            mail_outbox.append(entry)
            print(f"  {C.GREEN}[→]{C.R} {actual_from or from_addr} → {to_addr} [{name}]")
            return True, f'Gönderildi ({name})'
        except Exception as e:
            errors.append(f'{name}: {e}')
            print(f"  {C.RED}[✗]{C.R} {name}: {e}")
            continue

    all_errors = ' | '.join(errors)
    entry = {
        'id': mail_id(), 'from': from_addr, 'to': to_addr,
        'subject': subject, 'body': body[:10000],
        'time': datetime.now().strftime('%H:%M:%S'),
        'status': f'hata: {all_errors[:200]}',
    }
    mail_outbox.append(entry)
    return False, all_errors


def _send_via_relay(msg, from_addr, to_addr):
    """Gmail SMTP relay"""
    if 'From' in msg:
        del msg['From']
    msg['From'] = f'{from_addr} <{RELAY["user"]}>'
    with smtplib.SMTP(RELAY['host'], RELAY['port'], timeout=20) as s:
        s.ehlo(); s.starttls(); s.ehlo()
        s.login(RELAY['user'], RELAY['pass'])
        s.sendmail(RELAY['user'], [to_addr], msg.as_string())


def _send_via_tor(msg, from_addr, to_addr, to_domain):
    """Tor SOCKS proxy üzerinden MX'e gönder — devre rotasyonlu, max 5 deneme"""
    mx = resolve_mx(to_domain)
    from_domain = from_addr.split('@')[1]
    import copy

    last_err = None
    for attempt in range(5):
        if attempt > 0:
            ok = tor_new_circuit()
            if ok:
                print(f"  {C.DIM}  Tor yeni devre #{attempt+1}...{C.R}")
                time.sleep(3)  # yeni devrenin hazır olması için
            else:
                print(f"  {C.DIM}  Tor devre rotasyonu başarısız, mevcut devre ile devam{C.R}")

        for port in [25, 587]:
            sock = None
            try:
                sock = socks.socksocket()
                sock.set_proxy(socks.SOCKS5, '127.0.0.1', TOR_SOCKS_PORT)
                sock.settimeout(20)
                sock.connect((mx, port))

                smtp_obj = smtplib.SMTP()
                smtp_obj._host = mx
                smtp_obj.sock = sock
                code, banner = smtp_obj.getreply()
                if code == 421:
                    if sock:
                        try: sock.close()
                        except Exception: pass
                    last_err = smtplib.SMTPConnectError(code, f'Tor exit IP engelli (deneme {attempt+1}/5)')
                    break  # bu devreyi bırak, yeni devre dene
                if code != 220:
                    raise smtplib.SMTPConnectError(code, banner)
                smtp_obj.ehlo(from_domain)
                try:
                    smtp_obj.starttls()
                    smtp_obj.ehlo(from_domain)
                except (smtplib.SMTPNotSupportedError, smtplib.SMTPException):
                    pass
                smtp_obj.sendmail(from_addr, [to_addr], msg.as_string())
                smtp_obj.quit()
                print(f"  {C.GREEN}  Tor deneme #{attempt+1} başarılı!{C.R}")
                return  # success
            except smtplib.SMTPConnectError as e:
                last_err = e
                if sock:
                    try: sock.close()
                    except Exception: pass
                if e.smtp_code == 421:
                    break  # yeni devre dene
                continue
            except Exception as e:
                last_err = e
                if sock:
                    try: sock.close()
                    except Exception: pass
                continue

    raise last_err or Exception('Tor MX bağlantısı başarısız (5 devre denendi)')


def _send_direct(msg, from_addr, to_addr, to_domain):
    """Doğrudan MX sunucuya gönder"""
    mx = resolve_mx(to_domain)
    sent = False
    last_err = None
    for port in [25, 587, 465]:
        try:
            if port == 465:
                with smtplib.SMTP_SSL(mx, port, timeout=5) as s:
                    s.ehlo(from_addr.split('@')[1])
                    s.sendmail(from_addr, [to_addr], msg.as_string())
                    sent = True; break
            else:
                with smtplib.SMTP(mx, port, timeout=5) as s:
                    s.ehlo(from_addr.split('@')[1])
                    try:
                        s.starttls()
                        s.ehlo(from_addr.split('@')[1])
                    except Exception:
                        pass
                    s.sendmail(from_addr, [to_addr], msg.as_string())
                    sent = True; break
        except Exception as e:
            last_err = e
            continue
    if not sent:
        raise last_err or Exception('MX bağlantısı başarısız')



# SMTP Inbound (aiosmtpd)

def start_smtp():
    global smtp_controller
    from aiosmtpd.controller import Controller

    class Handler:
        async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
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
            for line in raw.split('\n'):
                if not in_body:
                    if line.strip() == '':
                        in_body = True
                    elif line.lower().startswith('subject:'):
                        subject = line[8:].strip()
                else:
                    body_lines.append(line)

            for rcpt in envelope.rcpt_tos:
                entry = {
                    'id': mail_id(), 'from': envelope.mail_from or '?',
                    'to': rcpt, 'subject': subject or '(konu yok)',
                    'body': '\n'.join(body_lines)[:10000],
                    'time': datetime.now().strftime('%H:%M:%S'),
                    'timestamp': now, 'ttl_at': now + TTL, 'read': False,
                }
                mail_inbox.append(entry)
                print(f"  {C.MAGENTA}[←]{C.R} {envelope.mail_from} → {rcpt}: {subject[:40]}")
            return '250 OK'

    try:
        smtp_controller = Controller(Handler(), hostname='0.0.0.0', port=SMTP_PORT)
        smtp_controller.start()
        return True
    except Exception as e:
        print(f"  {C.RED}✗ SMTP port {SMTP_PORT} hatası: {e}{C.R}")
        return False

 
# HTTP Handler — Web UI

def send_json(h, data, code=200):
    body = json.dumps(data, ensure_ascii=False).encode()
    h.send_response(code)
    h.send_header('Content-Type', 'application/json; charset=utf-8')
    h.send_header('Content-Length', str(len(body)))
    h.send_header('Cache-Control', 'no-store')
    h.send_header('Referrer-Policy', 'no-referrer')
    h.end_headers()
    h.wfile.write(body)

MAIL_HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'templates', 'mail_standalone.html')

def ensure_web_password():
    global WEB_PASSWORD, _web_pw_generated
    if not WEB_PASSWORD:
        WEB_PASSWORD = secrets.token_urlsafe(12)
        _web_pw_generated = True
    return WEB_PASSWORD


class WebHandler(http.server.BaseHTTPRequestHandler):
    def _check_auth(self):
        expected = ensure_web_password()
        auth = self.headers.get('Authorization', '')
        if auth.startswith('Basic '):
            try:
                raw = base64.b64decode(auth[6:]).decode('utf-8', 'replace')
                user, _, pw = raw.partition(':')
                if (hmac.compare_digest(user.encode(), WEB_USER.encode())
                        and hmac.compare_digest(pw.encode(), expected.encode())):
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="Temp Mail"')
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', '0')
        self.end_headers()
        return False

    def log_message(self, *a):
        pass

    def do_GET(self):
        if not self._check_auth():
            return
        path = urllib.parse.urlparse(self.path).path

        if path in ('/', '/mail'):
            try:
                with open(MAIL_HTML, 'rb') as f:
                    html = f.read()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Referrer-Policy', 'no-referrer')
                self.end_headers()
                self.wfile.write(html)
            except FileNotFoundError:
                self.send_error(500, 'mail_standalone.html bulunamadı')
            return

        if path == '/api/mail/inbox':
            mail_cleanup()
            now = time.time()
            mails = [{
                'id': m['id'], 'from': m['from'], 'to': m['to'],
                'subject': m['subject'], 'time': m['time'],
                'read': m.get('read', False),
                'ttl_min': max(0, int(m.get('ttl_at', now) - now) // 60),
            } for m in reversed(mail_inbox[-50:])]
            send_json(self, {'mails': mails, 'domain': DOMAIN})
            return

        if path == '/api/mail/outbox':
            mails = [{'id': m['id'], 'from': m['from'], 'to': m['to'],
                       'subject': m['subject'], 'time': m['time'], 'status': m['status']}
                      for m in reversed(mail_outbox[-50:])]
            send_json(self, {'mails': mails})
            return

        if path.startswith('/api/mail/read/'):
            mid = path.split('/')[-1]
            for m in mail_inbox:
                if m['id'] == mid:
                    m['read'] = True
                    send_json(self, m)
                    return
            for m in mail_outbox:
                if m['id'] == mid:
                    send_json(self, m)
                    return
            send_json(self, {'error': 'bulunamadı'}, 404)
            return

        if path == '/api/mail/status':
            send_json(self, {
                'enabled': True,
                'domain': DOMAIN,
                'smtp_port': SMTP_PORT,
                'ttl_min': TTL // 60,
                'inbox_count': len(mail_inbox),
                'outbox_count': len(mail_outbox),
                'relay_configured': bool(RELAY['user']),
                'relay_user': RELAY.get('user', ''),
                'tunnel': tunnel_url or '',
                'tor': _tor_is_running(),
                'temp_addresses': _all_addresses(),
                'temp_active': _active_account()['address'] if _active_account() else '',
                'temp_domains': tempmail_get_all_domains(),
            })
            return

        self.send_error(404)

    def do_POST(self):
        if not self._check_auth():
            return
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get('Content-Length', 0))

        if path == '/api/mail/send':
            try:
                raw = self.rfile.read(length) if length else b'{}'
                data = json.loads(raw)
                f = data.get('from', '').strip()
                t = data.get('to', '').strip()
                s = data.get('subject', '').strip()
                b = data.get('body', '').strip()
                if not f or not t or not b:
                    send_json(self, {'error': 'from, to, body gerekli'}, 400)
                    return
                ok, msg = send_mail(f, t, s, b)
                send_json(self, {'ok': ok, 'message': msg})
            except Exception as e:
                send_json(self, {'error': str(e)}, 500)
            return

        if path == '/api/mail/delete':
            try:
                data = json.loads(self.rfile.read(length) if length else b'{}')
                mid = data.get('id', '')
                mail_inbox[:] = [m for m in mail_inbox if m['id'] != mid]
                mail_outbox[:] = [m for m in mail_outbox if m['id'] != mid]
                send_json(self, {'ok': True})
            except Exception:
                self.send_error(400)
            return

        if path == '/api/mail/destroy-all':
            mail_inbox.clear()
            mail_outbox.clear()
            send_json(self, {'ok': True})
            return

        if path == '/api/mail/relay':
            try:
                data = json.loads(self.rfile.read(length) if length else b'{}')
                u = data.get('user', '').strip()
                p = data.get('pass', '').strip().replace(' ', '')
                if u and p:
                    # Test connection
                    with smtplib.SMTP('smtp.gmail.com', 587, timeout=10) as s:
                        s.ehlo(); s.starttls(); s.ehlo(); s.login(u, p)
                    RELAY['user'] = u
                    RELAY['pass'] = p
                    send_json(self, {'ok': True, 'message': 'Gmail relay bağlandı!'})
                else:
                    send_json(self, {'error': 'user ve pass gerekli'}, 400)
            except Exception as e:
                send_json(self, {'ok': False, 'error': f'Gmail bağlantı hatası: {e}'}, 400)
            return

        if path == '/api/mail/new-address':
            try:
                data = json.loads(self.rfile.read(length) if length else b'{}')
                domain = data.get('domain', '').strip()
                if not domain:
                    send_json(self, {'error': 'domain gerekli'}, 400)
                    return
                acc = tempmail_add_address(domain)
                if acc:
                    send_json(self, {'ok': True, 'address': acc['address'], 'all': _all_addresses()})
                else:
                    send_json(self, {'ok': False, 'error': f'{domain} için hesap oluşturulamadı'}, 400)
            except Exception as e:
                send_json(self, {'error': str(e)}, 500)
            return

        if path == '/api/mail/switch':
            global _active_index
            try:
                data = json.loads(self.rfile.read(length) if length else b'{}')
                addr = data.get('address', '').strip()
                for i, acc in enumerate(temp_accounts):
                    if acc['address'] == addr:
                        _active_index = i
                        send_json(self, {'ok': True, 'active': addr})
                        return
                send_json(self, {'error': 'adres bulunamadı'}, 404)
            except Exception as e:
                send_json(self, {'error': str(e)}, 500)
            return

        self.send_error(404)

# Tunnel

TUNNEL_CMDS = {
    'cloudflared': {
        'check': lambda: shutil.which('cloudflared'),
        'cmd': lambda p: ['cloudflared', 'tunnel', '--url', f'http://localhost:{p}'],
        'regex': re.compile(r'https://[a-zA-Z0-9\-]+\.trycloudflare\.com'),
    },
    'ngrok': {
        'check': lambda: shutil.which('ngrok'),
        'cmd': lambda p: ['ngrok', 'http', str(p), '--log', 'stdout'],
        'regex': re.compile(r'https?://[a-zA-Z0-9\-]+\.ngrok[a-zA-Z\-]*\.[a-z]+'),
    },
    'localtunnel': {
        'check': lambda: shutil.which('lt'),
        'cmd': lambda p: ['lt', '--port', str(p)],
        'regex': re.compile(r'https://[a-zA-Z0-9\-]+\.loca\.lt'),
    },
}

def start_tunnel(provider_key):
    global tunnel_process, tunnel_url
    prov = TUNNEL_CMDS[provider_key]
    tunnel_process = subprocess.Popen(
        prov['cmd'](PORT),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    def reader():
        global tunnel_url
        for line in tunnel_process.stdout:
            m = prov['regex'].search(line.strip())
            if m and not tunnel_url:
                tunnel_url = m.group(0)
                print()
                print(f"  {C.BG_GREEN}{C.WHITE}{C.B} 🌐 TUNNEL AKTİF {C.R}")
                print(f"  {C.GREEN}╔{'═'*56}╗{C.R}")
                print(f"  {C.GREEN}║{C.R} {C.CYAN}{C.B}{tunnel_url}{C.R}")
                print(f"  {C.GREEN}╚{'═'*56}╝{C.R}")
                print()
    threading.Thread(target=reader, daemon=True).start()

def stop_tunnel():
    global tunnel_process, tunnel_url
    if tunnel_process:
        tunnel_process.terminate()
        try: tunnel_process.wait(5)
        except Exception: tunnel_process.kill()
    tunnel_process = None
    tunnel_url = None


# Start / Stop

def start_http():
    global server_instance
    pwd = ensure_web_password()
    server_instance = http.server.HTTPServer((WEB_HOST, PORT), WebHandler)
    threading.Thread(target=server_instance.serve_forever, daemon=True).start()
    print(f"  {C.CYAN}Web arayüzü:{C.R} http://{WEB_HOST}:{PORT}  (kullanıcı: {WEB_USER})")
    if _web_pw_generated:
        print(f"  {C.YELLOW}Web şifresi: {pwd}{C.R}  (bir yere kaydedin)")
    else:
        print(f"  {C.DIM}Web şifresi: MAIL_WEB_PASSWORD / SITE_PASSWORD ortam değişkeninden{C.R}")

def destroy_all():
    global smtp_controller, server_instance
    tempmail_destroy_all()
    stop_tunnel()
    stop_tor()
    if smtp_controller:
        try: smtp_controller.stop()
        except Exception: pass
        smtp_controller = None
    if server_instance:
        try: server_instance.shutdown()
        except Exception: pass
        server_instance = None
    mail_inbox.clear()
    mail_outbox.clear()
    RELAY['user'] = ''; RELAY['pass'] = ''


# Main — soru sormadan başlar

def main():
    global DOMAIN, PORT, SMTP_PORT

    os.system('clear' if os.name != 'nt' else 'cls')
    print()
    print(f"  {C.CYAN}{C.B}╔══════════════════════════════════════════╗{C.R}")
    print(f"  {C.CYAN}{C.B}║   📧  TEMP MAIL — Anonim & Geçici  📧   ║{C.R}")
    print(f"  {C.CYAN}{C.B}╚══════════════════════════════════════════╝{C.R}")
    print()
    print(f"  {C.DIM}RAM-only · Sıfır iz · Ctrl+C = imha{C.R}")
    print()

    # Otomatik başlat — soru yok
    start_http()
    smtp_ok = start_smtp()
    tempmail_ok = tempmail_create_all()
    if tempmail_ok:
        threading.Thread(target=_tempmail_poller, daemon=True).start()
    tor_ok = start_tor()

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80)); lip = s.getsockname()[0]; s.close()
    except Exception:
        lip = '127.0.0.1'

    url = f"http://127.0.0.1:{PORT}"
    print()
    print(f"  {C.GREEN}╔{'═'*52}╗{C.R}")
    print(f"  {C.GREEN}║{C.R} {C.B}Web:{C.R}   {C.CYAN}{url}{C.R}")
    print(f"  {C.GREEN}║{C.R} {C.B}Ağ:{C.R}    {C.CYAN}http://{lip}:{PORT}{C.R}")
    if smtp_ok:
        print(f"  {C.GREEN}║{C.R} {C.B}SMTP:{C.R}  {C.CYAN}0.0.0.0:{SMTP_PORT}{C.R}")
    for acc in temp_accounts:
        print(f"  {C.GREEN}║{C.R} {C.B}📧{C.R}     {C.CYAN}{C.B}{acc['address']}{C.R}  ({acc['provider']})")
    tor_s = f"{C.GREEN}✓ aktif (:{TOR_SOCKS_PORT}){C.R}" if tor_ok else f"{C.RED}✗ kapalı{C.R}"
    print(f"  {C.GREEN}║{C.R} {C.B}Tor:{C.R}   {tor_s}")
    print(f"  {C.GREEN}╚{'═'*52}╝{C.R}")
    print()
    if tempmail_ok:
        doms = tempmail_get_all_domains()
        print(f"  {C.GREEN}✓ {len(temp_accounts)} temp adres aktif — dışarıdan mail alır!{C.R}")
        print(f"  {C.DIM}  Domainler: {', '.join(doms[:8])}{C.R}")
    else:
        print(f"  {C.YELLOW}⚠ Temp mail servisleri bağlanamadı — yerel SMTP ile devam{C.R}")
    if tor_ok:
        print(f"  {C.GREEN}✓ Tor aktif — mail Tor üzerinden anonim gönderilir{C.R}")
    else:
        print(f"  {C.YELLOW}⚠ Tor başlatılamadı — Gmail relay veya doğrudan MX denenecek{C.R}")
    print()

    try:
        webbrowser.open(url)
    except Exception:
        pass

    # Tünel seçimi
    avail = [(k, v) for k, v in TUNNEL_CMDS.items() if v['check']()]
    if avail:
        print(f"  {C.YELLOW}Tünel açmak ister misin?{C.R}")
        print(f"  {C.CYAN}[0]{C.R} Hayır, sadece yerel")
        for i, (k, v) in enumerate(avail):
            print(f"  {C.CYAN}[{i+1}]{C.R} {k}")
        try:
            ch = input(f"  {C.YELLOW}Seçim:{C.R} ").strip()
            idx = int(ch)
            if 1 <= idx <= len(avail):
                start_tunnel(avail[idx-1][0])
                print(f"  {C.DIM}Tünel açılıyor...{C.R}")
                time.sleep(3)
        except (ValueError, KeyboardInterrupt, EOFError):
            pass
    print()

    # Menü
    while True:
        print(f"  {C.DIM}{'─'*40}{C.R}")
        cnt_in = len(mail_inbox)
        cnt_out = len(mail_outbox)
        relay_s = f"{C.GREEN}✓{C.R}" if RELAY['user'] else f"{C.DIM}yok{C.R}"
        tor_s = f"{C.GREEN}✓{C.R}" if _tor_is_running() else f"{C.RED}✗{C.R}"
        tun_s = f"{C.GREEN}{tunnel_url}{C.R}" if tunnel_url else f"{C.DIM}yok{C.R}"
        print(f"  Gelen:{C.B}{cnt_in}{C.R}  Giden:{C.B}{cnt_out}{C.R}  Tor:{tor_s}  Relay:{relay_s}  Tünel:{tun_s}")
        print()
        print(f"  {C.CYAN}[t]{C.R} Tünel aç/kapat   {C.CYAN}[r]{C.R} Gmail relay ekle")
        print(f"  {C.CYAN}[s]{C.R} Mail gönder       {C.CYAN}[i]{C.R} Gelen kutusu")
        print(f"  {C.CYAN}[d]{C.R} 💣 Tümünü imha    {C.CYAN}[q]{C.R} Çık (her şey silinir)")
        print()
        try:
            ch = input(f"  {C.YELLOW}>{C.R} ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print()
            break

        if ch == 'q':
            break

        elif ch == 't':
            if tunnel_url:
                stop_tunnel()
                print(f"  {C.GREEN}✓{C.R} Tünel kapatıldı.")
            else:
                avail = [(k, v) for k, v in TUNNEL_CMDS.items() if v['check']()]
                if not avail:
                    print(f"  {C.RED}Tünel aracı yok (cloudflared/ngrok/lt kurun){C.R}")
                    continue
                for i, (k, _) in enumerate(avail):
                    print(f"  {C.CYAN}[{i+1}]{C.R} {k}")
                try:
                    sel = int(input(f"  {C.YELLOW}Seçim:{C.R} ").strip()) - 1
                    if 0 <= sel < len(avail):
                        start_tunnel(avail[sel][0])
                        print(f"  {C.DIM}Açılıyor...{C.R}")
                        time.sleep(3)
                except (ValueError, KeyboardInterrupt, EOFError):
                    pass

        elif ch == 'r':
            try:
                print(f"  {C.CYAN}Mail göndermek için Gmail relay gerekli.{C.R}")
                print(f"  {C.DIM}1. Google hesabında 2FA aç{C.R}")
                print(f"  {C.DIM}2. myaccount.google.com/apppasswords → 'Oluştur'{C.R}")
                print(f"  {C.DIM}3. Google sana 16 haneli özel şifre verir (Gmail şifren değil){C.R}")
                print()
                u = input(f"  {C.YELLOW}Gmail adresin:{C.R} ").strip()
                p = input(f"  {C.YELLOW}16 haneli uygulama şifresi:{C.R} ").strip().replace(' ', '')
                if u and p:
                    print(f"  {C.DIM}Test ediliyor...{C.R}", end=' ', flush=True)
                    with smtplib.SMTP('smtp.gmail.com', 587, timeout=10) as s:
                        s.ehlo(); s.starttls(); s.ehlo(); s.login(u, p)
                    RELAY['user'] = u; RELAY['pass'] = p
                    print(f"{C.GREEN}✓ Bağlandı!{C.R}")
            except (KeyboardInterrupt, EOFError):
                print()
            except Exception as e:
                print(f"{C.RED}✗ {e}{C.R}")

        elif ch == 's':
            try:
                fa = input(f"  {C.YELLOW}Kimden (ör: anonim@herhangi.com):{C.R} ").strip()
                ta = input(f"  {C.YELLOW}Kime:{C.R} ").strip()
                su = input(f"  {C.YELLOW}Konu:{C.R} ").strip()
                print(f"  {C.DIM}Mesaj (boş satır = bitir):{C.R}")
                lines = []
                while True:
                    l = input()
                    if l == '': break
                    lines.append(l)
                if fa and ta:
                    ok, msg = send_mail(fa, ta, su, '\n'.join(lines))
                    print(f"  {C.GREEN if ok else C.RED}{'✓' if ok else '✗'} {msg}{C.R}")
            except (KeyboardInterrupt, EOFError):
                print()

        elif ch == 'i':
            mail_cleanup()
            if not mail_inbox:
                print(f"  {C.DIM}Gelen kutusu boş.{C.R}")
                continue
            for i, m in enumerate(reversed(mail_inbox[-20:])):
                icon = ' ' if m.get('read') else f'{C.GREEN}●{C.R}'
                ttl_left = max(0, int(m.get('ttl_at', time.time()) - time.time())) // 60
                print(f"  {icon} {C.CYAN}[{i+1}]{C.R} {m['from']} → {m['to']}")
                print(f"    {C.B}{m['subject']}{C.R}  {C.DIM}{m['time']}  ⏱{ttl_left}dk{C.R}")
            try:
                sel = input(f"  {C.YELLOW}Oku [no/q]:{C.R} ").strip()
                if sel != 'q':
                    idx = int(sel) - 1
                    mails = list(reversed(mail_inbox[-20:]))
                    if 0 <= idx < len(mails):
                        m = mails[idx]; m['read'] = True
                        print(f"\n  {C.BLUE}{'─'*50}{C.R}")
                        print(f"  {C.B}Kimden:{C.R} {m['from']}")
                        print(f"  {C.B}Konu:{C.R}   {m['subject']}")
                        print(f"  {C.BLUE}{'─'*50}{C.R}")
                        for line in m['body'].split('\n')[:50]:
                            print(f"  {line}")
                        print()
            except (ValueError, KeyboardInterrupt, EOFError):
                pass

        elif ch == 'd':
            mail_inbox.clear(); mail_outbox.clear()
            print(f"  {C.GREEN}✓{C.R} 💣 Tüm mailler imha edildi.")

    # Çıkış — her şeyi sil
    destroy_all()
    print()
    print(f"  {C.GREEN}✓ Her şey silindi. Sıfır iz. Güle güle!{C.R}")
    print()


if __name__ == '__main__':
    main()
