#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
db_ayarla_tui.py — yetkililer.db için terminal (TUI) yönetim arayüzü

Kullanım:
    python3 db_ayarla_tui.py
    python3 db_ayarla_tui.py --db /yol/yetkililer.db

Kısayollar:
    ↑ ↓ / j k : gez          Enter / e : düzenle
    a         : yeni ekle    d         : sil
    t         : aktif/pasif  v         : şifre doğrula
    r         : yenile       q         : çıkış
"""

import argparse,curses,locale,os,sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from db_ayarla import UserDB, VALID_ROLES, DEFAULT_DB, verify_password  # noqa: E402

# Renk çiftleri
P_GOLD, P_TEAL, P_BLUE, P_PURPLE, P_CREAM, P_MUTED, P_RED = range(1, 8)


def init_colors():
    if not curses.has_colors():
        return
    curses.start_color()
    try:
        curses.use_default_colors()
    except curses.error:
        pass
    if curses.COLORS >= 256:
        pairs = {
            P_GOLD: 179, P_TEAL: 73, P_BLUE: 75, P_PURPLE: 141,
            P_CREAM: 230, P_MUTED: 102, P_RED: 167,
        }
    else:
        pairs = {
            P_GOLD: curses.COLOR_YELLOW, P_TEAL: curses.COLOR_CYAN,
            P_BLUE: curses.COLOR_BLUE, P_PURPLE: curses.COLOR_MAGENTA,
            P_CREAM: curses.COLOR_WHITE, P_MUTED: curses.COLOR_WHITE,
            P_RED: curses.COLOR_RED,
        }
    for pair, fg in pairs.items():
        curses.init_pair(pair, fg, -1)


class TUI:
    def __init__(self, db):
        self.db = db
        self.users = []
        self.sel = 0
        self.offset = 0
        self.status = ''
        self.stdscr = None

    # Çizim Yardımcıları 
    def put(self, y, x, text, attr=0):
        h, w = self.stdscr.getmaxyx()
        if y < 0 or y >= h or x >= w:
            return
        try:
            self.stdscr.addstr(y, x, str(text)[:max(0, w - x - 1)], attr)
        except curses.error:
            pass

    def load(self):
        self.users = self.db.list_users()
        if self.sel >= len(self.users):
            self.sel = max(0, len(self.users) - 1)

    def row_text(self, u, width):
        sifre = self.db.get_password(u['username']) or '—'
        durum = 'aktif' if u['active'] else 'pasif'
        return (
            f'{u["username"][:16]:16}  {sifre[:18]:18}  {u["role"]:6}  '
            f'{durum:6}  {(u["last_login"] or "-")[:19]:19}  {(u["note"] or "")[:20]}'
        )

    def draw(self):
        s = self.stdscr
        s.erase()
        h, w = s.getmaxyx()
        gold = curses.color_pair(P_GOLD) | curses.A_BOLD
        teal = curses.color_pair(P_TEAL)
        muted = curses.color_pair(P_MUTED)
        cream = curses.color_pair(P_CREAM)
        red = curses.color_pair(P_RED)

        self.put(0, 2, '🔐 YETKİLİ VERİTABANI — TUI', gold)
        self.put(0, max(2, w - len(self.db.path) - 3), self.db.path, muted)
        self.put(1, 2, '─' * max(0, w - 4), muted)

        header = f'{"KULLANICI":16}  {"ŞİFRE":18}  {"ROL":6}  {"DURUM":6}  {"SON GİRİŞ":19}  NOT'
        self.put(2, 2, header, muted | curses.A_BOLD)

        visible = max(1, h - 7)
        if self.sel < self.offset:
            self.offset = self.sel
        elif self.sel >= self.offset + visible:
            self.offset = self.sel - visible + 1

        for idx in range(self.offset, min(len(self.users), self.offset + visible)):
            u = self.users[idx]
            y = 3 + (idx - self.offset)
            line = self.row_text(u, w)
            attr = cream
            if idx == self.sel:
                attr = curses.color_pair(P_GOLD) | curses.A_REVERSE | curses.A_BOLD
            elif not u['active']:
                attr = muted
            self.put(y, 2, ' ' + line.ljust(max(0, w - 4)), attr)

        if not self.users:
            self.put(4, 4, 'Kayıt yok — "a" ile yeni yetkili ekleyin.', muted)

        # Alt bilgi / durum
        self.put(h - 2, 2, self.status or 'Hazır', teal)
        hints = '↑↓ gez · Enter/e düzenle · a ekle · d sil · t aktif/pasif · v doğrula · r yenile · q çık'
        self.put(h - 1, 2, hints, muted)
        s.refresh()

    # Girdi 
    def input_line(self, label, initial=''):
        s = self.stdscr
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        buf = list(initial)
        pos = len(buf)
        while True:
            h, w = s.getmaxyx()
            y = h - 2
            s.move(y, 0)
            s.clrtoeol()
            text = f'{label} ' + ''.join(buf)
            try:
                s.addstr(y, 2, text[:max(0, w - 3)], curses.color_pair(P_GOLD) | curses.A_BOLD)
            except curses.error:
                pass
            # imleç konumu
            cx = min(w - 2, 2 + len(label) + 1 + pos)
            try:
                s.move(y, cx)
            except curses.error:
                pass
            s.refresh()
            try:
                ch = s.get_wch()
            except curses.error:
                continue
            if isinstance(ch, str):
                if ch == '\n' or ch == '\r':
                    break
                if ch == '\x1b':
                    try:
                        curses.curs_set(0)
                    except curses.error:
                        pass
                    return None
                if ch in ('\x7f', '\b'):
                    if pos > 0:
                        del buf[pos - 1]
                        pos -= 1
                elif ord(ch) >= 32:
                    buf.insert(pos, ch)
                    pos += 1
            else:
                if ch in (curses.KEY_ENTER, 10, 13):
                    break
                if ch == curses.KEY_BACKSPACE:
                    if pos > 0:
                        del buf[pos - 1]
                        pos -= 1
                elif ch == curses.KEY_LEFT:
                    pos = max(0, pos - 1)
                elif ch == curses.KEY_RIGHT:
                    pos = min(len(buf), pos + 1)
                elif ch == curses.KEY_DC:
                    if pos < len(buf):
                        del buf[pos]
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        return ''.join(buf).strip()

    def ask_yes(self, label, initial='e'):
        ans = self.input_line(label, initial)
        if ans is None:
            return None
        return ans.lower() in ('e', 'evet', 'y', 'yes')

    def pause(self, message):
        self.status = message
        self.draw()
        self.stdscr.timeout(-1)
        self.stdscr.getch()

    # İşlemler 
    def selected_user(self):
        if 0 <= self.sel < len(self.users):
            return self.users[self.sel]['username']
        return None

    def add_or_edit(self, username=None):
        existing = self.db.get(username) if username else None
        name = self.input_line('Kullanıcı adı:', existing['username'] if existing else '')
        if name is None:
            return
        if not name:
            self.pause('Kullanıcı adı boş olamaz.')
            return
        pw = self.input_line('Şifre (boş = değişmez):',
                             self.db.get_password(name) if existing else '')
        if pw is None:
            return
        role = self.input_line('Rol [user/admin]:', existing['role'] if existing else 'user')
        if role is None:
            return
        role = role.strip().lower()
        if role not in VALID_ROLES:
            role = 'user'
        active = self.ask_yes('Aktif? (E/h):', 'e' if not existing or existing['active'] else 'h')
        if active is None:
            return
        note = self.input_line('Not:', existing['note'] if existing else '')
        if note is None:
            return
        try:
            self.db.upsert(name, pw or None, role, active, note)
            if existing and name != existing['username']:
                self.db.delete(existing['username'])
            self.load()
            try:
                self.sel = next(i for i, u in enumerate(self.users) if u['username'] == name)
            except StopIteration:
                pass
            self.status = f'✓ {name} kaydedildi.'
        except ValueError as e:
            self.pause(f'✗ {e}')

    def delete_selected(self):
        username = self.selected_user()
        if not username:
            self.pause('Silmek için bir satır seçin.')
            return
        if not self.ask_yes(f'"{username}" silinsin mi? (e/H):', 'h'):
            self.status = 'İptal edildi.'
            return
        try:
            self.db.delete(username)
            self.load()
            self.status = f'✓ {username} silindi.'
        except ValueError as e:
            self.pause(f'✗ {e}')

    def toggle_selected(self):
        username = self.selected_user()
        if not username:
            self.pause('Bir satır seçin.')
            return
        u = self.db.get(username)
        try:
            self.db.set_active(username, not u['active'])
            self.load()
            self.status = f'✓ {username} → {"pasif" if u["active"] else "aktif"}'
        except ValueError as e:
            self.pause(f'✗ {e}')

    def verify_selected(self):
        username = self.selected_user()
        if not username:
            self.pause('Bir satır seçin.')
            return
        pw = self.input_line('Kontrol edilecek şifre:', '')
        if pw is None:
            return
        u = self.db.get(username)
        if verify_password(pw, u['password_hash']):
            self.db.sync_readable_password(username, pw)
            self.load()
            self.pause(f'✓ "{username}" için şifre eşleşiyor — görünür kopya kaydedildi.')
        else:
            self.pause(f'✗ "{username}" için şifre eşleşmiyor.')

    def run(self, stdscr):
        self.stdscr = stdscr
        curses.curs_set(0)
        stdscr.keypad(True)
        init_colors()
        self.load()
        while True:
            self.draw()
            ch = stdscr.get_wch()
            if isinstance(ch, str):
                if ch in ('q', 'Q'):
                    break
                if ch in ('a', 'A'):
                    self.add_or_edit()
                elif ch in ('e', 'E', '\n', '\r'):
                    name = self.selected_user()
                    if name:
                        self.add_or_edit(name)
                elif ch in ('d', 'D'):
                    self.delete_selected()
                elif ch in ('t', 'T'):
                    self.toggle_selected()
                elif ch in ('v', 'V'):
                    self.verify_selected()
                elif ch in ('r', 'R'):
                    self.load()
                    self.status = f'{len(self.users)} kayıt yenilendi.'
                elif ch in ('j', 'J'):
                    self.sel = min(len(self.users) - 1, self.sel + 1) if self.users else 0
                elif ch in ('k', 'K'):
                    self.sel = max(0, self.sel - 1)
            else:
                if ch == curses.KEY_UP:
                    self.sel = max(0, self.sel - 1)
                elif ch == curses.KEY_DOWN:
                    self.sel = min(len(self.users) - 1, self.sel + 1) if self.users else 0
                elif ch == curses.KEY_PPAGE:
                    self.sel = max(0, self.sel - 10)
                elif ch == curses.KEY_NPAGE:
                    self.sel = min(len(self.users) - 1, self.sel + 10) if self.users else 0
                elif ch == curses.KEY_HOME:
                    self.sel = 0
                elif ch == curses.KEY_END:
                    self.sel = max(0, len(self.users) - 1)
                elif ch == curses.KEY_RESIZE:
                    pass

def main():
    parser = argparse.ArgumentParser(description='yetkililer.db TUI yönetimi')
    parser.add_argument('--db', default=os.environ.get('SITE_USERS_DB', DEFAULT_DB),
                        help='Veritabanı yolu')
    args = parser.parse_args()
    db = UserDB(args.db)
    locale.setlocale(locale.LC_ALL, '')
    try:
        curses.wrapper(lambda scr: TUI(db).run(scr))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
