#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
db_ayarla.py — yetkililer.db (SQLite) yönetim aracıdır

Yetkili kullanıcıları ekler, günceller, siler, pasifleştirir ve aktiflestirme gibi isleri üstlenir
Sunucudan bağımsız çalışır; sunucu açıkken de kapalıykende kullanılabilir 

Kullanım:
    python3 db_ayarla.py              # GUI mi CLI mi diye sorar
    python3 db_ayarla.py --gui        # doğrudan GUI
    python3 db_ayarla.py --cli        # doğrudan CLI
    python3 db_ayarla.py --cli --show # şifreleri yazarken görünür gir
    python3 db_ayarla.py --db /yol/yetkililer.db

Not: Kayıtlı şifreler PBKDF2 hash olarak saklandığı için geri gösterilemez;
GUI'de "Şifreyi Doğrula" veya CLI'de [6] ile girilen şifre kontrol edilebilir.
"""

import argparse,getpass,os,sys
from datetime import datetime
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

# Ortak katman: şema, hash ve şifreleme tek yerde (yetkili_store.py)
from yetkili_store import (  # noqa: E402
    UserDB, DEFAULT_DB, LEGACY_TXT, KEY_FILE, VALID_ROLES, PBKDF2_ITERATIONS,
    hash_password, verify_password, encrypt_password, decrypt_password,
)

SHOW_PASSWORDS = False   # CLI: şifreleri yazarken görünür gir

# CLI
def cli(db: UserDB):
    global SHOW_PASSWORDS
    def read_password(prompt='Şifre: '):
        try:
            if SHOW_PASSWORDS:
                val = input(prompt + '[görünür] ')
                if val:
                    print(f'  → girilen şifre: {val}')
                return val
            return getpass.getpass(prompt)
        except (EOFError, KeyboardInterrupt):
            return ''

    def choose_role(current='user'):
        ans = input(f'  Rol [user/admin] ({current}): ').strip().lower()
        if not ans:
            return current
        return ans if ans in VALID_ROLES else current

    while True:
        print()
        print('   Yetkili Veritabanı Yönetimi (CLI) ')
        print(f'  DB: {db.path}')
        print('  [1] Kullanıcıları listele ')
        print('  [2] Kullanıcı ekle / Güncelle ')
        print('  [3] Şifre değiştir ')
        print('  [4] Sil ')
        print('  [5] Aktif / Pasif yap ')
        print('  [6] Şifre doğrula (kontrol et) ')
        print(f'  [7] Şifreleri görünür gir: {"AÇIK" if SHOW_PASSWORDS else "KAPALI"} ')
        print('  [0] Çıkış ')
        try:
            secim = input('  > ').strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        #Seçim kısmı :
        if secim == '0':
            return

        if secim == '7':
            SHOW_PASSWORDS = not SHOW_PASSWORDS
            print(f'  Şifreleri görünür gir: {"AÇIK" if SHOW_PASSWORDS else "KAPALI"}')
            continue

        if secim == '1':
            users = db.list_users()
            if not users:
                print('  (kayıt yok)')
                continue
            print()
            print(f'  {"KULLANICI":18} {"ŞİFRE":18} {"ROL":6} {"DURUM":6} {"SON GİRİŞ":19}')
            print('  ' + '-' * 72)
            for u in users:
                durum = 'aktif' if u['active'] else 'pasif'
                sifre = db.get_password(u['username']) or '—'
                print(f'  {u["username"][:18]:18} {sifre[:18]:18} {u["role"]:6} {durum:6} {(u["last_login"] or "-")[:19]}')
            continue

        if secim in ('2', '3', '4', '5', '6'):
            username = input('  Kullanıcı adı: ').strip()
            if not username:
                print('  Boş olamaz ')
                continue

            if secim == '6':
                existing = db.get(username)
                if not existing:
                    print('  ✗ Kullanıcı bulunamadı ')
                    continue
                pw = read_password('  Kontrol edilecek şifre: ')
                if verify_password(pw, existing['password_hash']):
                    db.sync_readable_password(username, pw)
                    print('  ✓ Şifre eşleşiyor — görünür kopya kaydedildi , listede artık görünecek ')
                else:
                    print('  ✗ Şifre eşleşmiyor ')
                print('  (Eski kayıtlarda şifre yalnızca hash olarak tutuluyordu; doğru şifreyi bir kez girince kolonda görünür )')
                continue

            if secim == '2':
                existing = db.get(username)
                role = choose_role(existing['role'] if existing else 'user')
                pw = read_password('  Şifre (boş = değişmez): ')
                note = input(f'  Not ({existing["note"] if existing else ""}): ').strip()
                if existing and not note:
                    note = existing['note']
                active_ans = input(f'  Aktif mi? (E/h) ({"e" if not existing or existing["active"] else "h"}): ').strip().lower()
                if not active_ans:
                    active = bool(existing['active']) if existing else True
                else:
                    active = active_ans in ('e', 'evet', 'y', 'yes')
                try:
                    db.upsert(username, pw or None, role, active, note)
                    print('  ✓ Kaydedildi.')
                except ValueError as e:
                    print(f'  ✗ {e}')
                continue

            if secim == '3':
                if not db.get(username):
                    print('  ✗ Kullanıcı bulunamadı ')
                    continue
                pw = read_password('  Yeni şifre : ')
                try:
                    db.upsert(username, pw)
                    print('  ✓ Şifre güncellendi ')
                except ValueError as e:
                    print(f'  ✗ {e}')
                continue

            if secim == '4':
                if input(f'  "{username}" silinsin mi? (e/H): ').strip().lower() not in ('e', 'evet', 'y', 'yes'):
                    print('  İptal.')
                    continue
                try:
                    db.delete(username)
                    print('  ✓ Silindi.')
                except ValueError as e:
                    print(f'  ✗ {e}')
                continue

            if secim == '5':
                existing = db.get(username)
                if not existing:
                    print('  ✗ Kullanıcı bulunamadı.')
                    continue
                try:
                    db.set_active(username, not existing['active'])
                    print(f'  ✓ {"Pasifleştirildi" if existing["active"] else "Aktifleştirildi"}.')
                except ValueError as e:
                    print(f'  ✗ {e}')
                continue

        print('  Geçersiz seçim.')


# GUI 
def gui(db: UserDB):
    import tkinter as tk
    from tkinter import ttk, messagebox

    BG = '#0A110E'
    SURFACE = '#0F1A16'
    ELEV = '#16241F'
    BORDER = '#243830'
    TEXT = '#E6E4DD'
    MUTED = '#7D9189'
    GOLD = '#C5A059'
    TEAL = '#38B2AC'
    RED = '#E06C75'

    root = tk.Tk()
    root.title('Yetkililer — Veritabanı Yönetimi')
    root.configure(bg=BG)
    root.geometry('820x600')
    root.minsize(680, 500)

    style = ttk.Style(root)
    try:
        style.theme_use('clam')
    except tk.TclError:
        pass
    style.configure('TFrame', background=BG)
    style.configure('Card.TFrame', background=SURFACE)
    style.configure('TLabel', background=BG, foreground=TEXT, font=('Segoe UI', 10))
    style.configure('Title.TLabel', background=BG, foreground=TEXT, font=('Segoe UI', 14, 'bold'))
    style.configure('Muted.TLabel', background=BG, foreground=MUTED, font=('Segoe UI', 9))
    style.configure('TButton', background=ELEV, foreground=TEXT, borderwidth=0,
                    focusthickness=0, padding=(12, 7), font=('Segoe UI', 10))
    style.map('TButton', background=[('active', BORDER)], foreground=[('active', TEXT)])
    style.configure('Gold.TButton', background=GOLD, foreground=BG, font=('Segoe UI', 10, 'bold'))
    style.map('Gold.TButton', background=[('active', '#D4AF37')], foreground=[('active', BG)])
    style.configure('Danger.TButton', background=RED, foreground='#fff')
    style.map('Danger.TButton', background=[('active', '#ef7f87')], foreground=[('active', '#fff')])
    style.configure('TEntry', fieldbackground=ELEV, foreground=TEXT, insertcolor=TEXT,
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, padding=6)
    style.configure('TCombobox', fieldbackground=ELEV, foreground=TEXT, arrowcolor=MUTED,
                    bordercolor=BORDER, background=ELEV, padding=5)
    style.map('TCombobox', fieldbackground=[('readonly', ELEV)], foreground=[('readonly', TEXT)])
    style.configure('TCheckbutton', background=BG, foreground=TEXT)
    style.map('TCheckbutton', background=[('active', BG)], foreground=[('active', TEXT)])
    style.configure('Treeview', background=SURFACE, fieldbackground=SURFACE, foreground=TEXT,
                    rowheight=28, borderwidth=0, font=('Segoe UI', 10))
    style.configure('Treeview.Heading', background=ELEV, foreground=MUTED,
                    font=('Segoe UI', 9, 'bold'), borderwidth=0, padding=6)
    style.map('Treeview.Heading', background=[('active', BORDER)])
    style.map('Treeview', background=[('selected', BORDER)], foreground=[('selected', GOLD)])

    header = ttk.Frame(root, style='TFrame')
    header.pack(fill='x', padx=18, pady=(16, 8))
    ttk.Label(header, text=' Yetkili Veritabanı ', style='Title.TLabel').pack(anchor='w')
    ttk.Label(header, text=db.path, style='Muted.TLabel').pack(anchor='w')

    table_frame = ttk.Frame(root, style='TFrame')
    table_frame.pack(fill='both', expand=True, padx=18, pady=8)
    columns = ('username', 'password', 'role', 'active', 'last_login', 'note')
    tree = ttk.Treeview(table_frame, columns=columns, show='headings', selectmode='browse')
    for col, label, width in (
        ('username', 'KULLANICI', 130), ('password', 'ŞİFRE', 130),
        ('role', 'ROL', 70), ('active', 'DURUM', 70),
        ('last_login', 'SON GİRİŞ', 140), ('note', 'NOT', 160),
    ):
        tree.heading(col, text=label)
        tree.column(col, width=width, anchor='w')
    scroll = ttk.Scrollbar(table_frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    tree.pack(side='left', fill='both', expand=True)
    scroll.pack(side='right', fill='y')

    form = ttk.Frame(root, style='TFrame')
    form.pack(fill='x', padx=18, pady=(4, 16))

    ttk.Label(form, text='Kullanıcı adı').grid(row=0, column=0, sticky='w', pady=3)
    username_var = tk.StringVar()
    ttk.Entry(form, textvariable=username_var, width=22).grid(row=0, column=1, sticky='we', padx=(8, 16), pady=3)

    ttk.Label(form, text='Şifre').grid(row=0, column=2, sticky='w', pady=3)
    password_var = tk.StringVar()
    pw_box = ttk.Frame(form, style='TFrame')
    pw_box.grid(row=0, column=3, sticky='we', padx=(8, 0), pady=3)
    pw_entry = ttk.Entry(pw_box, textvariable=password_var, show='•', width=18)
    pw_entry.pack(side='left', fill='x', expand=True)
    pw_btn = ttk.Button(pw_box, text='👁', width=3)
    pw_btn.pack(side='left', padx=(6, 0))

    ttk.Label(form, text='Rol').grid(row=1, column=0, sticky='w', pady=3)
    role_var = tk.StringVar(value='user')
    ttk.Combobox(form, textvariable=role_var, values=list(VALID_ROLES), state='readonly', width=10)\
        .grid(row=1, column=1, sticky='w', padx=(8, 16), pady=3)

    ttk.Label(form, text='Not').grid(row=1, column=2, sticky='w', pady=3)
    note_var = tk.StringVar()
    ttk.Entry(form, textvariable=note_var, width=24).grid(row=1, column=3, sticky='we', padx=(8, 0), pady=3)

    active_var = tk.BooleanVar(value=True)
    ttk.Checkbutton(form, text='Aktif', variable=active_var).grid(row=2, column=1, sticky='w', padx=(8, 0), pady=3)

    form.columnconfigure(1, weight=1)
    form.columnconfigure(3, weight=1)

    status_var = tk.StringVar(value='Hazır. Listelemek için "Yenile".')
    status = tk.Label(root, textvariable=status_var, bg=SURFACE, fg=MUTED, anchor='w',
                      padx=12, pady=8, font=('Segoe UI', 9))
    status.pack(fill='x', padx=18, pady=(0, 6))

    selected = {'username': None}

    def refresh(select=None):
        tree.delete(*tree.get_children())
        users = db.list_users()
        for u in users:
            tree.insert('', 'end', iid=u['username'], values=(
                u['username'], db.get_password(u['username']) or '—',
                u['role'], 'aktif' if u['active'] else 'pasif',
                u['last_login'] or '-', u['note'] or '',
            ))
        status_var.set(f'{len(users)} kayıt · {datetime.now().strftime("%H:%M:%S")}')
        if select and tree.exists(select):
            tree.selection_set(select)
            tree.see(select)
        selected['username'] = None

    def on_select(_event=None):
        sel = tree.selection()
        if not sel:
            return
        u = db.get(sel[0])
        if not u:
            return
        selected['username'] = u['username']
        username_var.set(u['username'])
        password_var.set(db.get_password(u['username']))
        role_var.set(u['role'])
        note_var.set(u['note'] or '')
        active_var.set(bool(u['active']))
        status_var.set(f'Seçili: {u["username"]} — şifre düzenlenebilir; boş bırakılırsa mevcut korunur ')

    def clear_form():
        selected['username'] = None
        username_var.set('')
        password_var.set('')
        role_var.set('user')
        note_var.set('')
        active_var.set(True)
        sel = tree.selection()
        if sel:
            tree.selection_remove(*sel)

    def toggle_password():
        hidden = pw_entry.cget('show') == '•'
        pw_entry.configure(show='' if hidden else '•')
        pw_btn.configure(text='🙈' if hidden else '👁')

    pw_btn.configure(command=toggle_password)

    def verify_pw():
        username = selected['username'] or username_var.get().strip()
        if not username:
            messagebox.showwarning('Seçim yok', 'Doğrulamak için bir kullanıcı seçin veya adını yazın ')
            return
        u = db.get(username)
        if not u:
            messagebox.showerror('Bulunamadı', 'Kullanıcı bulunamadı.')
            return
        pw = password_var.get()
        if not pw:
            messagebox.showwarning('Şifre boş', 'Kontrol edilecek şifreyi şifre alanına yazın ')
            return
        if verify_password(pw, u['password_hash']):
            db.sync_readable_password(username, pw)
            refresh(select=username)
            messagebox.showinfo('Şifre doğrulama',
                                f'✓ "{u["username"]}" için şifre eşleşiyor.\nGörünür kopya kaydedildi; listede artık görünür ')
        else:
            messagebox.showwarning('Şifre doğrulama', f'✗ "{u["username"]}" için şifre eşleşmiyor ')

    def save():
        username = username_var.get().strip()
        if not username:
            messagebox.showwarning('Eksik bilgi', 'Kullanıcı adı gerekli.')
            return
        if ':' in username or any(c.isspace() for c in username):
            messagebox.showwarning('Geçersiz ad', 'Kullanıcı adında boşluk veya ":" olamaz ')
            return
        pw = password_var.get()
        try:
            db.upsert(username, pw or None, role_var.get(), active_var.get(), note_var.get().strip()[:200])
        except ValueError as e:
            messagebox.showerror('Kaydedilemedi', str(e))
            return
        refresh(select=username)
        password_var.set('')
        status_var.set(f'✓ {username} kaydedildi ')

    def delete():
        username = selected['username'] or username_var.get().strip()
        if not username:
            messagebox.showwarning('Seçim yok', 'Silmek için listeden bir kullanıcı seçin ')
            return
        if not messagebox.askyesno('Sil', f'"{username}" kalıcı olarak silinsin mi? '):
            return
        try:
            db.delete(username)
        except ValueError as e:
            messagebox.showerror('Silinemedi', str(e))
            return
        clear_form()
        refresh()
        status_var.set(f'✓ {username} silindi ')

    def toggle():
        username = selected['username'] or username_var.get().strip()
        if not username:
            messagebox.showwarning('Seçim yok', 'Listeden bir kullanıcı seçin ')
            return
        u = db.get(username)
        if not u:
            messagebox.showerror('Bulunamadı', 'Kullanıcı bulunamadı ')
            return
        try:
            db.set_active(username, not u['active'])
        except ValueError as e:
            messagebox.showerror('Değiştirilemedi', str(e))
            return
        refresh(select=username)
        status_var.set(f'✓ {username} → {"pasif" if u["active"] else "aktif"}')

    buttons = ttk.Frame(root, style='TFrame')
    buttons.pack(fill='x', padx=18, pady=(0, 10))
    ttk.Button(buttons, text='+ Ekle / Güncelle', style='Gold.TButton', command=save).pack(side='left')
    ttk.Button(buttons, text='Aktif / Pasif', command=toggle).pack(side='left', padx=8)
    ttk.Button(buttons, text='Şifreyi Doğrula', command=verify_pw).pack(side='left', padx=(0, 8))
    ttk.Button(buttons, text='Sil', style='Danger.TButton', command=delete).pack(side='left')
    ttk.Button(buttons, text='Temizle', command=clear_form).pack(side='left', padx=8)
    ttk.Button(buttons, text='Yenile', command=lambda: refresh()).pack(side='right')

    tree.bind('<<TreeviewSelect>>', on_select)
    tree.bind('<Double-1>', on_select)
    refresh()
    root.mainloop()


# Giriş 
def gui_available():
    if sys.platform not in ('win32', 'darwin') and not os.environ.get('DISPLAY') and not os.environ.get('WAYLAND_DISPLAY'):
        return False
    try:
        import tkinter  # noqa: F401
        return True
    except Exception:
        return False


def main():
    global SHOW_PASSWORDS
    parser = argparse.ArgumentParser(description='yetkililer.db yönetim aracı')
    parser.add_argument('--gui', action='store_true', help='GUI ile başlat')
    parser.add_argument('--cli', action='store_true', help='CLI ile başlat')
    parser.add_argument('--tui', action='store_true', help='TUI (terminal arayüzü) ile başlat')
    parser.add_argument('--show', action='store_true', help='CLI: şifreleri yazarken görünür gir')
    parser.add_argument('--db', default=os.environ.get('SITE_USERS_DB', DEFAULT_DB), help='Veritabanı yolu')
    args = parser.parse_args()
    SHOW_PASSWORDS = bool(args.show)

    db = UserDB(args.db)

    if sum(bool(x) for x in (args.gui, args.cli, args.tui)) > 1:
        print('--gui, --cli ve --tui aynı anda kullanılamaz.')
        return 1
    if args.gui:
        mode = 'gui'
    elif args.cli:
        mode = 'cli'
    elif args.tui:
        mode = 'tui'
    else:
        can_gui = gui_available()
        print()
        print('  Yetkili veritabanı ayar aracı')
        print(f'  DB: {db.path}')
        print()
        print(f'  [1] GUI ( Pencere ) {" " if can_gui else "  (bu ortamda yok)"}')
        print('  [2] CLI ( Terminal ) ')
        print('  [3] TUI ( Tam Ekran Terminal Arayüzü ) ')


        try:
            ans = input('  Seçim [1/2/3] ( Varsayılan 1 ): ').strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0


#Varsayılan 1 olan hali 
        if ans in ('', '1') and can_gui:
            mode = 'gui'
        elif ans == '3':
            mode = 'tui'
        else:
            mode = 'cli'

#varsayılan 2 olan hali 
#        if ans == '1' and can_gui:
#            mode = 'gui'
#        elif ans == '3':
#            mode = 'tui'
#        else:
#            mode = 'cli'

#Varsayılan 3 olan hali 
#        if ans == '1' and can_gui:
#            mode = 'gui'
#        elif ans == '2':
#            mode = 'cli'
#        elif ans in ('', '3'):
#            mode = 'tui'
#        else:
#            mode = 'tui'

    if mode == 'tui':
        tui_script = os.path.join(BASE_DIR, 'db_ayarla_tui.py')
        if not os.path.exists(tui_script):
            print('  db_ayarla_tui.py bulunamadı; CLI ile devam ediliyor.')
            cli(db)
        else:
            os.execv(sys.executable, [sys.executable, tui_script, '--db', db.path])
    elif mode == 'gui':
        try:
            gui(db)
        except Exception as e:
            print(f'  GUI başlatılamadı ({e}); CLI ile devam ediliyor ')
            cli(db)
    else:
        cli(db)
    return 0

if __name__ == '__main__':
    sys.exit(main())
