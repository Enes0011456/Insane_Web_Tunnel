// State
let existingFiles = [];
let dupResolveQueue = [];
let dupResults = [];
let myNick = localStorage.getItem('chat_nick') || '';
let myColor = localStorage.getItem('chat_color') || '#58a6ff';
let sortDir = {};
const CHART_COLORS = ['#58a6ff','#3fb950','#f78166','#d2a8ff','#ff7b72','#79c0ff','#ffa657','#f0883e','#a5d6ff','#d29922'];

// Utils
function showToast(msg, dur, color) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.style.background = color || 'var(--green)';
    t.style.display = 'block';
    setTimeout(() => { t.style.display = 'none'; }, dur || 3000);
}

function formatSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}

function safeColor(c, fallback) {
    return /^#[0-9a-fA-F]{6}$/.test(c || '') ? c : (fallback || '#58a6ff');
}

function escapeHtml(s) {
    return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

// Tabs
function switchTab(name) {
    document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.getElementById('tab-' + name).classList.add('active');
    event.target.closest('.tab').classList.add('active');
}

// File list
function loadFiles() {
    fetch('/api/files').then(r => r.json()).then(data => {
        existingFiles = data.files.map(f => f.name);
        const tbody = document.getElementById('file-body');
        const count = document.getElementById('file-count');
        count.textContent = '(' + data.files.length + ')';

        if (!data.files.length) {
            tbody.innerHTML = '<tr><td colspan="4" class="empty-row">Henüz dosya yok.</td></tr>';
        } else {
            let html = '';
            const imgExts = ['.png','.jpg','.jpeg','.gif','.bmp','.webp'];
            const textExts = ['.txt','.py','.js','.html','.css','.json','.md','.log','.csv','.xml','.yaml','.yml','.sh','.ini','.cfg','.toml'];

            data.files.forEach(f => {
                let preview = '';
                if (imgExts.includes(f.ext)) {
                    preview = '<button class="icon-btn" onclick="previewImage(\'' + encodeURIComponent(f.name) + '\')" title="Önizle">👁</button>';
                } else if (textExts.includes(f.ext)) {
                    preview = '<button class="icon-btn" onclick="previewText(\'' + encodeURIComponent(f.name) + '\')" title="Önizle">👁</button>';
                }
                const copy = '<button class="icon-btn" onclick="copyLink(\'' + encodeURIComponent(f.name) + '\')" title="Link kopyala">🔗</button>';

                html += '<tr data-name="' + escapeHtml(f.name.toLowerCase()) + '" data-size="' + f.size + '" data-mtime="' + f.mtime + '">' +
                    '<td class="fname"><a href="/' + encodeURIComponent(f.name) + '" download>' + escapeHtml(f.name) + '</a></td>' +
                    '<td class="meta">' + f.size_str + '</td>' +
                    '<td class="meta">' + f.mtime_str + '</td>' +
                    '<td class="actions">' + preview + copy + '</td></tr>';
            });
            tbody.innerHTML = html;
        }

        document.getElementById('skeleton-loader').style.display = 'none';
        document.getElementById('file-table').style.display = '';

        // Chart
        drawChart(data.files);

        // Total size
        const total = data.files.reduce((s, f) => s + f.size, 0);
        document.getElementById('total-size').textContent = formatSize(total);
    });
}

// Chart
function drawChart(files) {
    const canvas = document.getElementById('disk-chart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, 140, 140);

    const extGroups = {};
    files.forEach(f => {
        const ext = f.ext || 'diğer';
        extGroups[ext] = (extGroups[ext] || 0) + f.size;
    });
    const sorted = Object.entries(extGroups).sort((a, b) => b[1] - a[1]);
    const total = sorted.reduce((s, e) => s + e[1], 0);
    if (total === 0) {
        document.getElementById('chart-legend').innerHTML = '<span style="color:var(--text3)">Dosya yok</span>';
        return;
    }

    const cx = 70, cy = 70, r = 60;
    let angle = -Math.PI / 2;
    let legendHtml = '';

    sorted.forEach(([ext, size], i) => {
        const slice = (size / total) * Math.PI * 2;
        const color = CHART_COLORS[i % CHART_COLORS.length];
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, r, angle, angle + slice);
        ctx.fillStyle = color;
        ctx.fill();
        angle += slice;
        const pct = ((size / total) * 100).toFixed(1);
        legendHtml += '<div class="chart-legend-item"><div class="chart-dot" style="background:' + color + '"></div><span>' + escapeHtml(ext) + ' — ' + pct + '%</span></div>';
    });

    // Donut hole
    ctx.beginPath();
    ctx.arc(cx, cy, 35, 0, Math.PI * 2);
    ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--card').trim();
    ctx.fill();
    document.getElementById('chart-legend').innerHTML = legendHtml;
}

// Upload
function handleUpload() {
    const input = document.getElementById('file-input');
    const files = Array.from(input.files);
    if (!files.length) { showToast('Dosya seçin', 2000, 'var(--orange)'); return; }

    const { dups, clean } = checkDuplicates(files);
    dupResults = clean.map(f => ({ file: f, name: f.name }));

    if (dups.length > 0) {
        dupResolveQueue = [...dups];
        showNextDup();
    } else {
        doUpload(dupResults);
    }
}

function checkDuplicates(files) {
    const dups = [], clean = [];
    files.forEach(f => {
        if (existingFiles.includes(f.name)) dups.push(f);
        else clean.push(f);
    });
    return { dups, clean };
}

function showNextDup() {
    if (!dupResolveQueue.length) {
        document.getElementById('dup-modal').classList.remove('active');
        doUpload(dupResults);
        return;
    }
    const f = dupResolveQueue[0];
    document.getElementById('dup-filename').textContent = f.name;
    document.getElementById('dup-newname').value = '';
    document.getElementById('dup-modal').classList.add('active');
}

function dupRename() {
    const f = dupResolveQueue.shift();
    const newName = document.getElementById('dup-newname').value.trim() || f.name;
    dupResults.push({ file: f, name: newName });
    showNextDup();
}

function dupAuto() {
    const f = dupResolveQueue.shift();
    dupResults.push({ file: f, name: '__auto__' + f.name });
    showNextDup();
}

function dupCancel() {
    dupResolveQueue.shift();
    showNextDup();
}

function doUpload(items) {
    if (!items.length) return;
    const fd = new FormData();
    fd.append('mode', 'file');
    items.forEach(item => {
        fd.append('dosya', item.file);
        fd.append('rename_' + item.file.name, item.name);
    });

    const pw = document.getElementById('progress-wrap');
    const pf = document.getElementById('progress-fill');
    const pt = document.getElementById('progress-text');
    pw.style.display = 'block';

    const xhr = new XMLHttpRequest();
    xhr.upload.onprogress = function(e) {
        if (e.lengthComputable) {
            const pct = Math.round(e.loaded / e.total * 100);
            pf.style.width = pct + '%';
            pt.textContent = pct + '% · ' + (e.loaded/1048576).toFixed(1) + ' / ' + (e.total/1048576).toFixed(1) + ' MB';
        }
    };
    xhr.onload = function() {
        pw.style.display = 'none';
        pf.style.width = '0%';
        if (xhr.status === 200) {
            showToast('Yüklendi!');
            document.getElementById('file-input').value = '';
            loadFiles();
            loadLog();
        } else {
            showToast('Hata: ' + xhr.responseText, 4000, 'var(--red)');
        }
    };
    xhr.onerror = function() { pw.style.display = 'none'; showToast('Bağlantı hatası', 4000, 'var(--red)'); };
    xhr.open('POST', '/api/upload');
    xhr.send(fd);
}

// Code & Note
function submitCode() {
    const fn = document.getElementById('code_filename').value.trim();
    const content = document.getElementById('code_content').value;
    if (!fn) { showToast('Dosya adı girin', 2000, 'var(--orange)'); return; }
    const fd = new FormData();
    fd.append('mode', 'code');
    fd.append('code_filename', fn);
    fd.append('code_content', content);
    fetch('/api/upload', { method: 'POST', body: fd }).then(() => {
        showToast('Kod kaydedildi!');
        document.getElementById('code_filename').value = '';
        document.getElementById('code_content').value = '';
        loadFiles();
    });
}

function submitNote() {
    const fn = document.getElementById('note_filename').value.trim();
    const content = document.getElementById('note_content').value;
    if (!fn) { showToast('Dosya adı girin', 2000, 'var(--orange)'); return; }
    const fd = new FormData();
    fd.append('mode', 'note');
    fd.append('note_filename', fn);
    fd.append('note_content', content);
    fetch('/api/upload', { method: 'POST', body: fd }).then(() => {
        showToast('Not kaydedildi!');
        document.getElementById('note_filename').value = '';
        document.getElementById('note_content').value = '';
        loadFiles();
    });
}

// Search & Sort
function filterFiles() {
    const q = document.getElementById('search-box').value.toLowerCase();
    document.querySelectorAll('#file-body tr').forEach(tr => {
        const n = tr.getAttribute('data-name') || '';
        tr.style.display = n.includes(q) ? '' : 'none';
    });
}

function sortFiles(key) {
    sortDir[key] = !sortDir[key];
    const tbody = document.getElementById('file-body');
    const rows = Array.from(tbody.querySelectorAll('tr[data-name]'));
    rows.sort((a, b) => {
        let va = a.getAttribute('data-' + key) || '', vb = b.getAttribute('data-' + key) || '';
        if (key !== 'name') { va = parseFloat(va) || 0; vb = parseFloat(vb) || 0; }
        return (va < vb ? -1 : va > vb ? 1 : 0) * (sortDir[key] ? 1 : -1);
    });
    rows.forEach(r => tbody.appendChild(r));
}

// Preview
function previewImage(url) {
    document.getElementById('modal-content').innerHTML = '<img src="/' + url + '">';
    document.getElementById('modal').classList.add('active');
}
function previewText(url) {
    fetch('/' + url).then(r => r.text()).then(text => {
        document.getElementById('modal-content').innerHTML = '<pre>' + escapeHtml(text) + '</pre>';
        document.getElementById('modal').classList.add('active');
    });
}
function closeModal() { document.getElementById('modal').classList.remove('active'); }
document.addEventListener('keydown', e => {
    if (e.key === 'Escape') { closeModal(); document.getElementById('dup-modal').classList.remove('active'); }
});

function copyLink(fn) {
    navigator.clipboard.writeText(window.location.origin + '/' + fn).then(() => showToast('Link kopyalandı!'));
}
function downloadZip() { window.location.href = '/api/download-zip'; }

// Chat
function initChat() {
    if (myNick) {
        document.getElementById('chat-nick-setup').style.display = 'none';
        document.getElementById('chat-area').style.display = '';
    }
}

document.querySelectorAll('.nick-color').forEach(el => {
    el.addEventListener('click', function() {
        document.querySelectorAll('.nick-color').forEach(e => e.classList.remove('selected'));
        this.classList.add('selected');
        myColor = this.getAttribute('data-color');
    });
});

function setNickname() {
    const nick = document.getElementById('nick-input').value.trim();
    if (!nick) { showToast('İsim girin!', 2000, 'var(--orange)'); return; }
    myNick = nick;
    localStorage.setItem('chat_nick', myNick);
    localStorage.setItem('chat_color', myColor);
    document.getElementById('chat-nick-setup').style.display = 'none';
    document.getElementById('chat-area').style.display = '';
    // Register online
    fetch('/api/heartbeat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ nick: myNick, color: myColor }) });
}

function sendChat() {
    const input = document.getElementById('chat-input');
    const msg = input.value.trim();
    if (!msg || !myNick) return false;
    fetch('/api/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ message: msg, nick: myNick, color: myColor }) })
    .then(r => r.json()).then(data => {
        if (data.ok) {
            input.value = '';
            loadChat();
        }
    });
    return false;
}

function loadChat() {
    fetch('/api/chat').then(r => r.json()).then(data => {
        const box = document.getElementById('chat-messages');
        if (data.messages && data.messages.length) {
            box.innerHTML = data.messages.map(m => {
                var cc = safeColor(m.color);
                return '<div class="chat-msg" style="border-left-color:' + cc + '"><span class="chat-nick" style="color:' + cc + '">' + escapeHtml(m.nick) + '</span> <span class="chat-time">' + escapeHtml(m.time) + '</span><div class="chat-text">' + escapeHtml(m.text) + '</div></div>';
            }).join('');
            box.scrollTop = box.scrollHeight;
        }
    }).catch(() => {});
}

// Log
function loadLog() {
    fetch('/api/log').then(r => r.json()).then(data => {
        const card = document.getElementById('log-card');
        const table = document.getElementById('log-table');
        if (data.log && data.log.length) {
            card.style.display = '';
            let rows = '<tr><th>Zaman</th><th>Dosya</th><th>IP</th><th>Boyut</th></tr>';
            data.log.reverse().forEach(l => {
                rows += '<tr><td>' + escapeHtml(l.time) + '</td><td>' + escapeHtml(l.file) + '</td><td>' + escapeHtml(l.ip) + '</td><td>' + escapeHtml(l.size) + '</td></tr>';
            });
            table.innerHTML = rows;
        }
    });
}

// Online users
function loadOnline() {
    fetch('/api/online').then(r => r.json()).then(data => {
        const bar = document.getElementById('online-bar');
        if (data.users && data.users.length) {
            bar.innerHTML = data.users.map(u =>
                '<div class="online-badge"><span class="dot"></span><span style="color:' + safeColor(u.color, 'var(--text2)') + '">' + escapeHtml(u.nick) + '</span></div>'
            ).join('');
        } else {
            bar.innerHTML = '';
        }
    }).catch(() => {});
}

// Heartbeat
function heartbeat() {
    if (myNick) {
        fetch('/api/heartbeat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ nick: myNick, color: myColor }) }).catch(() => {});
    }
}

// Tab key in textarea
document.querySelectorAll('textarea').forEach(ta => {
    ta.addEventListener('keydown', function(e) {
        if (e.key === 'Tab') {
            e.preventDefault();
            const s = this.selectionStart;
            this.value = this.value.substring(0, s) + '    ' + this.value.substring(this.selectionEnd);
            this.selectionStart = this.selectionEnd = s + 4;
        }
    });
});

// Drag & drop
const dz = document.getElementById('drop-zone');
if (dz) {
    ['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('dragover'); }));
    ['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('dragover'); }));
    dz.addEventListener('drop', e => {
        if (e.dataTransfer.files.length) {
            document.getElementById('file-input').files = e.dataTransfer.files;
            handleUpload();
        }
    });
    dz.addEventListener('click', () => document.getElementById('file-input').click());
}

// QR
function generateQR() {
    const url = window.location.href;
    document.getElementById('qr-url').textContent = url;
    const canvas = document.getElementById('qr-canvas');
    canvas.width = 180; canvas.height = 180;
    const ctx = canvas.getContext('2d');
    const img = new Image();
    img.crossOrigin = 'anonymous';
    img.onload = function() { ctx.drawImage(img, 0, 0, 180, 180); };
    img.onerror = function() {
        ctx.fillStyle = '#0d1117'; ctx.fillRect(0, 0, 180, 180);
        ctx.fillStyle = '#484f58'; ctx.font = '12px monospace'; ctx.textAlign = 'center';
        ctx.fillText('QR yüklenemedi', 90, 90);
    };
    img.src = 'https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=' + encodeURIComponent(url) + '&bgcolor=0d1117&color=c9d1d9';
}

// Init
initChat();
loadFiles();
loadChat();
loadLog();
loadOnline();
generateQR();
heartbeat();

// Polling
setInterval(loadChat, 3000);
setInterval(loadOnline, 5000);
setInterval(heartbeat, 10000);
setInterval(loadFiles, 15000);
