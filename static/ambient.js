/* Giriş sonrası sayfalar için ortam efektleri:
   - arka planda kar taneleri + rastgele renkli kod yağmuru + yıldızlar
   - sağ altta gezinip duran blok karakterli hayalet
   Yalnızca #ambient-sky / #ambient-ghost varsa çalışır. */
(function () {
    'use strict';

    var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    /* ── Ortak yardımcılar ── */
    function rand(a, b) { return a + Math.random() * (b - a); }
    function pick(arr) { return arr[(Math.random() * arr.length) | 0]; }

    function randomColor() {
        var h = rand(0, 360), s = rand(68, 100) / 100, l = rand(48, 66) / 100;
        var c = (1 - Math.abs(2 * l - 1)) * s;
        var x = c * (1 - Math.abs((h / 60) % 2 - 1));
        var m = l - c / 2;
        var r = 0, g = 0, b = 0;
        if (h < 60) { r = c; g = x; }
        else if (h < 120) { r = x; g = c; }
        else if (h < 180) { g = c; b = x; }
        else if (h < 240) { g = x; b = c; }
        else if (h < 300) { r = x; b = c; }
        else { r = c; b = x; }
        var rgb = [Math.round((r + m) * 255), Math.round((g + m) * 255), Math.round((b + m) * 255)];
        if (rgb[0] > 235 && rgb[1] > 235 && rgb[2] > 235) return randomColor();
        return rgb;
    }

    /* ── 1) Kar + kod yağmuru + yıldızlar ── */
    (function sky() {
        var canvas = document.getElementById('ambient-sky');
        if (!canvas || !canvas.getContext) return;
        var ctx = canvas.getContext('2d');
        var W = 0, H = 0, DPR = 1, parts = [], stars = [], running = true, last = 0;

        var SNOW = ['❄', '✻', '✶', '✺', '⁂', '*', '·', '❅', '❆'];
        var CODE = ['</>', '{}', '()=>', 'const', 'let', 'async', 'await', 'return',
                    '0x1F', '1010', '0b1', 'if()', '&&', '||', 'null', 'true',
                    'def', '::', '~/', '#!', 'npm', 'git', 'sudo', 'λ', '$_', 'NaN'];
        var SNOW_RGB = [
            [200, 244, 255], [150, 222, 255], [120, 198, 255],
            [225, 250, 255], [255, 255, 255], [170, 210, 255]
        ];

        function makeParticle(initial) {
            var isCode = Math.random() < 0.30;
            return {
                text: isCode ? pick(CODE) : pick(SNOW),
                code: isCode,
                x: rand(0, W),
                y: initial ? rand(-H, H) : rand(-60, -10),
                size: isCode ? rand(9, 15) : rand(12, 23),
                speed: isCode ? rand(24, 56) : rand(9, 24),
                sway: isCode ? rand(2, 8) : rand(6, 20),
                phase: rand(0, Math.PI * 2),
                alpha: isCode ? rand(0.12, 0.28) : rand(0.18, 0.38),
                rgb: isCode ? randomColor() : pick(SNOW_RGB),
                rot: isCode ? 0 : rand(0, Math.PI * 2),
                spin: isCode ? 0 : rand(-0.25, 0.25)
            };
        }

        function resize() {
            DPR = Math.min(window.devicePixelRatio || 1, 2);
            W = window.innerWidth;
            H = window.innerHeight;
            canvas.width = Math.floor(W * DPR);
            canvas.height = Math.floor(H * DPR);
            canvas.style.width = W + 'px';
            canvas.style.height = H + 'px';
            ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
            var count = Math.min(100, Math.max(26, Math.floor(W / 16)));
            parts = [];
            for (var i = 0; i < count; i++) parts.push(makeParticle(true));
            stars = [];
            var sn = Math.min(120, Math.max(20, Math.floor(W * H / 18000)));
            for (var j = 0; j < sn; j++) {
                stars.push({
                    x: rand(0, W), y: rand(0, H), r: rand(0.5, 1.5),
                    base: rand(0.06, 0.26), phase: rand(0, Math.PI * 2), speed: rand(0.4, 1.4)
                });
            }
        }

        function drawP(p) {
            ctx.save();
            ctx.globalAlpha = p.alpha;
            ctx.fillStyle = 'rgb(' + p.rgb[0] + ',' + p.rgb[1] + ',' + p.rgb[2] + ')';
            ctx.font = (p.code ? p.size + 'px "SFMono-Regular","Courier New",monospace'
                               : p.size + 'px -apple-system,"Segoe UI",sans-serif');
            var px = p.x + Math.sin(p.y * 0.008 + p.phase) * p.sway;
            if (p.rot) {
                ctx.translate(px, p.y);
                ctx.rotate(p.rot);
                ctx.fillText(p.text, 0, 0);
            } else {
                ctx.fillText(p.text, px, p.y);
            }
            ctx.restore();
        }

        function drawStars(t) {
            for (var i = 0; i < stars.length; i++) {
                var st = stars[i];
                ctx.globalAlpha = st.base * (0.55 + 0.45 * Math.sin(t * st.speed + st.phase));
                ctx.fillStyle = '#cfe9ff';
                ctx.fillRect(st.x, st.y, st.r, st.r);
            }
            ctx.globalAlpha = 1;
        }

        function drawStatic() {
            ctx.clearRect(0, 0, W, H);
            drawStars(0);
            for (var i = 0; i < parts.length; i++) drawP(parts[i]);
        }

        function frame(now) {
            if (!running) return;
            requestAnimationFrame(frame);
            if (now - last < 40) return;
            var dt = Math.min(0.07, (now - last) / 1000);
            last = now;
            ctx.clearRect(0, 0, W, H);
            drawStars(now / 1000);
            for (var i = 0; i < parts.length; i++) {
                var p = parts[i];
                p.y += p.speed * dt;
                p.rot += p.spin * dt;
                if (p.y > H + 40) { p.y = rand(-80, -10); p.x = rand(0, W); }
                drawP(p);
            }
        }

        resize();
        window.addEventListener('resize', function () {
            resize();
            if (reduce) drawStatic();
        });
        document.addEventListener('visibilitychange', function () {
            running = !document.hidden;
            if (running && !reduce) { last = performance.now(); requestAnimationFrame(frame); }
        });

        if (reduce) drawStatic();
        else requestAnimationFrame(function (t) { last = t; frame(t); });
    })();

    /* ── 2) Sağ altta gezen hayalet (yarım blok karakterler) ── */
    (function ghost() {
        var el = document.getElementById('ambient-ghost');
        if (!el) return;

        var COLS = 46, ROWS = 8, PERIOD = 9.0, RANGE = 18.0, BAND = 3, GW = 8;
        var BODY = [
            '..####..', '.######.', '########', '########', '########',
            '########', '########', '########', '########'
        ];
        var HEMS = ['.##..##.', '#..##..#'];
        var EYES = [1, 5];

        function frame(t) {
            var px = new Uint8Array(COLS * ROWS * 2);
            var out = new Array(COLS * ROWS);
            for (var i = 0; i < out.length; i++) out[i] = ' ';

            var ph = (t / PERIOD) * Math.PI * 2.0;
            var gx = Math.round(COLS / 2.0 - GW / 2.0 + RANGE * Math.sin(ph));
            var gy = BAND + Math.round(Math.sin((t / 1.5) * Math.PI * 2.0));
            var look = Math.cos(ph) >= 0 ? 1 : 0;

            var shape = BODY.concat([HEMS[Math.floor(t * 4) % 2]]);
            for (var y = 0; y < shape.length; y++) {
                var py = gy + y;
                if (py < 0 || py >= ROWS * 2) continue;
                var line = shape[y];
                for (var x = 0; x < GW; x++) {
                    if (line[x] === '#') {
                        var pxIdx = gx + x;
                        if (pxIdx >= 0 && pxIdx < COLS) px[py * COLS + pxIdx] = 1;
                    }
                }
            }

            var ey = ((gy + 3) >> 1) << 1;
            for (var e = 0; e < EYES.length; e++) {
                var ex = gx + EYES[e];
                for (var yy = 0; yy < 4; yy++) {
                    var pyy = ey + yy;
                    if (pyy < 0 || pyy >= ROWS * 2) continue;
                    if (ex >= 0 && ex < COLS) px[pyy * COLS + ex] = 0;
                    if (ex + 1 >= 0 && ex + 1 < COLS) px[pyy * COLS + ex + 1] = 0;
                }
                var pupilY = ey + 3;
                var pupilX = ex + look;
                if (pupilY >= 0 && pupilY < ROWS * 2 && pupilX >= 0 && pupilX < COLS) {
                    px[pupilY * COLS + pupilX] = 1;
                }
            }

            for (var r = 0; r < ROWS; r++) {
                var rowOff = r * COLS;
                var top = (2 * r) * COLS;
                var bot = (2 * r + 1) * COLS;
                for (var c = 0; c < COLS; c++) {
                    var a = px[top + c], b = px[bot + c];
                    out[rowOff + c] = a && b ? '█' : (a ? '▀' : (b ? '▄' : ' '));
                }
            }
            var rows = [];
            for (var rr = 0; rr < ROWS; rr++) rows.push(out.slice(rr * COLS, (rr + 1) * COLS).join(''));
            return rows.join('\n');
        }

        var start = performance.now();
        function draw() {
            var t = reduce ? 2.0 : (performance.now() - start) / 1000;
            el.textContent = frame(t);
        }
        draw();
        if (!reduce) setInterval(draw, 66);
    })();
})();
