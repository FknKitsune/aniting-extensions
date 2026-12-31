// EspAnime provider for Seanime (v1.0.9)
// Resolves Byse / By-seraguci encrypted playback through the EspAnime Worker.
// All crypto (SHA-256 PoW + ECDSA P-256 attestation) is pure JS so it runs inside Seanime's Goja VM.

const API_BASE = "https://espanime-api.espanime-api.workers.dev";
const BYSE_HOSTS = ["https://byseraguci.com", "https://ahetxy.org"];
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36";
const VIEWER_ID = "6e4e0c3a91b72d5f8a0c41e7";
const DEVICE_ID = "a1f83d6c04e97b25c8d30f61";

// --- Pure JS cryptography (no WebCrypto / Node / btoa / TextEncoder) ---
const PC = (function () {
    var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    function b64u(bytes) {
        var out = "", i, n;
        for (i = 0; i < bytes.length; i += 3) {
            n = (bytes[i] << 16) | ((i + 1 < bytes.length ? bytes[i + 1] : 0) << 8) | (i + 2 < bytes.length ? bytes[i + 2] : 0);
            out += B64[(n >>> 18) & 63] + B64[(n >>> 12) & 63];
            out += i + 1 < bytes.length ? B64[(n >>> 6) & 63] : "";
            out += i + 2 < bytes.length ? B64[n & 63] : "";
        }
        return out;
    }
    function utf8(s) {
        var out = [], i, c;
        for (i = 0; i < s.length; i++) {
            c = s.charCodeAt(i);
            if (c < 128) out.push(c);
            else if (c < 2048) out.push(192 | (c >> 6), 128 | (c & 63));
            else if (c >= 55296 && c <= 56319 && i + 1 < s.length) {
                var c2 = s.charCodeAt(++i);
                c = 65536 + ((c & 1023) << 10) + (c2 & 1023);
                out.push(240 | (c >> 18), 128 | ((c >> 12) & 63), 128 | ((c >> 6) & 63), 128 | (c & 63));
            } else out.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63));
        }
        return new Uint8Array(out);
    }
    var K = [
        1116352408, 1899447441, -1245643825, -373957723, 961987163, 1508970993, -1841331548, -1424204075,
        -670586216, 310598401, 607225278, 1426881987, 1925078388, -2132889090, -1680079193, -1046744716,
        -459576895, -272742522, 264347078, 604807628, 770255983, 1249150122, 1555081692, 1996064986,
        -1740746414, -1473132947, -1341970488, -1084653625, -958395405, -710438585, 113926993, 338241895,
        666307205, 773529912, 1294757372, 1396182291, 1695183700, 1986661051, -2117940946, -1838011259,
        -1564481375, -1474664885, -1035236496, -949202525, -778901479, -694614492, -200395387, 275423344,
        430227734, 506948616, 659060556, 883997877, 958139571, 1322822218, 1537002063, 1747873779,
        1955562222, 2024104815, -2067236844, -1933114872, -1866530822, -1538233109, -1090935817, -965641998
    ];
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
    function sha256(msg) {
        var bitLen = msg.length * 8, paddedLen = ((msg.length + 72) >> 6) << 6;
        var buf = new Uint8Array(paddedLen), dv, h = [1779033703, -1150833019, 1013904242, -1521486534, 1359893119, -1694144372, 528734635, 1541459225];
        var w = new Int32Array(64), i, j, t1, t2, a, b, c, d, e, f, g, hh, s0, s1, ch, maj, S0, S1;
        buf.set(msg);
        buf[msg.length] = 128;
        dv = new DataView(buf.buffer);
        dv.setUint32(paddedLen - 8, Math.floor(bitLen / 4294967296), false);
        dv.setUint32(paddedLen - 4, bitLen >>> 0, false);
        for (i = 0; i < paddedLen; i += 64) {
            for (j = 0; j < 16; j++) w[j] = dv.getInt32(i + j * 4, false);
            for (j = 16; j < 64; j++) {
                s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
                s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
                w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
            }
            a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
            for (j = 0; j < 64; j++) {
                S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                ch = (e & f) ^ (~e & g);
                t1 = (hh + S1 + ch + K[j] + w[j]) | 0;
                S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                maj = (a & b) ^ (a & c) ^ (b & c);
                t2 = (S0 + maj) | 0;
                hh = g; g = f; f = e; e = (d + t1) | 0;
                d = c; c = b; b = a; a = (t1 + t2) | 0;
            }
            h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
            h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
        }
        var out = new Uint8Array(32), odv = new DataView(out.buffer);
        for (i = 0; i < 8; i++) odv.setUint32(i * 4, h[i] >>> 0, false);
        return out;
    }

    // Custom hash used by Byse's PoW captcha (verbatim from Byse's pow bundle)
    var Ee = 512, Et = Ee - 1, Yr = 2, Xr = -1640531535, Wr = -2048144777, ne = new Int32Array(Ee);
    function Fr(t, e) {
        if (e === undefined) e = t.length;
        var r = 1779033703, n = -1150833019, o = 1013904242, i = -1521486534, c, u, h, l, m, s, a;
        for (c = 0; c < e + 8; c++) {
            if (c < e) r = (r + t[c]) | 0, r = (r << 7) | (r >>> 25);
            r = (r + n) | 0; i ^= r; i = (i << 16) | (i >>> 16); o = (o + i) | 0;
            n ^= o; n = (n << 12) | (n >>> 20); r = (r + n) | 0; i ^= r; i = (i << 8) | (i >>> 24);
            o = (o + i) | 0; n ^= o; n = (n << 7) | (n >>> 25);
        }
        for (c = 0; c < Ee; c++) {
            r = (r + n) | 0; i ^= r; i = (i << 16) | (i >>> 16); o = (o + i) | 0;
            n ^= o; n = (n << 12) | (n >>> 20); r = (r + n) | 0; i ^= r; i = (i << 8) | (i >>> 24);
            o = (o + i) | 0; n ^= o; n = (n << 7) | (n >>> 25); ne[c] = r ^ o;
        }
        for (c = 0; c < Yr; c++) for (u = 0; u < Ee; u++) {
            h = (ne[u] + ne[ne[u] & Et]) | 0; h = (h << 13) | (h >>> 19);
            h ^= Math.imul(ne[u + 1 & Et], Xr); ne[u] = h;
            r ^= h; r = (r + n) | 0; i ^= r; i = (i << 16) | (i >>> 16); o = (o + i) | 0;
            n ^= o; n = (n << 12) | (n >>> 20); r = (r + n) | 0; i ^= r; i = (i << 8) | (i >>> 24);
            o = (o + i) | 0; n ^= o; n = (n << 7) | (n >>> 25);
        }
        s = new Uint32Array(8); a = Ee / 8;
        for (c = 0; c < 8; c++) {
            r = (r + n) | 0; i ^= r; i = (i << 16) | (i >>> 16); o = (o + i) | 0;
            n ^= o; n = (n << 12) | (n >>> 20); r = (r + n) | 0; i ^= r; i = (i << 8) | (i >>> 24);
            o = (o + i) | 0; n ^= o; n = (n << 7) | (n >>> 25);
            u = r; h = c * a;
            for (l = 0; l < a; l++) { m = ne[h + l]; u = (u + m) | 0; u = (u << 5) | (u >>> 27); u ^= Math.imul(m, Wr); }
            s[c] = u ^ o;
        }
        return s;
    }
    function zr(t) {
        var e = 0, r, n;
        for (r = 0; r < t.length; r++) { n = t[r]; if (n === 0) { e += 32; continue; } return e + Math.clz32(n); }
        return e;
    }
    function solvePow(nonce, difficulty) {
        var prefix = utf8(nonce + ":"), buf = new Uint8Array(prefix.length + 16), i, c = 0, s;
        for (;;) {
            s = String(c);
            for (i = 0; i < prefix.length; i++) buf[i] = prefix[i];
            for (i = 0; i < s.length; i++) buf[prefix.length + i] = s.charCodeAt(i);
            if (zr(Fr(buf, prefix.length + s.length)) >= difficulty) return s;
            c++;
            if (c > 50000000) throw new Error("No se pudo resolver el captcha PoW");
        }
    }

    // P-256 ECDSA sign (fixed device identity)
    var P = BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    var N = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    var A = P - BigInt(3);
    var GX = BigInt("0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
    var GY = BigInt("0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
    var D = BigInt("0xac85910f8d78e0b9e59cd14c7f7257b98e99bfb325eeb3dff250a343b1f7bc22");
    function mod(a, m) { var r = a % m; return r < BigInt(0) ? r + m : r; }
    function inv(a, m) {
        var t = BigInt(0), nt = BigInt(1), r = m, nr = mod(a, m), q, tmp;
        while (nr !== BigInt(0)) {
            q = r / nr; tmp = t - q * nt; t = nt; nt = tmp;
            tmp = r - q * nr; r = nr; nr = tmp;
        }
        if (r !== BigInt(1)) throw new Error("Error de clave P-256");
        return mod(t, m);
    }
    function add(p1, p2) {
        if (p1 === null) return p2;
        if (p2 === null) return p1;
        var x1 = p1[0], y1 = p1[1], x2 = p2[0], y2 = p2[1], lam, x3, y3;
        if (x1 === x2) {
            if ((y1 + y2) % P === BigInt(0)) return null;
            lam = mod((BigInt(3) * x1 * x1 + A) * inv(BigInt(2) * y1, P), P);
        } else lam = mod((y2 - y1) * inv(x2 - x1, P), P);
        x3 = mod(lam * lam - x1 - x2, P);
        y3 = mod(lam * (x1 - x3) - y1, P);
        return [x3, y3];
    }
    function mul(k, pt) {
        var r = null, q = pt;
        while (k > BigInt(0)) {
            if (k & BigInt(1)) r = add(r, q);
            q = add(q, q);
            k >>= BigInt(1);
        }
        return r;
    }
    function bytesToInt(b) {
        var v = BigInt(0), i;
        for (i = 0; i < b.length; i++) v = (v << BigInt(8)) + BigInt(b[i]);
        return v;
    }
    function intToBytes(v, len) {
        var out = new Uint8Array(len), i;
        for (i = len - 1; i >= 0; i--) { out[i] = Number(v & BigInt(255)); v >>= BigInt(8); }
        return out;
    }
    function sign(message) {
        var z = mod(bytesToInt(sha256(utf8(message))), N), k, r, s, R, i, sig, rb;
        for (;;) {
            rb = new Uint8Array(32);
            for (i = 0; i < 32; i++) rb[i] = Math.floor(Math.random() * 256);
            k = mod(bytesToInt(rb), N);
            if (k === BigInt(0)) continue;
            R = mul(k, [GX, GY]);
            if (R === null) continue;
            r = mod(R[0], N);
            if (r === BigInt(0)) continue;
            s = mod(inv(k, N) * (z + r * D), N);
            if (s === BigInt(0)) continue;
            if (s > N / BigInt(2)) s = N - s;
            sig = new Uint8Array(64);
            sig.set(intToBytes(r, 32), 0);
            sig.set(intToBytes(s, 32), 32);
            return b64u(sig);
        }
    }
    return {
        solvePow: solvePow,
        sign: sign,
        pubX: "MtVt7Kp0RfdFtEfnGtufYnU9ogj75ZqZ_C4hgHYG8sI",
        pubY: "4BYBPnivbM9Xu1Mj9fFNzIhQCJtMHTKmgb6xBYY8uRc"
    };
})();

const _attestCache = {};

class Provider {
    getSettings() {
        return {
            episodeServers: [
                "Server 1 [Latino]",
                "Server 1 [Castellano]",
                "Server 1 [Sub]"
            ],
            supportsDub: true,
            providerType: "anime"
        };
    }

    _detectDialect(serverName) {
        const s = (serverName || "").toLowerCase();
        if (s.includes("latino") || s.includes("es-419") || s.includes(" lat")) return "latino";
        if (s.includes("castellano") || s.includes("es-es") || s.includes("spain") || s.includes("españa")) return "castellano";
        if (s.includes("sub")) return "sub";
        return "";
    }

    async _requestJson(url, opts) {
        try {
            const res = await fetch(url, opts || {});
            const text = await res.text();
            let data = null;
            try { data = JSON.parse(text); } catch (e) { data = null; }
            return { ok: res.ok, status: res.status, data: data };
        } catch (err) {
            console.error("[EspAnime] Error de red:", url, err);
            return { ok: false, status: 0, data: null };
        }
    }

    _byseHeaders(host, code, extra) {
        const h = {
            "User-Agent": UA,
            "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
            "Origin": host,
            "Referer": `${host}/e/${code}`
        };
        if (extra) for (const k in extra) h[k] = extra[k];
        return h;
    }

    async _attest(host, code) {
        const cached = _attestCache[host];
        if (cached && cached.expires > Date.now()) return cached.fp;

        const headers = this._byseHeaders(host, code);
        const postHeaders = Object.assign({}, headers, { "Content-Type": "application/json" });
        const fetchOpts = { noCloudflareBypass: true };

        const ch = await this._requestJson(`${host}/api/videos/access/challenge`, Object.assign({ method: "POST", headers: headers }, fetchOpts));
        if (!ch.ok || !ch.data || !ch.data.nonce || !ch.data.challenge_id) return null;

        const attestation = {
            purpose: "watch",
            viewer_id: VIEWER_ID,
            device_id: DEVICE_ID,
            challenge_id: ch.data.challenge_id,
            nonce: ch.data.nonce,
            signature: PC.sign(ch.data.nonce),
            public_key: { kty: "EC", crv: "P-256", x: PC.pubX, y: PC.pubY },
            client: {
                user_agent: UA,
                languages: ["es-ES", "es", "en"],
                timezone: "Europe/Madrid",
                hardware_concurrency: 8,
                device_memory: 8,
                screen_width: 1920,
                screen_height: 1080,
                pixel_ratio: 1,
                color_depth: 24,
                pointer_type: "fine",
                webgl_vendor: "Google Inc. (NVIDIA)",
                webgl_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
                canvas_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                audio_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                fonts_hash: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                brand_full_versions: [
                    { brand: "Chromium", version: "122" },
                    { brand: "Google Chrome", version: "122" }
                ],
                environment: { wd: "false", gl: 0, pt: 0, pf: "Win32", ow: 1920, oh: 1080, av: true, sc: true }
            },
            storage: {
                cookie: VIEWER_ID,
                local_storage: DEVICE_ID,
                indexed_db: `${VIEWER_ID}:${DEVICE_ID}`,
                cache_storage: `${VIEWER_ID}:${DEVICE_ID}`
            },
            attributes: { entropy: "low" }
        };
        const at = await this._requestJson(`${host}/api/videos/access/attest`, Object.assign({ method: "POST", headers: postHeaders, body: JSON.stringify(attestation) }, fetchOpts));
        if (!at.ok || !at.data || !at.data.token) return null;

        const fp = {
            token: at.data.token,
            viewer_id: at.data.viewer_id || VIEWER_ID,
            device_id: at.data.device_id || DEVICE_ID,
            confidence: at.data.confidence || 0.68
        };
        _attestCache[host] = { fp: fp, expires: Date.now() + 3 * 60 * 1000 };
        return fp;
    }

    async _resolveByseraguci(code, serverLabel) {
        for (let hi = 0; hi < BYSE_HOSTS.length; hi++) {
            const host = BYSE_HOSTS[hi];
            try {
                const headers = this._byseHeaders(host, code);
                const postHeaders = Object.assign({}, headers, { "Content-Type": "application/json" });
                const fetchOpts = { noCloudflareBypass: true };

                const fp = await this._attest(host, code);
                if (!fp) continue;

                const cap = await this._requestJson(`${host}/api/videos/${code}/captcha`, Object.assign({ method: "POST", headers: postHeaders, body: "{}" }, fetchOpts));
                if (!cap.ok || !cap.data || !cap.data.pow_nonce) continue;
                const solution = PC.solvePow(cap.data.pow_nonce, cap.data.pow_difficulty || 14);

                const ver = await this._requestJson(`${host}/api/videos/${code}/captcha/verify`, Object.assign({ method: "POST", headers: postHeaders, body: JSON.stringify({ pow_token: cap.data.pow_token, solution: solution }) }, fetchOpts));
                if (!ver.ok || !ver.data || !ver.data.token) continue;

                const playHeaders = Object.assign({}, postHeaders, { "X-Captcha-Token": ver.data.token });
                const pb = await this._requestJson(`${host}/api/videos/${code}/playback?pass=native`, Object.assign({ method: "POST", headers: playHeaders, body: JSON.stringify({ fingerprint: fp }) }, fetchOpts));
                if (!pb.ok || !pb.data || !pb.data.playback) continue;

                const dec = await this._requestJson(`${API_BASE}/decrypt-playback`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(pb.data.playback)
                });
                if (!dec.ok || !dec.data || !dec.data.url) continue;

                const sources = [{ url: dec.data.url, type: "m3u8", quality: "auto", subtitles: [] }];
                if (Array.isArray(dec.data.sources)) {
                    const seen = {};
                    seen[dec.data.url] = true;
                    for (let si = 0; si < dec.data.sources.length; si++) {
                        const s = dec.data.sources[si];
                        if (s && s.url && !seen[s.url]) {
                            seen[s.url] = true;
                            const src = {
                                url: s.url,
                                type: "m3u8",
                                quality: s.label || s.quality || "auto",
                                subtitles: []
                            };
                            if (s.label) src.label = s.label;
                            sources.push(src);
                        }
                    }
                }
                return {
                    server: serverLabel,
                    headers: {},
                    videoSources: sources
                };
            } catch (err) {
                console.error(`[EspAnime] Error resolviendo ${host}:`, err);
            }
        }
        return null;
    }

    async search(opts) {
        opts = opts || {};
        const media = opts.media;
        const query = String(opts.query || (media && (media.romajiTitle || media.englishTitle || media.title)) || "").trim();
        if (!query) return [];

        const res = await this._requestJson(`${API_BASE}/search?q=${encodeURIComponent(query)}`);
        if (!res.ok || !res.data) return [];
        return (res.data.results || []).map(item => ({
            id: String(item.id),
            title: item.title || item.title_english || item.title_romaji || "",
            url: `${API_BASE}/episodes?animeId=${item.id}`,
            subOrDub: "both"
        }));
    }

    async findEpisodes(id) {
        const res = await this._requestJson(`${API_BASE}/episodes?animeId=${encodeURIComponent(id)}`);
        if (!res.ok || !res.data) return [];
        return (res.data.episodes || []).map(ep => {
            const num = ep.num !== undefined ? ep.num : ep.number;
            return {
                id: `${id}$${num}`,
                number: num,
                title: `Episodio ${num}`,
                url: `${API_BASE}/players?animeId=${encodeURIComponent(id)}&ep=${num}`
            };
        });
    }

    _orderedPlayers(players, targetServer, dialect) {
        const list = (players || []).filter(p => p && p.code);
        const t = (targetServer || "").toLowerCase();
        const rank = p => {
            const pLang = String(p.lang || "").toLowerCase();
            const pServer = String(p.server || "").toLowerCase();
            if (t && pServer === t) return 0;
            if (dialect && pLang === dialect) return 1;
            if (dialect === "castellano" && pLang === "latino") return 2;
            if (dialect === "latino" && pLang === "sub") return 4;
            if (dialect === "sub" && pLang === "latino") return 4;
            if (!dialect && pLang === "latino") return 3;
            if (!dialect && pLang === "sub") return 5;
            return 6;
        };
        return list.sort((a, b) => rank(a) - rank(b));
    }

    async findEpisodeServer(episode, server) {
        episode = episode || {};
        const parts = String(episode.id || "").split("$");
        const animeId = parts[0];
        const epNum = parts[1] || episode.number || 1;
        const targetServer = String(server || "").trim();
        const dialect = this._detectDialect(targetServer);

        if (!animeId) throw new Error("[EspAnime] Episodio inválido.");

        const res = await this._requestJson(`${API_BASE}/players?animeId=${encodeURIComponent(animeId)}&ep=${epNum}`);
        if (!res.ok || !res.data) throw new Error(`[EspAnime] No se pudo consultar la API para el episodio ${epNum}.`);
        const players = this._orderedPlayers(res.data.players, targetServer, dialect);
        if (!players.length) throw new Error(`[EspAnime] No hay streams disponibles para el episodio ${epNum} (${dialect || targetServer}).`);

        let lastErr = "";
        for (let i = 0; i < players.length; i++) {
            const p = players[i];
            const label = p.server || targetServer || `Server 1 [${p.lang || "Latino"}]`;
            if (p.sid === 2 && p.code) {
                const resolved = await this._resolveByseraguci(p.code, label);
                if (resolved) return resolved;
                lastErr = `No se pudo descifrar ${label}`;
            } else {
                lastErr = `Servidor no compatible: ${label}`;
            }
        }
        throw new Error(`[EspAnime] No hay streams disponibles para el episodio ${epNum} (${dialect || targetServer}). ${lastErr}`);
    }
}
