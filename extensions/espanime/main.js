const API_BASE = "https://espanime-api.espanime-api.workers.dev";

class Provider {
    getSettings() {
        return {
            episodeServers: [
                "Server 1 [Latino]",
                "Server 1 [Castellano]",
                "Server 1 [Sub]"
            ],
            supportsDub: true,
            providerType: "anime",
        };
    }

    _detectDialect(serverName) {
        const s = (serverName || "").toLowerCase();
        if (s.includes("latino") || s.includes("lat") || s.includes("es-419")) {
            return "latino";
        }
        if (s.includes("castellano") || s.includes("cast") || s.includes("es-es") || s.includes("spain") || s.includes("españa")) {
            return "castellano";
        }
        return "sub";
    }

    async _resolveByseraguci(code, serverLabel) {
        try {
            const pRes = await fetch(`https://byseraguci.com/api/videos/${code}`, {
                headers: {
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
                    "Referer": `https://byseraguci.com/e/${code}`,
                    "Origin": "https://byseraguci.com"
                }
            });
            if (!pRes.ok) return null;
            const pData = await pRes.json();
            if (!pData || !pData.playback) return null;

            const decRes = await fetch(`${API_BASE}/decrypt-playback`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(pData.playback)
            });
            if (!decRes.ok) return null;
            const decData = await decRes.json();
            if (!decData || !decData.url) return null;

            return {
                server: serverLabel,
                headers: {},
                videoSources: [
                    {
                        url: decData.url,
                        type: "m3u8",
                        quality: "auto",
                        subtitles: []
                    }
                ]
            };
        } catch (err) {
            console.error("[EspAnime] Error resolviendo byseraguci:", err);
            return null;
        }
    }

    async search(opts) {
        const media = opts.media;
        const query = (opts.query || (media && (media.romajiTitle || media.englishTitle)) || "").trim();
        if (!query) return [];

        try {
            const res = await fetch(`${API_BASE}/search?q=${encodeURIComponent(query)}`);
            if (!res.ok) return [];
            const data = await res.json();
            return (data.results || []).map(item => ({
                id: String(item.id),
                title: item.title,
                url: `${API_BASE}/episodes?animeId=${item.id}`,
                subOrDub: "both"
            }));
        } catch (err) {
            console.error("[EspAnime] search error:", err);
            return [];
        }
    }

    async findEpisodes(id) {
        try {
            const res = await fetch(`${API_BASE}/episodes?animeId=${encodeURIComponent(id)}`);
            if (!res.ok) return [];
            const data = await res.json();
            return (data.episodes || []).map(ep => ({
                id: `${id}$${ep.num}`,
                number: ep.num,
                title: `Episodio ${ep.num}`,
                url: `${API_BASE}/players?animeId=${encodeURIComponent(id)}&ep=${ep.num}`
            }));
        } catch (err) {
            console.error("[EspAnime] findEpisodes error:", err);
            return [];
        }
    }

    async findEpisodeServer(episode, server) {
        const parts = episode.id.split("$");
        const animeId = parts[0];
        const epNum = parts[1] || episode.number || 1;
        const targetServer = (server || "").trim();
        const dialect = this._detectDialect(targetServer);

        let players = [];
        try {
            const res = await fetch(`${API_BASE}/players?animeId=${encodeURIComponent(animeId)}&ep=${epNum}`);
            if (res.ok) {
                const data = await res.json();
                players = data.players || [];
            }
        } catch (e) {
            console.error("[EspAnime] Error obteniendo /players:", e);
        }

        const matchedPlayer = targetServer
            ? players.find(p =>
                (p.lang && p.lang.toLowerCase() === dialect) ||
                (p.server && p.server.toLowerCase() === targetServer.toLowerCase())
            )
            : players[0];

        if (matchedPlayer && matchedPlayer.sid === 2 && matchedPlayer.code) {
            const resolved = await this._resolveByseraguci(matchedPlayer.code, matchedPlayer.server || targetServer);
            if (resolved) return resolved;
        }

        throw new Error(`[EspAnime] No hay streams disponibles para el episodio ${epNum} (${dialect}).`);
    }
}
