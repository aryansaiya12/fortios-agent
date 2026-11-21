const fs = require("fs");
const crypto = require("crypto");
const { Embeddings } = require("@langchain/core/embeddings");

const MODEL = "gemini-embedding-2";
const URL_ = `https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:batchEmbedContents`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const estTokens = s => Math.ceil(s.length / 3.5);
const enc = v => Buffer.from(new Float32Array(v).buffer).toString("base64");
const dec = s => {
    const b = Buffer.from(s, "base64");
    return Array.from(new Float32Array(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)));
};

class GeminiEmbeddings extends Embeddings {
    constructor({ apiKey, dims = 768, tokensPerMinute = 26000, batchSize = 10, cacheFile } = {}) {
        super({});
        if (!apiKey) throw new Error("GOOGLE_API_KEY is missing");
        Object.assign(this, { apiKey, dims, tpm: tokensPerMinute, batchSize, cacheFile });
        this.sent = [];            // [{t, tokens}] requests in the last 60 s
        this.cache = new Map();    // sha1(model|dims|text) -> base64 float32 vector
        if (cacheFile && fs.existsSync(cacheFile)) {
            for (const line of fs.readFileSync(cacheFile, "utf8").split("\n")) {
                if (!line) continue;
                try { const { h, v } = JSON.parse(line); this.cache.set(h, v); } catch { /* torn last line */ }
            }
        }
    }

    key(text) { return crypto.createHash("sha1").update(`${MODEL}|${this.dims}|${text}`).digest("hex"); }

    // Token-aware sliding window: never send more than `tpm` estimated tokens per 60 s
    async reserve(tokens) {
        for (;;) {
            const now = Date.now();
            this.sent = this.sent.filter(e => now - e.t < 60000);
            const used = this.sent.reduce((a, e) => a + e.tokens, 0);
            if (this.sent.length === 0 || used + tokens <= this.tpm) { this.sent.push({ t: now, tokens }); return; }
            await sleep(Math.max(250, 60000 - (now - this.sent[0].t) + 50));
        }
    }

    // Throws on ANY problem. Never returns an empty or wrong-sized vector.
    async postBatch(texts) {
        const body = JSON.stringify({
            requests: texts.map(t => ({
                model: `models/${MODEL}`,
                content: { parts: [{ text: t }] },
                output_dimensionality: this.dims
            }))
        });
        const tokens = texts.reduce((a, t) => a + estTokens(t), 0);
        for (let attempt = 1; attempt <= 8; attempt++) {
            await this.reserve(tokens);
            const res = await fetch(URL_, {
                method: "POST",
                headers: { "Content-Type": "application/json", "x-goog-api-key": this.apiKey },
                body
            });
            const raw = await res.text();
            if (res.status === 429 || res.status >= 500) {
                if (/PerDay|per day/i.test(raw)) {
                    throw new Error("Daily embedding quota reached. Progress is cached; rerun later.\n" + raw.slice(0, 300));
                }
                const m = raw.match(/retry in ([\d.]+)s/i) || raw.match(/"retryDelay":\s*"([\d.]+)s"/);
                const wait = m ? Number(m[1]) * 1000 + 2000 : Math.min(60000, 5000 * attempt);
                console.warn(`  [embed] HTTP ${res.status}, waiting ${Math.round(wait / 1000)}s (attempt ${attempt}/8)`);
                await sleep(wait);
                continue;
            }
            if (res.status !== 200) throw new Error(`Embedding API HTTP ${res.status}: ${raw.slice(0, 400)}`);
            const vecs = (JSON.parse(raw).embeddings || []).map(e => e.values);
            if (vecs.length !== texts.length || vecs.some(v => !v || v.length !== this.dims)) {
                throw new Error(`Bad embedding response: expected ${texts.length}x${this.dims}, got ${JSON.stringify(vecs.map(v => (v ? v.length : 0)))}`);
            }
            return vecs;
        }
        throw new Error("Still rate-limited after 8 attempts. Progress is cached; rerun.");
    }

    async embedDocuments(texts) {
        const inputs = texts.map(t => `title: none | text: ${t}`);
        const out = new Array(inputs.length);
        const todo = [];
        inputs.forEach((t, i) => {
            const hit = this.cache.get(this.key(t));
            if (hit) out[i] = dec(hit); else todo.push(i);
        });
        console.log(`  embeddings: ${inputs.length - todo.length} cached, ${todo.length} to fetch`);
        const started = Date.now();
        for (let k = 0; k < todo.length; k += this.batchSize) {
            const idx = todo.slice(k, k + this.batchSize);
            const vecs = await this.postBatch(idx.map(i => inputs[i]));
            idx.forEach((i, j) => {
                out[i] = vecs[j];
                const h = this.key(inputs[i]), v = enc(vecs[j]);
                this.cache.set(h, v);
                if (this.cacheFile) fs.appendFileSync(this.cacheFile, JSON.stringify({ h, v }) + "\n");
            });
            if ((k / this.batchSize) % 20 === 0) {
                const done = k + idx.length;
                const rate = done / ((Date.now() - started) / 1000);
                console.log(`  ${done}/${todo.length} new | ~${Math.round((todo.length - done) / rate / 60)} min left`);
            }
        }
        return out;
    }

    async embedQuery(text) {
        const [v] = await this.postBatch([`task: search result | query: ${text}`]);
        return v;
    }
}

module.exports = { GeminiEmbeddings };