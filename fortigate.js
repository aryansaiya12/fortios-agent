const { Client } = require("ssh2");
const { extractObjects } = require("./memory");

const ANSI_RE = /\x1b\[[0-9;?]*[A-Za-z]/g;
// e.g. "FortiGate-VM64 # " or "FortiGate-VM64 (address) # "
const PROMPT_RE = /(?:^|\n)[\w.\-]+(?: \([^)\n]*\))* [#$] $/;
const ERROR_RE = /command fail|return code|unknown action|parse error|node_check_object fail|object check operator error|entry not found|not found|invalid|failed|error|must be set/i;

const SYNC_PATHS = [
    "system interface", "firewall address", "firewall addrgrp",
    "webfilter profile", "firewall ssl-ssh-profile", "firewall policy"
];

class FortiSession {
    constructor({ host, port, username, password }) {
        Object.assign(this, { host, port, username, password });
        this.buf = "";
        this.closed = false;
        this.prompt = "";
        this.basePrompt = "";
    }

    connect() {
        return new Promise((resolve, reject) => {
            const conn = (this.conn = new Client());
            conn.on("keyboard-interactive", (_n, _i, _l, _p, finish) => finish([this.password]));
            conn.on("error", reject);
            conn.on("ready", () => {
                conn.shell({ term: "vt100", cols: 220, rows: 50 }, (err, stream) => {
                    if (err) return reject(err);
                    this.stream = stream;
                    stream.on("data", d => {
                        this.buf += d.toString("utf8").replace(ANSI_RE, "").replace(/[\r\x08]/g, "");
                    });
                    stream.on("close", () => { this.closed = true; conn.end(); });
                    this.waitPrompt(20000)
                        .then(out => {
                            this.basePrompt = this.prompt = out.split("\n").pop().trim();
                            resolve();
                        })
                        .catch(reject);
                });
            });
            conn.connect({
                host: this.host, port: this.port, username: this.username, password: this.password,
                tryKeyboard: true, readyTimeout: 15000
            });
        });
    }

    waitPrompt(timeoutMs = 15000) {
        return new Promise((resolve, reject) => {
            const started = Date.now();
            const tick = () => {
                if (/--More--/.test(this.buf)) {
                    this.buf = this.buf.replace(/--More--/g, "");
                    this.stream.write(" ");
                }
                if (/Press 'a' to accept/i.test(this.buf)) {
                    this.buf = this.buf.replace(/Press 'a' to accept:?/gi, "");
                    this.stream.write("a");
                }
                if (PROMPT_RE.test(this.buf)) {
                    const out = this.buf;
                    this.buf = "";
                    return resolve(out);
                }
                if (this.closed) return reject(new Error("SSH session closed unexpectedly"));
                if (Date.now() - started > timeoutMs) {
                    return reject(new Error(`Timed out waiting for the FortiGate prompt. Last output: ${JSON.stringify(this.buf.slice(-200))}`));
                }
                setTimeout(tick, 50);
            };
            tick();
        });
    }

    async send(cmd, timeoutMs = 15000) {
        this.buf = "";
        this.stream.write(cmd + "\n");
        const out = await this.waitPrompt(timeoutMs);
        const lines = out.split("\n");
        this.prompt = lines.pop().trim(); // trailing prompt
        lines.shift();                    // echoed command
        const response = lines.join("\n").trim();
        return { response, error: ERROR_RE.test(response) };
    }

    // After a failure, back out of any config/edit context without saving the half-finished entry
    async resetContext() {
        for (let i = 0; i < 6 && this.prompt !== this.basePrompt; i++) await this.send("abort");
    }

    close() {
        try { this.stream?.write("exit\n"); } catch { /* ignore */ }
        this.conn?.end();
    }
}

// Sends commands strictly one at a time; stops at the first error
async function applyCommands(session, lines, { beforeEach } = {}) {
    for (let i = 0; i < lines.length; i++) {
        const cmd = lines[i];
        if (beforeEach && !(await beforeEach(i, lines.length, cmd))) {
            await session.resetContext();
            return { ok: false, stopped: true, failedIndex: i, command: cmd, output: "Stopped by user." };
        }
        console.log(`[${i + 1}/${lines.length}] ${cmd}`);
        const r = await session.send(cmd);
        if (r.response) console.log("    " + r.response.replace(/\n/g, "\n    "));
        if (r.error) {
            await session.resetContext();
            return { ok: false, failedIndex: i, command: cmd, output: r.response };
        }
    }
    return { ok: true };
}

async function fetchObjects(session) {
    const all = {};
    for (const p of SYNC_PATHS) {
        const r = await session.send(`show ${p}`, 60000);
        Object.assign(all, extractObjects(r.response));
    }
    return all;
}

module.exports = { FortiSession, applyCommands, fetchObjects, SYNC_PATHS };