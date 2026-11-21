const fs = require("fs");
const path = require("path");
const { ERROR_RE } = require("./fortigate");

const STATE_FILE = path.join(__dirname, "mock_device.json");
const HOSTNAME = "FortiGate-VM64";
const ADDR_TABLES = ["firewall address", "firewall addrgrp"];

// Reference fields the mock enforces: field -> where the referenced name must already exist
const REFS = {
    "firewall addrgrp": { member: { tables: ADDR_TABLES } },
    "firewall policy": {
        srcintf: { tables: ["system interface"], builtin: ["any"] },
        dstintf: { tables: ["system interface"], builtin: ["any"] },
        srcaddr: { tables: ADDR_TABLES },
        dstaddr: { tables: ADDR_TABLES },
        "ssl-ssh-profile": { tables: ["firewall ssl-ssh-profile"] },
        "webfilter-profile": { tables: ["webfilter profile"] }
    }
};

// Valid `set` fields, enforced only for these two simple tables (approximate: edit if it rejects a valid field)
const FIELDS = {
    "firewall address": ["uuid", "type", "subnet", "start-ip", "end-ip", "fqdn", "country", "wildcard", "wildcard-fqdn",
        "cache-ttl", "comment", "color", "tags", "allow-routing", "associated-interface", "visibility", "interface",
        "sub-type", "macaddr", "list", "fabric-object", "route-tag"],
    "firewall addrgrp": ["uuid", "type", "category", "member", "comment", "exclude", "exclude-member", "color",
        "tags", "allow-routing", "visibility", "fabric-object"]
};

// Attributes that must be set before an entry can be saved (checked on `next` / `end`)
const REQUIRED = {
    "firewall addrgrp": ["member"],
    "firewall policy": ["srcintf", "dstintf", "srcaddr", "dstaddr", "schedule", "service"]
};

// For these top-level trees the mock rejects unknown subpaths (catches e.g. `config firewall webfilter profile`).
// Edit this list if the mock rejects a path your real FortiGate accepts.
const KNOWN_PATHS = {
    firewall: ["address", "addrgrp", "address6", "addrgrp6", "policy", "policy6", "service custom", "service group",
        "service category", "schedule recurring", "schedule onetime", "schedule group", "ssl-ssh-profile", "ssl setting",
        "ssl-server", "vip", "vip6", "vipgrp", "ippool", "central-snat-map", "shaper traffic-shaper",
        "shaper per-ip-shaper", "shaping-policy", "shaping-profile", "local-in-policy", "DoS-policy", "multicast-policy",
        "profile-protocol-options", "profile-group", "proxy-policy", "proxy-address", "proxy-addrgrp",
        "internet-service-name", "internet-service-custom", "internet-service-group", "interface-policy", "sniffer",
        "wildcard-fqdn custom", "wildcard-fqdn group", "ldb-monitor", "security-policy", "access-proxy"],
    webfilter: ["profile", "urlfilter", "content", "content-header", "ftgd-local-cat", "ftgd-local-rating",
        "search-engine", "ips-urlfilter-setting", "fortiguard", "override"],
    antivirus: ["profile", "settings", "quarantine", "exempt-list"],
    ips: ["sensor", "custom", "global", "settings", "rule", "decoder", "rule-settings"],
    application: ["list", "custom", "group", "name", "rule-settings"],
    dnsfilter: ["profile", "domain-filter", "urlfilter"]
};
// Other top-level trees are accepted generically
const OTHER_TOP_LEVEL = new Set(["system", "router", "vpn", "user", "log", "wanopt", "emailfilter", "dlp", "file-filter",
    "icap", "voip", "waf", "report", "authentication", "certificate", "switch-controller", "wireless-controller",
    "endpoint-control", "videofilter", "web-proxy", "sctp-filter", "ztna", "casb", "alertemail", "automation"]);

function seedState() {
    return {
        "system interface": {
            port1: { alias: '"WAN"', ip: "192.168.100.1 255.255.255.0", allowaccess: "ping https ssh" },
            port2: { alias: '"LAN"', ip: "10.1.1.1 255.255.255.0" },
            port3: { ip: "192.168.1.1 255.255.255.0" }
        },
        "firewall address": { all: { subnet: "0.0.0.0 0.0.0.0" } },
        "firewall addrgrp": {},
        "firewall policy": {},
        "webfilter profile": { default: {}, "monitor-all": {}, "wifi-default": {} },
        "firewall ssl-ssh-profile": {
            "certificate-inspection": {}, "deep-inspection": {}, "custom-deep-inspection": {}, "no-inspection": {}
        }
    };
}
const TABLES = new Set(Object.keys(seedState()));

function loadState() {
    try {
        return JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
    } catch {
        const s = seedState();
        saveState(s);
        return s;
    }
}
function saveState(s) { fs.writeFileSync(STATE_FILE, JSON.stringify(s, null, 2)); }
function resetMock() { fs.rmSync(STATE_FILE, { force: true }); }

function tokenize(s) {
    const tokens = [];
    const re = /"([^"]*)"|(\S+)/g;
    let m;
    while ((m = re.exec(s))) tokens.push(m[1] ?? m[2]);
    return tokens;
}

const IP = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
function prefixToMask(n) {
    const bits = n === 0 ? 0 : (0xffffffff << (32 - n)) >>> 0;
    return [24, 16, 8, 0].map(s => (bits >>> s) & 255).join(".");
}
// Accepts "10.1.1.0 255.255.255.0" or "10.1.1.0/24"; stores dotted form like FortiOS displays it
function normalizeSubnet(tokens) {
    if (tokens.length === 1 && tokens[0].includes("/")) {
        const [ip, pre] = tokens[0].split("/");
        const n = Number(pre);
        if (IP.test(ip) && Number.isInteger(n) && n >= 0 && n <= 32) return { value: `${ip} ${prefixToMask(n)}` };
        return { bad: tokens[0] };
    }
    if (tokens.length === 2 && IP.test(tokens[0]) && IP.test(tokens[1])) return { value: `${tokens[0]} ${tokens[1]}` };
    return { bad: tokens[0] ?? "" };
}

class MockFortiSession {
    constructor() {
        this.stack = [];
        this.prompt = "";
        this.basePrompt = "";
        this.state = null;
    }

    async connect() {
        this.state = loadState();
        this.basePrompt = this.prompt = this.makePrompt();
    }

    close() { this.stack = []; } // an SSH disconnect discards uncommitted edits, like the real thing

    makePrompt() {
        const top = this.stack[this.stack.length - 1];
        if (!top) return `${HOSTNAME} #`;
        const ctx = top.edit ?? top.path.split(" ").pop();
        return `${HOSTNAME} (${ctx}) #`;
    }

    async send(cmd) {
        const out = this.exec(String(cmd).trim());
        this.prompt = this.makePrompt();
        const response = out.join("\n").trim();
        return { response, error: ERROR_RE.test(response) };
    }

    async resetContext() {
        for (let i = 0; i < 6 && this.prompt !== this.basePrompt; i++) await this.send("abort");
    }

    fail(code, ...lines) { return [...lines, `Command fail. Return code ${code}`]; }
    unknown() { return this.fail(1, "Unknown action 0"); }
    parseErr(tok) { return this.fail(-61, `command parse error before '${tok}'`); }

    exec(line) {
        if (!line) return [];
        const verb = line.split(/\s+/)[0];
        const rest = line.slice(verb.length).trim();
        const top = this.stack[this.stack.length - 1];

        switch (verb) {
            case "config": return this.doConfig(rest, top);
            case "edit": return this.doEdit(rest, top);
            case "set":
            case "append": return this.doSet(verb, rest, top);
            case "unset": return this.doUnset(rest, top);
            case "next": return this.doNext(top);
            case "end": return this.doEnd(top);
            case "abort":
                if (!top) return this.unknown();
                this.stack = [];
                return [];
            case "show": return this.doShow(rest, top);
            case "execute": return /backup/.test(rest) ? ["Backed up current configuration to flash."] : [];
            case "exit": return [];
            default: return this.unknown();
        }
    }

    doConfig(rest, top) {
        const p = rest.replace(/\s+/g, " ").trim();
        if (!p) return this.unknown();

        if (!top) {
            const [first, ...others] = p.split(" ");
            if (KNOWN_PATHS[first]) {
                if (!KNOWN_PATHS[first].includes(others.join(" "))) return this.parseErr(others[0] ?? first);
            } else if (!OTHER_TOP_LEVEL.has(first)) {
                return this.parseErr(first);
            }
            this.state[p] ||= {};
            this.stack.push({ path: p, nested: false, edit: null, draft: null });
            return [];
        }
        // nested config (e.g. `config ftgd-wf`) only inside an entry
        if (top.edit === null && !top.draft) return this.unknown();
        this.stack.push({ path: p, nested: true, edit: null, draft: null });
        return [];
    }

    doEdit(rest, top) {
        if (!top) return this.unknown();
        const tokens = tokenize(rest);
        if (tokens.length !== 1) return this.parseErr(tokens[1] ?? "");
        let name = tokens[0];
        if (top.nested) { top.edit = name; return []; }
        if (top.edit !== null) return this.unknown();

        const table = this.state[top.path];
        if (top.path === "firewall policy" && name === "0") {
            name = String(Math.max(0, ...Object.keys(table).map(Number)) + 1);
            top.draft = {};
        } else {
            top.draft = table[name] ? { ...table[name] } : {};
        }
        top.edit = name;
        return [];
    }

    doSet(verb, rest, top) {
        if (!top) return this.unknown();
        const m = rest.match(/^(\S+)\s*(.*)$/);
        if (!m) return this.unknown();
        const [, field, valueStr] = m;
        if (top.nested) return []; // nested blocks are accepted without validation

        if (top.edit === null) {
            if (TABLES.has(top.path) || FIELDS[top.path]) return this.parseErr(verb);
            top.draft ??= {}; // singleton settings object (e.g. system global)
        }
        const tokens = tokenize(valueStr);
        if (tokens.length === 0) return this.fail(1, `command parse error before '${field}'`);

        const allowed = FIELDS[top.path];
        if (allowed && !allowed.includes(field)) return this.parseErr(field);

        const ref = REFS[top.path]?.[field];
        if (ref) {
            for (const v of tokens) {
                if (ref.builtin?.includes(v)) continue;
                if (!ref.tables.some(t => this.state[t]?.[v])) {
                    return this.fail(-3, "entry not found in datasource", `value parse error before '${v}'`);
                }
            }
        }

        let stored;
        if (top.path === "firewall address" && field === "subnet") {
            const s = normalizeSubnet(tokens);
            if (s.bad !== undefined) return this.fail(-651, `value parse error before '${s.bad}'`);
            stored = s.value;
        } else if (ref) {
            stored = tokens.map(t => `"${t}"`).join(" ");
        } else {
            stored = valueStr.trim();
        }
        top.draft[field] = verb === "append" && top.draft[field] ? `${top.draft[field]} ${stored}` : stored;
        return [];
    }

    doUnset(rest, top) {
        if (!top) return this.unknown();
        if (top.draft && !top.nested) delete top.draft[rest.split(/\s+/)[0]];
        return [];
    }

    commit(top) {
        const missing = (REQUIRED[top.path] || []).filter(f => !top.draft[f]);
        if (missing.length) return this.fail(1, ...missing.map(f => `Attribute '${f}' MUST be set.`));
        this.state[top.path][top.edit] = top.draft;
        saveState(this.state);
        return [];
    }

    doNext(top) {
        if (!top || top.edit === null) return this.unknown();
        if (top.nested) { top.edit = null; return []; }
        const errs = this.commit(top);
        if (errs.length) return errs; // like FortiOS: stays in the entry on failure
        top.edit = null;
        top.draft = null;
        return [];
    }

    doEnd(top) {
        if (!top) return this.unknown();
        if (!top.nested && top.edit !== null) {
            const errs = this.commit(top); // `end` saves a pending entry
            if (errs.length) return errs;
        }
        this.stack.pop();
        return [];
    }

    doShow(rest, top) {
        let p = rest.split(/\s+/).filter(t => t && t !== "full-configuration").join(" ");
        if (!p && top && !top.nested) p = top.path;
        const table = this.state[p];
        if (!table) return [];
        const lines = [`config ${p}`];
        for (const [name, fields] of Object.entries(table)) {
            lines.push(`    edit ${/^\d+$/.test(name) ? name : `"${name}"`}`);
            for (const [k, v] of Object.entries(fields)) lines.push(`        set ${k} ${v}`);
            lines.push("    next");
        }
        lines.push("end");
        return lines;
    }
}

module.exports = { MockFortiSession, resetMock };