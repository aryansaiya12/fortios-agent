const fs = require("fs");
const path = require("path");

const MEMORY_FILE = path.join(__dirname, "environment.json");

function emptyMemory() {
    return { device: { fortios: "7.4" }, objects: {}, notes: [], history: [] };
}

function loadMemory() {
    if (!fs.existsSync(MEMORY_FILE)) return emptyMemory();
    try {
        return { ...emptyMemory(), ...JSON.parse(fs.readFileSync(MEMORY_FILE, "utf8")) };
    } catch (err) {
        // Never fall back to empty: the next save would overwrite your hand-edited file
        throw new Error(`environment.json is not valid JSON (${err.message}). Fix or delete it.`);
    }
}

function saveMemory(mem) {
    fs.writeFileSync(MEMORY_FILE, JSON.stringify(mem, null, 2) + "\n", "utf8");
}

// Parses FortiOS config text (our commands, or `show` output) into { "config path": { name: { field: value } } }
function extractObjects(text) {
    const out = {};
    const stack = [];
    for (const raw of text.split("\n")) {
        const line = raw.trim();
        if (!line) continue;
        let m;
        if ((m = line.match(/^config\s+(.+)$/))) {
            stack.push({ path: m[1].trim(), edit: null });
        } else if (line === "end") {
            stack.pop();
        } else if (line === "next") {
            if (stack.length) stack[stack.length - 1].edit = null;
        } else if ((m = line.match(/^edit\s+(?:"([^"]+)"|(\S+))$/))) {
            const top = stack[stack.length - 1];
            if (!top) continue;
            top.edit = m[1] ?? m[2];
            if (stack.length === 1) ((out[top.path] ||= {})[top.edit] ||= {});
        } else if ((m = line.match(/^(set|append)\s+(\S+)\s+(.+)$/))) {
            if (stack.length === 1 && stack[0].edit !== null) {
                const obj = out[stack[0].path][stack[0].edit];
                const [, verb, field, value] = m;
                obj[field] = verb === "append" && obj[field] ? `${obj[field]} ${value}` : value;
            }
        }
    }
    // Policies are identified by name when they have one (numeric IDs aren't stable)
    if (out["firewall policy"]) {
        const rekeyed = {};
        for (const [id, f] of Object.entries(out["firewall policy"])) {
            rekeyed[f.name ? f.name.replace(/^"|"$/g, "") : id] = f;
        }
        out["firewall policy"] = rekeyed;
    }
    return out;
}

function mergeObjects(mem, extracted) {
    for (const [p, objs] of Object.entries(extracted)) {
        mem.objects[p] ||= {};
        for (const [name, fields] of Object.entries(objs)) {
            mem.objects[p][name] = { ...(mem.objects[p][name] || {}), ...fields };
        }
    }
}

// Device is the source of truth for these paths
function replaceObjects(mem, paths, extracted) {
    for (const p of paths) mem.objects[p] = extracted[p] || {};
}

function knownObjects(mem) {
    return Object.fromEntries(Object.entries(mem.objects).map(([p, o]) => [p, Object.keys(o)]));
}

function summarize(fields) {
    const keep = ["subnet", "member", "ip", "alias", "srcintf", "dstintf", "srcaddr", "dstaddr",
        "action", "service", "webfilter-profile", "ssl-ssh-profile"];
    return keep.filter(k => fields[k]).map(k => `${k}=${String(fields[k]).slice(0, 80)}`).join(" ");
}

function buildEnvironmentBlock(mem, maxChars = 6000) {
    const lines = [];
    for (const [p, objs] of Object.entries(mem.objects)) {
        const names = Object.keys(objs);
        if (!names.length) continue;
        lines.push(`config ${p}:`);
        for (const n of names) lines.push(`  - ${n} ${summarize(objs[n])}`.trimEnd());
    }
    if (mem.notes.length) lines.push("Notes:", ...mem.notes.map(n => `  - ${n}`));
    const text = lines.join("\n");
    return text.length > maxChars ? text.slice(0, maxChars) + "\n  ...(truncated)" : text;
}

function recordApplied(mem, lines, label, host) {
    mergeObjects(mem, extractObjects(lines.join("\n")));
    mem.history.push({ time: new Date().toISOString(), task: label, host, commands: lines.length });
    mem.history = mem.history.slice(-20);
    saveMemory(mem);
}

module.exports = {
    loadMemory, saveMemory, extractObjects, replaceObjects, knownObjects,
    buildEnvironmentBlock, recordApplied
};