const IP_RE = /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/;

const ADDR = ["firewall address", "firewall addrgrp"];
const REFS = {
    "firewall addrgrp": { member: ADDR },
    "firewall policy": {
        srcaddr: ADDR,
        dstaddr: ADDR,
        "ssl-ssh-profile": ["firewall ssl-ssh-profile"],
        "webfilter-profile": ["webfilter profile"]
    }
};

// Built-ins that exist on a fresh FortiGate; extend as needed
const BUILTIN = {
    srcaddr: ["all", "none"],
    dstaddr: ["all", "none"],
    "ssl-ssh-profile": ["certificate-inspection", "deep-inspection", "custom-deep-inspection", "no-inspection"],
    "webfilter-profile": ["default", "monitor-all", "wifi-default", "sniffer-profile"]
};

// `known` = objects already on the device, e.g. { "firewall address": ["HQ_LAN"] }
function validateConfig(text, known = {}) {
    const defined = {};
    const add = (t, n) => (defined[t] ||= new Set()).add(n);
    for (const [t, names] of Object.entries(known)) names.forEach(n => add(t, n));

    const errors = [];
    const stack = [];

    text.split("\n").forEach((raw, i) => {
        const line = raw.trim();
        if (!line) return;
        const ln = i + 1;
        let m;

        if ((m = line.match(/^config\s+(.+)$/))) {
            stack.push({ path: m[1].trim(), edit: null });
        } else if (line === "end") {
            if (!stack.length) errors.push(`Line ${ln}: 'end' without a matching 'config'`);
            stack.pop();
        } else if (line === "next") {
            if (stack.length) stack[stack.length - 1].edit = null;
        } else if ((m = line.match(/^edit\s+(?:"([^"]+)"|(\S+))$/))) {
            const top = stack.at(-1);
            if (!top) return errors.push(`Line ${ln}: 'edit' outside a config block`);
            top.edit = m[1] ?? m[2];
            add(top.path, top.edit);
        } else if ((m = line.match(/^(?:set|append)\s+(\S+)\s+(.+)$/))) {
            const top = stack.at(-1);
            if (!top) return errors.push(`Line ${ln}: '${line}' is outside a config block`);
            const field = m[1];
            const targets = REFS[top.path]?.[field];
            if (!targets) return;

            const values = [...m[2].matchAll(/"([^"]*)"|(\S+)/g)].map(x => x[1] ?? x[2]);
            for (const v of values) {
                if (BUILTIN[field]?.includes(v)) continue;
                if (IP_RE.test(v)) {
                    errors.push(`Line ${ln}: '${field}' contains raw IP '${v}'. It requires the NAME of an existing address object.`);
                } else if (!targets.some(t => defined[t]?.has(v))) {
                    errors.push(`Line ${ln}: '${field}' references '${v}', which is not defined earlier in [${targets.join(" | ")}]. Define it first.`);
                }
            }
        }
    });

    if (stack.length) errors.push(`Unclosed config block(s): ${stack.map(s => s.path).join(", ")}`);
    return errors;
}

module.exports = { validateConfig };