const fs = require("fs");
const path = require("path");
const { DynamicStructuredTool } = require("@langchain/core/tools");
const { z } = require("zod");
const { validateConfig } = require("./validator");
const { loadMemory, knownObjects } = require("./memory");

const OUTPUT_DIR = path.join(__dirname, "output");

// Models sometimes put several lines in one array element or leave markdown fences in
function normalizeCommands(commands) {
    return commands
        .flatMap(c => String(c).split(/\r?\n/))
        .map(l => l.trim())
        .filter(l => l && !l.startsWith("```"));
}

// Cosmetic: indent by config/edit depth so the file is readable
function indent(lines) {
    let depth = 0;
    return lines.map(line => {
        if (line === "next" || line === "end") depth = Math.max(0, depth - 1);
        const out = "    ".repeat(depth) + line;
        if (/^config\s/.test(line) || /^edit\s/.test(line)) depth++;
        return out;
    });
}

const exportTextPlan = new DynamicStructuredTool({
    name: "export_text_plan",
    description:
        "Validates and exports the FINAL ordered FortiOS CLI commands to a script file. " +
        "Returns SUCCESS with the file path, or REJECTED with a list of errors. " +
        "If REJECTED, fix every listed error and call this tool again with the full corrected list.",
    schema: z.object({
        task_name: z.string().describe("File name identifier without spaces"),
        commands: z.array(z.string()).describe("Array of raw FortiOS CLI commands in dependency order, one command per element")
    }),
    func: async ({ task_name, commands }) => {
        const lines = normalizeCommands(commands);
        if (lines.length === 0) {
            return "REJECTED: commands array is empty. Nothing was written.";
        }

        // Objects already on the device (from environment.json) count as defined
        let known = {};
        try { known = knownObjects(loadMemory()); } catch { /* a bad memory file is reported at startup */ }

        const errors = validateConfig(lines.join("\n"), known);
        if (errors.length > 0) {
            console.warn(`[export_text_plan] Rejected with ${errors.length} error(s):\n${errors.join("\n")}`);
            return (
                "REJECTED: nothing was written. Fix every error below, then call export_text_plan " +
                "again with the complete corrected command list:\n" + errors.join("\n")
            );
        }

        fs.mkdirSync(OUTPUT_DIR, { recursive: true });
        const safeName = String(task_name).replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 60) || "fortios_plan";
        const filePath = path.join(OUTPUT_DIR, `${safeName}_commands.conf`);
        fs.writeFileSync(filePath, indent(lines).join("\n") + "\n", "utf8");

        return `SUCCESS: Commands written to ${filePath}`;
    }
});

module.exports = { exportTextPlan, normalizeCommands };