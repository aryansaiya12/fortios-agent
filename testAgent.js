require("dotenv").config();

const readline = require("readline");
const { ChatOpenAI } = require("@langchain/openai");
const { ChatAnthropic } = require("@langchain/anthropic");
const { ChatGoogleGenerativeAI } = require("@langchain/google-genai");
const { HumanMessage, SystemMessage, ToolMessage } = require("@langchain/core/messages");
const { initializeRAGTool } = require("./ragDatabase");
const { exportTextPlan, normalizeCommands } = require("./offlineTools");
const { validateConfig } = require("./validator");
const { FortiSession, applyCommands, fetchObjects, SYNC_PATHS } = require("./fortigate");
const {
    loadMemory, saveMemory, replaceObjects, knownObjects, buildEnvironmentBlock, recordApplied
} = require("./memory");

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const HELP = `
Type a task prompt and press Enter (paste it as ONE line).
Commands:  sync          pull addresses/groups/policies/interfaces from the FortiGate into memory
           memory        show what is stored in environment.json
           note <text>   add a free-form fact to memory (e.g. note Corporate LAN is 10.1.1.0/24)
           help | exit`;

// ---------- Input ----------
let rl;
let rlClosed = false;
function ask(question) {
    if (!rl) {
        rl = readline.createInterface({ input: process.stdin, output: process.stdout });
        rl.on("close", () => { rlClosed = true; });
        rl.on("SIGINT", () => { console.log("\nExiting."); process.exit(0); });
    }
    if (rlClosed) return Promise.resolve("exit");
    return new Promise((resolve) => rl.question(question, resolve));
}

function parseArgs(argv) {
    const args = { dryRun: false, yes: false, step: false, sync: false };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === "--prompt") args.prompt = argv[++i];
        else if (a === "--dry-run") args.dryRun = true;
        else if (a === "--yes") args.yes = true;
        else if (a === "--step") args.step = true;
        else if (a === "--sync") args.sync = true;
    }
    return args;
}

// ---------- Device ----------
function deviceConfig() {
    const { FGT_HOST, FGT_PORT, FGT_USER, FGT_PASSWORD } = process.env;
    if (!FGT_HOST) return null;
    return { host: FGT_HOST, port: Number(FGT_PORT) || 22, username: FGT_USER || "admin", password: FGT_PASSWORD || "" };
}

async function withSession(fn) {
    const cfg = deviceConfig();
    if (!cfg) throw new Error("FGT_HOST is not set in .env");
    const session = new FortiSession(cfg);
    await session.connect();
    try {
        return await fn(session);
    } finally {
        session.close();
    }
}

async function syncCommand() {
    const mem = loadMemory();
    const extracted = await withSession((session) => fetchObjects(session));
    replaceObjects(mem, SYNC_PATHS, extracted);
    saveMemory(mem);
    console.log("Synced from device:");
    for (const p of SYNC_PATHS) console.log(`  ${p}: ${Object.keys(mem.objects[p]).length}`);
}

function showMemory() {
    console.log(buildEnvironmentBlock(loadMemory(), 100000) || "(memory is empty)");
}

function addNote(text) {
    if (!text) return console.log("Usage: note <text>");
    const mem = loadMemory();
    mem.notes.push(text);
    saveMemory(mem);
    console.log("Note saved.");
}

// Returns { outcome } when finished, or { retry: true, feedback } when the device rejected a command
async function deployPlan(lines, label, args) {
    console.log("\nValidated plan:\n" + lines.join("\n") + "\n");
    if (args.dryRun) { console.log("[dry-run] Not sending to device."); return { outcome: "dry-run" }; }

    const cfg = deviceConfig();
    if (!cfg) { console.warn("FGT_HOST not set in .env; plan was only saved to ./output."); return { outcome: "not-sent" }; }

    if (!args.yes) {
        const a = (await ask(`Apply ${lines.length} commands to ${cfg.host}? (y/N) `)).trim().toLowerCase();
        if (a !== "y") { console.log("Not applied."); return { outcome: "not-applied" }; }
    }

    // Enter sends the command; anything else (including a closed terminal) stops
    const stepPrompt = async (i, total, cmd) => {
        const a = (await ask(`  Next [${i + 1}/${total}]: ${cmd}   (Enter = send, anything else = stop) `)).trim();
        return a === "";
    };

    const result = await withSession(async (session) => {
        try {
            const stamp = new Date().toISOString().replace(/[:.]/g, "-");
            const b = await session.send(`execute backup config flash "agent-${stamp}"`, 30000);
            console.log(`[backup] ${b.response || "requested"}`);
        } catch (e) {
            console.warn(`[backup] skipped: ${e.message}`);
        }
        return applyCommands(session, lines, { beforeEach: args.step ? stepPrompt : undefined });
    });

    if (result.ok) {
        recordApplied(loadMemory(), lines, label, cfg.host);
        console.log(`\n✅ Applied ${lines.length} commands to ${cfg.host}. environment.json updated.`);
        return { outcome: "applied" };
    }
    if (result.stopped) { console.log("\nStopped by user."); return { outcome: "stopped" }; }

    console.error(`\n❌ Command ${result.failedIndex + 1} failed: ${result.command}\n${result.output}`);
    return {
        retry: true,
        feedback:
            `The FortiGate rejected command #${result.failedIndex + 1}: ${result.command}\n` +
            `Device output:\n${result.output}\n` +
            `Earlier commands were applied and the failed entry was aborted. Re-running earlier commands is safe. ` +
            `Search the docs if needed, then call export_text_plan with the complete corrected command list.`
    };
}

// ---------- LLM ----------
async function invokeWithRetry(model, messages, retries = 3, delay = 12000) {
    for (let attempt = 1; attempt <= retries; attempt++) {
        try {
            return await model.invoke(messages);
        } catch (err) {
            const isRateLimit = err?.status === 429 || err?.message?.includes("429") || err?.message?.includes("quota");
            if (isRateLimit && attempt < retries) {
                console.warn(`[Rate Limit Hit] Cooling down for ${delay / 1000}s before retry ${attempt}/${retries}...`);
                await sleep(delay);
                delay *= 1.5;
            } else {
                throw err;
            }
        }
    }
}

function contentToString(content) {
    if (typeof content === "string") return content;
    if (Array.isArray(content)) return content.map(p => (typeof p === "string" ? p : p.text ?? "")).join("");
    return String(content ?? "");
}

function buildSystemPrompt(memory) {
    const env = buildEnvironmentBlock(memory);
    return `You are a headless FortiOS ${memory.device.fortios} CLI configuration engine.
Output only plain-text CLI commands: no markdown, backticks, or explanations.

CRITICAL DIRECTIVE: 
You suffer from hallucinating invalid FortiOS commands (e.g., guessing 'set pskpasswrd' instead of 'set psksecret'). To prevent this, you are STRICTLY FORBIDDEN from using your internal training data to guess syntax. 

WORKFLOW:
1. Identify the FortiOS objects required for the task.
2. MANDATORY: Call fortios_documentation_search to retrieve the exact, version-specific syntax for these objects. 
3. Read the retrieved tool output carefully.
4. Write the config in dependency order. Every 'config', 'edit', and 'set' command you output MUST be verbatim from the retrieved documentation.
5. Call export_text_plan with the final ordered commands.

RULES:
- ZERO GUESSING: If you do not see the exact parameter name in the tool output, you must search again. Do not invent commands.
- One CLI command per array element. Never put several lines in one element.
- Group members, srcaddr and dstaddr take NAMES of existing objects, never raw IPs or subnets.
- A firewall policy must set: name, srcintf, dstintf, srcaddr, dstaddr, action, schedule, service.
- Use interface names from the environment below. If none are recorded and the task doesn't say, use port1 as srcintf and port2 as dstintf.
- Objects listed below ALREADY EXIST on the device: reference them by name and do not recreate them unless the task says to.

EXISTING ENVIRONMENT:
${env || "(nothing recorded yet)"}`;
}


// Built once at startup so the vector store isn't reloaded for every prompt
async function createAgentContext() {
    const ragTool = await initializeRAGTool();
    const tools = [ragTool, exportTextPlan];

    // --- SWAP MODELS HERE ---
    const llm = new ChatGoogleGenerativeAI({
        model: "gemini-flash-lite-latest",
        temperature: 0,
        apiKey: process.env.GOOGLE_API_KEY
    });
    // const llm = new ChatOpenAI({ model: "gpt-4o", temperature: 0 });
    // const llm = new ChatAnthropic({ model: "claude-3-5-sonnet-20241022", temperature: 0 });
    // ------------------------

    return { tools, modelWithTools: llm.bindTools(tools) };
}

async function runTask(agent, prompt, args) {
    const { tools, modelWithTools } = agent;
    const memory = loadMemory(); // re-read each task so earlier applied objects are known
    const label = prompt.slice(0, 60);
    const messages = [new SystemMessage(buildSystemPrompt(memory)), new HumanMessage(prompt)];

    const stats = { modelCalls: 0, exportRejections: 0, validatorRejections: 0, deviceRejections: 0 };
    const finish = (outcome) => console.log(
        `\n[Stats] outcome=${outcome} | model calls=${stats.modelCalls} | export rejections=${stats.exportRejections}` +
        ` | text-validator rejections=${stats.validatorRejections} | device rejections=${stats.deviceRejections}`
    );

    console.log(`\n▶ ${prompt}\n`);

    let fixesLeft = 3;
    let deviceRetries = 2;
    const maxIterations = 20;

    for (let i = 0; i < maxIterations; i++) {
        if (i > 0) await sleep(2500);

        const response = await invokeWithRetry(modelWithTools, messages);
        stats.modelCalls++;
        messages.push(response);

        let plan = null;

        if (!response.tool_calls || response.tool_calls.length === 0) {
            // Fallback: model replied with text instead of calling export_text_plan
            const clean = contentToString(response.content)
                .replace(/^```[a-z]*\n?/gm, "")
                .replace(/```$/gm, "")
                .trim();
            const errors = validateConfig(clean, knownObjects(memory));
            if (errors.length) {
                if (fixesLeft-- > 0) {
                    stats.validatorRejections++;
                    console.warn("[Validator] Rejected:\n" + errors.join("\n"));
                    messages.push(new HumanMessage(
                        `Your config failed validation:\n${errors.join("\n")}\n` +
                        `Search the docs if needed, then call export_text_plan with the corrected complete command list.`
                    ));
                    continue;
                }
                console.warn("[Validator] Unresolved errors, nothing was sent to the device:\n" + errors.join("\n"));
                return finish("validation-failed");
            }
            plan = normalizeCommands(clean.split("\n"));
        } else {
            for (const toolCall of response.tool_calls) {
    const matchedTool = tools.find((t) => t.name === toolCall.name);
    let toolOutput = "";
    if (matchedTool) {
        try {
            toolOutput = await matchedTool.invoke(toolCall.args);
        } catch (err) {
            toolOutput = `Error: ${err.message}`;
        }
    } else {
        toolOutput = `Error: Tool '${toolCall.name}' not found.`;
    }
    
    // 1. Declare outputStr first
    const outputStr = typeof toolOutput === "string" ? toolOutput : JSON.stringify(toolOutput);

    // 2. Now check for the error
    if (toolCall.name === "fortios_documentation_search" && outputStr.startsWith("Error:")) {
        throw new Error("RAG retrieval failed: " + outputStr.slice(0, 300));
    }

    if (toolCall.name !== "export_text_plan") console.log("[tool result]", outputStr.slice(0, 200));

    if (toolCall.name === "export_text_plan") {
        if (outputStr.startsWith("SUCCESS")) plan = normalizeCommands(toolCall.args.commands);
        else if (outputStr.startsWith("REJECTED")) stats.exportRejections++;
    }
    messages.push(new ToolMessage({ tool_call_id: toolCall.id, content: outputStr }));
}

        }

        if (plan && plan.length) {
            const result = await deployPlan(plan, label, args);
            if (!result.retry) return finish(result.outcome);
            stats.deviceRejections++;
            if (deviceRetries-- <= 0) { console.warn("Device retries exhausted."); return finish("device-retries-exhausted"); }
            messages.push(new HumanMessage(result.feedback));
        }
    }
    console.warn(`[Agent] Hit ${maxIterations} iterations without finishing.`);
    finish("max-iterations");
}

// ---------- Interactive loop ----------
async function interactiveLoop(agent, args) {
    console.log(HELP);
    while (true) {
        const input = (await ask("\nPrompt> ")).trim();
        if (!input) continue;
        const lower = input.toLowerCase();

        if (lower === "exit" || lower === "quit") break;
        if (lower === "help") { console.log(HELP); continue; }

        try {
            if (lower === "sync") await syncCommand();
            else if (lower === "memory") showMemory();
            else if (lower.startsWith("note ")) addNote(input.slice(5).trim());
            else await runTask(agent, input, args);
        } catch (err) {
            console.error("Error:", err.message); // a failed task must not kill the session
        }
    }
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    try {
        loadMemory(); // fail fast on a broken environment.json
        if (args.sync) await syncCommand();

        const agent = await createAgentContext();

        if (args.prompt) {
            await runTask(agent, args.prompt, args); // one-shot mode
        } else {
            await interactiveLoop(agent, args);
        }
    } finally {
        rl?.close();
    }
}

main().catch((err) => {
    console.error("Fatal:", err.message);
    process.exit(1);
});