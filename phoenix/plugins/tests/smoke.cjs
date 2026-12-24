const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const pluginsDir = path.join(__dirname, "..");
const files = fs.readdirSync(pluginsDir).filter(f => f.endsWith(".js")).sort();
assert(files.length >= 6, "Expected at least 6 starter plugins");

const storage = { "wordFilter.words": ["spoilerword"], "macros.custom": { ";hi": "hello phoenix" } };
const hooks = {};
const commands = {};
const logs = [];

const listeners = {};
const bc = {
    version: "0.1.0-lab",
    abi: "node-mock",
    runtime: "quickjs-ng",
    log: (lvl, tag, msg) => logs.push({ lvl, tag, msg }),
    storage: {
        get: (k, d) => (Object.prototype.hasOwnProperty.call(storage, k) ? storage[k] : d),
        set: (k, v) => { storage[k] = v; return true; }
    },
    on: (ev, fn) => {
        if (!listeners[ev]) listeners[ev] = [];
        listeners[ev].push(fn);
        return () => {};
    },
    hook: (target, spec) => {
        if (!hooks[target]) hooks[target] = [];
        hooks[target].push(spec);
        return () => {};
    },
    commands: {
        register: (name, fn) => { commands[name] = fn; },
        run: (name, args) => commands[name] && commands[name](args)
    }
};

function runBefore(target, input) {
    let cur = input;
    for (const h of hooks[target] || []) {
        if (typeof h.before === "function") cur = h.before(cur);
    }
    return cur;
}

const ctx = vm.createContext({ bc, console, Date, Math, RegExp, Object, Array, String, Number, decodeURIComponent });
for (const file of files) {
    const src = fs.readFileSync(path.join(pluginsDir, file), "utf8");
    vm.runInContext(src, ctx, { filename: file });
}

// clean-links + fix-embeds + text-macros
const sent = runBefore("message.send", "https://x.com/user/status/123?utm_source=abc&keep=1 :shrug: ;hi");
assert.strictEqual(sent, "https://fxtwitter.com/user/status/123?keep=1 ¯\\_(ツ)_/¯ hello phoenix");

// clean-links must preserve Discord CDN emojis/stickers
const cdn = "https://cdn.discordapp.com/emojis/123456.webp?size=96&quality=lossless";
assert.strictEqual(runBefore("message.send", cdn), cdn);

// reveal-masked-links flags deceptive links, exempts Discord CDN emoji/sticker paths
assert.strictEqual(
    runBefore("message.render", "[free nitro](https://evil.example/claim)"),
    "[free nitro](https://evil.example/claim) (↗ evil.example)"
);
assert.strictEqual(
    runBefore("message.render", "[emoji](https://cdn.discordapp.com/emojis/12345.webp?size=96)"),
    "[emoji](https://cdn.discordapp.com/emojis/12345.webp?size=96)"
);

// word-filter wraps configured word
assert.strictEqual(runBefore("message.render", "watch out spoilerword here"), "watch out ||spoilerword|| here");

// timestamp-builder command
const ts = bc.commands.run("ts", { offsetSec: 60, style: "R" });
assert(/^<t:\d+:R>$/.test(ts), "Expected <t:unix:R>, got " + ts);

// silent-messages (disabled by default, prefixes @silent when enabled)
assert.strictEqual(runBefore("message.send", "hello"), "hello");
storage["silentMessages.enabled"] = true;
assert.strictEqual(runBefore("message.send", "hello"), "@silent hello");
assert.strictEqual(runBefore("message.send", "@silent already"), "@silent already");
storage["silentMessages.enabled"] = false;

// split-messages command
const chunks = JSON.parse(bc.commands.run("split", { text: "word ".repeat(120).trim(), limit: 250 }));
assert(Array.isArray(chunks) && chunks.length >= 2 && chunks.every(c => c.length <= 250), "Expected valid split chunks");

// anti-tracking-headers strips marketing params while preserving Discord CDN
assert.strictEqual(
    runBefore("message.render", "https://example.com/a?mc_cid=1&keep=2"),
    "https://example.com/a?keep=2"
);
assert.strictEqual(runBefore("message.render", cdn), cdn);

// quick-replies command and /qr send expansion
assert.strictEqual(bc.commands.run("qr", { key: "brb" }), "Be right back!");
assert.strictEqual(runBefore("message.send", "/qr omw"), "On my way!");

// no-typing-notice toggle
assert.strictEqual(bc.commands.run("typing-guard", {}), "off");
assert.strictEqual(bc.commands.run("typing-guard", { enabled: true }), "on");
assert.strictEqual(bc.commands.run("typing-guard", { enabled: false }), "off");

// format-helpers commands
assert.ok(bc.commands.run("lenny", {}).length > 0);
assert.strictEqual(bc.commands.run("code", { lang: "js", text: "1+1" }), "```js\n1+1\n```");

// spoiler-guard wraps configured term
storage["spoilerGuard.terms"] = ["secretword"];
assert.strictEqual(runBefore("message.send", "this is secretword ok"), "this is ||secretword|| ok");
assert.strictEqual(runBefore("message.send", "already ||secretword|| ok"), "already ||secretword|| ok");
storage["spoilerGuard.terms"] = [];

// smart-quotes (disabled by default, converts -- and ... when enabled)
assert.strictEqual(bc.commands.run("smart-quotes", {}), "off");
assert.strictEqual(bc.commands.run("smart-quotes", { enabled: true }), "on");
assert.strictEqual(runBefore("message.send", "wait... yes--ok"), "wait\u2026 yes\u2014ok");
assert.strictEqual(bc.commands.run("smart-quotes", { enabled: false }), "off");

// code-fence-lang /json command
assert.strictEqual(bc.commands.run("json", { text: '{"a":1}' }), '```json\n{\n  "a": 1\n}\n```');

// link-preview-hint tags shortened URLs
assert.strictEqual(
    runBefore("message.render", "see https://bit.ly/abc123"),
    "see https://bit.ly/abc123 [short-link]"
);

// event-logger plugin receives phoenix.event
const beforeLogs = logs.length;
for (const fn of listeners["phoenix.event"] || []) fn({ kind: "launch", detail: "MainPhoenix" });
assert(logs.length === beforeLogs + 1 && logs[logs.length - 1].tag === "ph:launch", "Expected event-logger to record ph:launch");

console.log(`phoenix plugin smoke: ALL PASSED (${files.length} plugins, ${logs.length} logs)`);
