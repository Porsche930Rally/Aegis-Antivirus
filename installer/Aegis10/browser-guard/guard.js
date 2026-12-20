const feed = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
const alarm = "refresh-feed";
const refreshInterval = 12 * 60;
const expiration = 48 * 60 * 60 * 1000;
let pending;

function makeRules(body) {
    const urls = new Set();
    for (const line of body.split(/\r?\n/)) {
        const raw = line.trim();
        if (!/^https?:\/\//i.test(raw) || raw.length > 1500 || /[\x00-\x20*^|]/.test(raw)) {
            continue;
        }
        try {
            const link = new URL(raw);
            if (link.username || link.password) continue;
            link.hash = "";
            urls.add(link.href);
        } catch {
            // Ignore invalid URLs.
        }
        if (urls.size >= 10000) break;
    }
    return Array.from(urls, (url, index) => ({
        id: index + 1,
        priority: 1,
        action: {type: "block"},
        condition: {
            urlFilter: "|" + url + "|",
            isUrlFilterCaseSensitive: true,
            resourceTypes: ["main_frame", "sub_frame"]
        }
    }));
}

async function fetchRules() {
    const response = await fetch(feed, {
        cache: "no-store", redirect: "error", signal: AbortSignal.timeout(20000)
    });
    if (!response.ok) throw new Error("Feed returned HTTP " + response.status);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let body = "";
    let bytes = 0;
    try {
        while (true) {
            const {done, value} = await reader.read();
            if (done) break;
            bytes += value.length;
            if (bytes > 2_000_000) throw new Error("Feed exceeds the size limit");
            body += decoder.decode(value, {stream: true});
        }
        body += decoder.decode();
    } finally {
        await reader.cancel().catch(() => {});
    }
    const rules = makeRules(body);
    if (!rules.length) throw new Error("Feed contains no valid rules");
    return rules;
}

async function replaceRules(rules) {
    const old = await chrome.declarativeNetRequest.getDynamicRules();
    await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: old.map(rule => rule.id), addRules: rules
    });
}

async function refresh() {
    const {enabled, updated = 0} = await chrome.storage.local.get(["enabled", "updated"]);
    if (!enabled) return;
    try {
        const rules = await fetchRules();
        await replaceRules(rules);
        await chrome.storage.local.set({updated: Date.now(), error: ""});
        await chrome.action.setBadgeText({text: ""});
    } catch (error) {
        if (Date.now() - updated > expiration) await replaceRules([]);
        await chrome.storage.local.set({error: error.message});
        await chrome.action.setBadgeText({text: "!"});
    }
}

async function ensureAlarm() {
    if (!(await chrome.alarms.get(alarm))) {
        await chrome.alarms.create(alarm, {periodInMinutes: refreshInterval});
    }
}

function refreshOnce() {
    if (!pending) pending = refresh().finally(() => { pending = undefined; });
    return pending;
}

async function restart() {
    const {enabled, updated = 0} = await chrome.storage.local.get(["enabled", "updated"]);
    if (!enabled) return;
    await ensureAlarm();
    if (Date.now() - updated >= refreshInterval * 60000) await refreshOnce();
}

chrome.runtime.onStartup.addListener(() => { restart().catch(console.error); });
chrome.runtime.onInstalled.addListener(() => { restart().catch(console.error); });
chrome.alarms.onAlarm.addListener(event => {
    if (event.name === alarm) refreshOnce().catch(console.error);
});
chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (message !== "enable" || sender.id !== chrome.runtime.id) return;
    (async () => {
        const {enabled} = await chrome.storage.local.get("enabled");
        if (enabled) return;
        await chrome.storage.local.set({enabled: true});
        await ensureAlarm();
        await refreshOnce();
    })().then(() => reply({ok: true}), error => reply({ok: false, error: error.message}));
    return true;
});

async function holdDownload(item) {
    const {holdDownloads} = await chrome.storage.local.get("holdDownloads");
    if (!holdDownloads || item.paused) return;
    let message;
    try {
        await chrome.downloads.pause(item.id);
        message = "Download paused. Open Downloads (Ctrl+J) to resume or cancel it.";
    } catch {
        message = "A download could not be paused. Check Downloads (Ctrl+J).";
    }
    await chrome.storage.local.set({lastDownloadHold: message});
}

chrome.downloads.onCreated.addListener(item => {
    holdDownload(item).catch(console.error);
});
