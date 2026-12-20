const statusText = document.getElementById("status");
const enable = document.getElementById("enable");
async function display() {
    const {enabled, updated, error} = await chrome.storage.local.get(["enabled", "updated", "error"]);
    const rules = await chrome.declarativeNetRequest.getDynamicRules();
    enable.hidden = Boolean(enabled);
    if (!enabled) {
        statusText.textContent = "Off. Enabling downloads the community list.";
    } else if (error) {
        statusText.textContent = rules.length + " rules loaded. Update failed: " + error;
    } else if (updated) {
        statusText.textContent = rules.length + " phishing URLs blocked. Updated " +
            new Date(updated).toLocaleString() + ".";
    } else {
        statusText.textContent = "Waiting for the first feed download.";
    }
}

enable.addEventListener("click", async () => {
    enable.disabled = true;
    statusText.textContent = "Downloading rules…";
    try {
        const result = await chrome.runtime.sendMessage("enable");
        if (!result.ok) throw new Error(result.error);
        await display();
    } catch (error) {
        statusText.textContent = error.message;
    } finally {
        enable.disabled = false;
    }
});
display().catch(error => { statusText.textContent = error.message; });

const holdToggle = document.getElementById("hold-downloads");
const holdStatus = document.getElementById("download-status");

async function showHold() {
    const {holdDownloads, lastDownloadHold} = await chrome.storage.local.get(
        ["holdDownloads", "lastDownloadHold"]);
    holdToggle.checked = Boolean(holdDownloads);
    holdStatus.textContent = holdDownloads
        ? (lastDownloadHold || "Hold is on. Review paused items in Downloads (Ctrl+J).")
        : "Hold is off. Resume any paused items in Downloads (Ctrl+J).";
}

holdToggle.addEventListener("change", async () => {
    holdToggle.disabled = true;
    const requested = holdToggle.checked;
    try {
        await chrome.storage.local.set({holdDownloads: requested, lastDownloadHold: ""});
        await showHold();
    } catch (error) {
        holdToggle.checked = !requested;
        holdStatus.textContent = "Could not save download hold: " + error.message;
    } finally {
        holdToggle.disabled = false;
    }
});

chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && ("holdDownloads" in changes || "lastDownloadHold" in changes)) {
        showHold().catch(error => { holdStatus.textContent = error.message; });
    }
});
showHold().then(() => { holdToggle.disabled = false; })
    .catch(error => { holdStatus.textContent = error.message; });

const siteStatus = document.getElementById("site-status");
const contain = document.getElementById("contain");
const releaseSite = document.getElementById("release-site");
const containmentId = 1;

function siteHost(tab) {
    if (!tab || !tab.url) return null;
    try {
        const url = new URL(tab.url);
        return /^(http|https):$/.test(url.protocol) ? url.hostname : null;
    } catch {
        return null;
    }
}

async function refreshContainment() {
    const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
    const host = siteHost(tab);
    const rules = await chrome.declarativeNetRequest.getSessionRules();
    const blocked = rules.find(rule => rule.id === containmentId);
    contain.hidden = !host || Boolean(blocked);
    releaseSite.hidden = !blocked;
    if (blocked) {
        siteStatus.textContent = "Blocked until browser restart: " +
            blocked.condition.requestDomains[0];
    } else {
        siteStatus.textContent = host ? "Current site: " + host : "Open a website to contain it.";
    }
}

contain.addEventListener("click", async () => {
    contain.disabled = true;
    try {
        const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
        const host = siteHost(tab);
        if (!host) throw new Error("Open a website first.");
        await chrome.declarativeNetRequest.updateSessionRules({
            removeRuleIds: [containmentId],
            addRules: [{
                id: containmentId, priority: 1, action: {type: "block"},
                condition: {requestDomains: [host], resourceTypes: ["main_frame", "sub_frame"]}
            }]
        });
        const current = await chrome.tabs.get(tab.id);
        if (siteHost(current) === host) await chrome.tabs.remove(tab.id);
        await refreshContainment();
    } catch (error) {
        siteStatus.textContent = error.message;
    } finally {
        contain.disabled = false;
    }
});

releaseSite.addEventListener("click", async () => {
    try {
        await chrome.declarativeNetRequest.updateSessionRules({removeRuleIds: [containmentId]});
        await refreshContainment();
    } catch (error) {
        siteStatus.textContent = error.message;
    }
});
refreshContainment().catch(error => { siteStatus.textContent = error.message; });
