/* Google Wifi / gwifi — Material Design 3 Control Panel */

const state = {
  health: null,
  overview: null,
  devices: [],
  pauses: {},
  staticIps: {},
  usage: {},
  usagePeriod: "day",
  deviceFilter: "all",
  includeMacs: false,
  dnsMode: "custom",
  wanMode: "dhcp",
  dryRun: true,
  searchQuery: "",
  apiToken: "",
  logs: [],
  snackbarTimer: null,
};

const TAB_NAMES = {
  overview: "Wi-Fi",
  devices: "Devices",
  network: "Network settings",
  wifi: "Wi-Fi networks",
  family: "Family & privacy",
  system: "Diagnostics",
};

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function fmtMbps(bps) {
  const num = Number(bps || 0);
  if (!num || Number.isNaN(num)) return "0.0 Mbps";
  return `${(num / 1_000_000).toFixed(1)} Mbps`;
}

function csvList(id) {
  return document.getElementById(id).value.split(",").map((x) => x.trim()).filter(Boolean);
}

function apiHeaders() {
  const headers = { "Content-Type": "application/json" };
  const tok = state.apiToken || document.getElementById("ui-token-input").value.trim();
  if (tok) headers["X-GWIFI-Token"] = tok;
  return headers;
}

async function apiFetch(url, options = {}) {
  const resp = await fetch(url, {
    ...options,
    headers: { ...apiHeaders(), ...(options.headers || {}) },
  });
  const text = await resp.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  if (!resp.ok) {
    throw new Error(data.detail || `HTTP ${resp.status}`);
  }
  return data;
}

/* Theme */
function applyTheme(theme) {
  const next = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  document.getElementById("theme-icon").textContent = next === "dark" ? "light_mode" : "dark_mode";
  try { localStorage.setItem("gwifi_theme", next); } catch { /* ignore */ }
  if (window.gwifiDesktop && typeof window.gwifiDesktop.setTheme === "function") {
    try { window.gwifiDesktop.setTheme(next); } catch { /* ignore */ }
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  applyTheme(current === "dark" ? "light" : "dark");
}

/* Dry-run chip */
function updateDryRunChip() {
  const btn = document.getElementById("btn-dry-run-toggle");
  btn.classList.toggle("selected", state.dryRun);
  btn.setAttribute("aria-pressed", String(state.dryRun));
}

/* Snackbar & Inspector */
function showSnackbar(message, showAction = false) {
  const bar = document.getElementById("snackbar");
  document.getElementById("snackbar-text").textContent = message;
  document.getElementById("snackbar-action").classList.toggle("hidden", !showAction);
  bar.classList.remove("hidden");
  clearTimeout(state.snackbarTimer);
  state.snackbarTimer = setTimeout(() => bar.classList.add("hidden"), 4500);
}

function recordLog(label, data, isError = false) {
  state.logs.unshift({
    time: new Date().toLocaleTimeString(),
    label,
    data,
    isError,
  });
  if (state.logs.length > 25) state.logs.pop();
  renderInspector();
}

function renderInspector() {
  const body = document.getElementById("inspector-body");
  if (!state.logs.length) {
    body.innerHTML = '<div class="empty-state">No actions executed yet. Toggle <strong>Dry-run</strong> in the top bar to preview payloads safely.</div>';
    return;
  }
  body.innerHTML = state.logs.map((entry) => {
    const badge = entry.isError
      ? '<span class="badge badge-sm pill-err">Error</span>'
      : (entry.data?.dry_run ? '<span class="badge badge-sm pill-info">Preview</span>' : '<span class="badge badge-sm pill-ok">OK</span>');
    return `<div class="log-entry">
      <div class="log-entry-head">
        <span>${esc(entry.label)}</span>
        <span class="row-gap">${badge}<span class="muted">${esc(entry.time)}</span></span>
      </div>
      <pre>${esc(JSON.stringify(entry.data, null, 2))}</pre>
    </div>`;
  }).join("");
}

function openInspector() {
  document.getElementById("inspector-backdrop").classList.remove("hidden");
  document.getElementById("inspector-sheet").classList.remove("hidden");
}

function closeInspector() {
  document.getElementById("inspector-backdrop").classList.add("hidden");
  document.getElementById("inspector-sheet").classList.add("hidden");
}

function clearInspector() {
  state.logs = [];
  renderInspector();
}

/* M3 Dialog Helpers (no native alert/confirm/prompt) */
function openDialog({ icon = "", title, bodyHtml, actions }) {
  const iconWrap = document.getElementById("dialog-icon-wrap");
  if (icon) {
    document.getElementById("dialog-icon").textContent = icon;
    iconWrap.classList.remove("hidden");
  } else {
    iconWrap.classList.add("hidden");
  }
  document.getElementById("dialog-title").textContent = title;
  document.getElementById("dialog-body").innerHTML = bodyHtml;
  const actionsEl = document.getElementById("dialog-actions");
  actionsEl.innerHTML = "";
  actions.forEach((act) => {
    const btn = document.createElement("button");
    btn.className = `btn ${act.cls || "btn-text"}`;
    btn.textContent = act.label;
    btn.onclick = () => act.onClick();
    actionsEl.appendChild(btn);
  });
  document.getElementById("m3-dialog-backdrop").classList.remove("hidden");
}

function closeDialog() {
  document.getElementById("m3-dialog-backdrop").classList.add("hidden");
}

function confirmAction({ icon = "warning", title, message, confirmLabel = "Apply", danger = false }) {
  return new Promise((resolve) => {
    openDialog({
      icon,
      title,
      bodyHtml: `<p style="margin:0">${esc(message)}</p>`,
      actions: [
        { label: "Cancel", cls: "btn-text", onClick: () => { closeDialog(); resolve(false); } },
        { label: confirmLabel, cls: danger ? "btn-danger-tonal" : "btn-filled", onClick: () => { closeDialog(); resolve(true); } },
      ],
    });
  });
}

/* Navigation */
function switchTab(tab) {
  if (!TAB_NAMES[tab]) return;
  document.querySelectorAll(".nav-item").forEach((el) => el.classList.toggle("active", el.dataset.tab === tab));
  document.querySelectorAll(".tab-view").forEach((el) => el.classList.toggle("active", el.id === `tab-${tab}`));
  document.getElementById("nav-drawer").classList.remove("open");
  document.getElementById("main-sheet").scrollTop = 0;
}

/* Action Runner */
async function runAction(label, url, body, { method = "POST", refreshAfter = false } = {}) {
  try {
    const res = await apiFetch(url, { method, body: JSON.stringify(body) });
    recordLog(label, res, false);
    const prefix = res.dry_run ? "Preview ready" : "Done";
    showSnackbar(`${prefix}: ${label}`, true);
    if (refreshAfter && !res.dry_run) {
      await loadAll();
    }
    return res;
  } catch (err) {
    recordLog(label, { error: err.message }, true);
    showSnackbar(`Failed: ${err.message}`, true);
    return null;
  }
}

/* Device Icon Helper */
function deviceIcon(station) {
  const txt = `${station.friendlyName || ""} ${station.curatedOuiName || ""} ${station.friendlyType || ""}`.toLowerCase();
  if (/iphone|android|phone|pixel|galaxy/.test(txt)) return "smartphone";
  if (/watch|wear/.test(txt)) return "watch";
  if (/ipad|tablet/.test(txt)) return "tablet";
  if (/tv|roku|chromecast|apple\s*tv|fire|shield|bravia/.test(txt)) return "tv";
  if (/dns|pi-?hole|adguard|brain/.test(txt)) return "dns";
  if (/server|nas|proxmox|linux|uatu|ubuntu|debian/.test(txt)) return "storage";
  if (/printer|epson|hp|canon|brother/.test(txt)) return "print";
  if (/pc|desktop|laptop|macbook|dell|workstation|imac/.test(txt)) return "computer";
  if (/camera|nest\s*cam|doorbell/.test(txt)) return "videocam";
  if (/speaker|homepod|sonos|nest\s*hub|echo/.test(txt)) return "speaker";
  if (/xbox|playstation|ps5|switch|nintendo|steam/.test(txt)) return "sports_esports";
  return "devices_other";
}

function bandLabel(raw) {
  const s = String(raw || "").toUpperCase();
  if (!s || s.includes("NOT_APPLICABLE") || s.includes("UNKNOWN") || s.includes("UNSPECIFIED")) return "";
  if (s.includes("ETHERNET") || s.includes("WIRED")) return "Ethernet";
  if (s.includes("6")) return "6 GHz";
  if (s.includes("5")) return "5 GHz";
  if (s.includes("2")) return "2.4 GHz";
  return raw;
}

function toggleSecret(inputId, btn) {
  const inp = document.getElementById(inputId);
  const show = inp.type === "password";
  inp.type = show ? "text" : "password";
  btn.querySelector(".material-symbols-rounded").textContent = show ? "visibility_off" : "visibility";
}

/* Auth Dialog */
function openAuthDialog() {
  const isElectronAuth = Boolean(window.gwifiDesktop && typeof window.gwifiDesktop.startGoogleSignIn === "function");
  const isSignedIn = Boolean(state.health?.configured && !state.health?.demo);
  const currentEmail = state.health?.email || "";

  const accountBanner = isSignedIn
    ? `<div class="auth-account-row">
         <div>
           <div class="label-large">Signed in</div>
           <div class="body-small muted">${esc(currentEmail || "Local credentials active")}</div>
         </div>
         <button type="button" class="btn btn-danger-tonal btn-sm" id="btn-dlg-signout">Sign out</button>
       </div>`
    : "";

  const manualFieldsHtml = `
    <ol>
      <li>Open <code>https://accounts.google.com/EmbeddedSetup</code> in your browser.</li>
      <li>Sign in with the Google account that owns your Wi-Fi network and select <strong>I agree</strong> (the page may hang).</li>
      <li>Open DevTools → Application → Cookies and copy <code>oauth_token</code> (<code>oauth2_4/...</code>).</li>
    </ol>
    <label class="field">
      <span class="field-label">Google account email</span>
      <input id="dlg-auth-email" class="outlined-input" value="${esc(currentEmail)}" placeholder="you@example.com" />
    </label>
    <label class="field">
      <span class="field-label">One-time oauth_token</span>
      <input id="dlg-auth-token" type="password" class="outlined-input" placeholder="oauth2_4/..." />
    </label>
  `;

  const bodyHtml = isElectronAuth
    ? `${accountBanner}
       <div class="auth-google-box">
         <div class="body-medium">Sign in directly with Google to connect your Google Wifi or Nest Wifi account. No manual cookie copying required.</div>
         <button type="button" class="btn btn-filled" id="btn-dlg-google-signin">
           <span class="material-symbols-rounded">login</span>
           Sign in with Google
         </button>
         <div class="body-small muted" id="dlg-google-status"></div>
       </div>
       <details class="auth-manual-details" id="dlg-manual-details">
         <summary>Manual token paste (fallback)</summary>
         <div class="auth-manual-body">${manualFieldsHtml}</div>
       </details>
       <p class="body-small muted">Credentials are exchanged once and stored locally in <code>~/.config/gwifi/config.json</code>.</p>`
    : `${accountBanner}${manualFieldsHtml}
       <p class="body-small muted">Credentials are exchanged once and stored locally in <code>~/.config/gwifi/config.json</code>.</p>`;

  openDialog({
    icon: "account_circle",
    title: isSignedIn ? "Account" : "Sign in to Google Wifi",
    bodyHtml,
    actions: [
      { label: "Cancel", cls: "btn-text", onClick: closeDialog },
      { label: "Save token", cls: isElectronAuth ? "btn-tonal" : "btn-filled", onClick: submitAuthDialog },
    ],
  });

  const signoutBtn = document.getElementById("btn-dlg-signout");
  if (signoutBtn) {
    signoutBtn.addEventListener("click", async () => {
      const ok = await confirmAction({
        icon: "logout",
        title: "Sign out of gwifi?",
        message: "This removes your saved Google Wifi credentials from ~/.config/gwifi/config.json on this computer.",
        confirmLabel: "Sign out",
        danger: true,
      });
      if (!ok) return;
      try {
        await apiFetch("/api/auth/signout", { method: "POST" });
        showSnackbar("Signed out");
        await bootstrap();
      } catch (err) {
        showSnackbar(`Sign-out failed: ${err.message}`, true);
      }
    });
  }

  const googleBtn = document.getElementById("btn-dlg-google-signin");
  if (googleBtn) {
    googleBtn.addEventListener("click", async () => {
      const statusEl = document.getElementById("dlg-google-status");
      googleBtn.disabled = true;
      if (statusEl) statusEl.textContent = "Waiting for Google sign-in window…";
      try {
        const authRes = await window.gwifiDesktop.startGoogleSignIn();
        if (!authRes || !authRes.ok) {
          if (statusEl) {
            statusEl.textContent = authRes?.cancelled
              ? "Sign-in cancelled."
              : (authRes?.error || "Could not capture Google sign-in token.");
          }
          return;
        }
        const email = (authRes.email || "").trim();
        const oauth_token = (authRes.oauth_token || "").trim();
        if (email && oauth_token) {
          if (statusEl) statusEl.textContent = `Exchanging token for ${email}…`;
          const exRes = await apiFetch("/api/auth/exchange", {
            method: "POST",
            body: JSON.stringify({ email, oauth_token }),
          });
          recordLog("Sign in", exRes);
          closeDialog();
          showSnackbar(`Signed in as ${email}`, true);
          await bootstrap();
          return;
        }
        // Token captured, ask user only for their email address
        const detailsEl = document.getElementById("dlg-manual-details");
        if (detailsEl) detailsEl.open = true;
        const tokInp = document.getElementById("dlg-auth-token");
        const emailInp = document.getElementById("dlg-auth-email");
        if (tokInp) tokInp.value = oauth_token;
        if (emailInp) emailInp.focus();
        if (statusEl) statusEl.textContent = "Token captured! Enter your Google email below and select Save token.";
      } catch (err) {
        recordLog("Google Sign-in", { error: err.message }, true);
        if (statusEl) statusEl.textContent = `Sign-in failed: ${err.message}`;
      } finally {
        googleBtn.disabled = false;
      }
    });
  }
}

async function submitAuthDialog() {
  const email = (document.getElementById("dlg-auth-email")?.value || "").trim();
  const oauth_token = (document.getElementById("dlg-auth-token")?.value || "").trim();
  if (!email || !oauth_token) {
    showSnackbar("Please enter both your Google email and oauth_token");
    return;
  }
  try {
    const res = await apiFetch("/api/auth/exchange", {
      method: "POST",
      body: JSON.stringify({ email, oauth_token }),
    });
    recordLog("Sign in", res);
    closeDialog();
    showSnackbar("Signed in successfully", true);
    await bootstrap();
  } catch (err) {
    recordLog("Sign in", { error: err.message }, true);
    showSnackbar(`Sign-in failed: ${err.message}`, true);
  }
}

/* Initialization */
async function bootstrap() {
  try {
    state.health = await apiFetch("/api/health");
    document.getElementById("version-badge").textContent = `v${state.health.version}`;
    document.getElementById("demo-badge").classList.toggle("hidden", !state.health.demo);
    const hideTokenBox = Boolean(window.gwifiDesktop) || !state.health.auth_required;
    document.getElementById("ui-token-input").classList.toggle("hidden", hideTokenBox);

    const dot = document.getElementById("conn-dot");
    const label = document.getElementById("conn-label");
    const authBtn = document.getElementById("btn-open-auth");
    if (state.health.demo) {
      dot.className = "status-dot warn";
      label.textContent = "Demo";
      authBtn.title = "Demo mode — click to configure account";
    } else if (state.health.configured) {
      dot.className = "status-dot online";
      label.textContent = "Connected";
      authBtn.title = state.health.email ? `Signed in as ${state.health.email}` : "Account & Sign-in";
    } else {
      dot.className = "status-dot err";
      label.textContent = "Sign in";
      authBtn.title = "Sign in to Google Wifi";
      openAuthDialog();
    }

    if (state.health.configured) {
      await loadAll();
    }
  } catch (err) {
    recordLog("Health check", { error: err.message }, true);
    showSnackbar(`Could not reach backend: ${err.message}`, true);
  }
}

async function loadAll() {
  await Promise.allSettled([loadOverview(), loadDevices(), loadUsage(), loadSystem()]);
}

/* Data Loaders */
async function loadOverview() {
  try {
    const data = await apiFetch("/api/overview");
    state.overview = data;
    const grp = (data.groups?.groups || [])[0] || {};
    const gs = grp.groupSettings || {};
    const lan = gs.lanSettings || {};
    const wanCfg = gs.wanSettings || {};
    const dns = wanCfg.dnsConfig || gs.dnsSettings || {};
    const wlan = gs.wlanSettings || {};
    const guest = gs.guestWirelessSettings || {};
    const wpa3 = gs.wpa3Settings || {};
    const privacy = gs.otherSettings?.dataCollectionSettings || {};
    const aps = grp.accessPoints || [];
    const traffic = data.metrics?.groupTraffic || {};

    const wanRaw = data.status?.wanConnectionStatus;
    const wanOnline = typeof wanRaw === "string"
      ? wanRaw.toUpperCase().includes("ONLINE")
      : Boolean(wanRaw?.online);
    const wanLabel = wanOnline ? "Online" : "Offline";

    document.getElementById("nav-group-label").textContent = wlan.privateSsid || data.group_id || "Connected";
    document.getElementById("overview-subtitle").textContent = `${wlan.privateSsid || "Google Wifi"} · ${aps.length} mesh point${aps.length === 1 ? "" : "s"}`;
    const heroPill = document.getElementById("hero-status-pill");
    heroPill.textContent = wanLabel;
    heroPill.className = `status-pill ${wanOnline ? "pill-ok" : "pill-err"}`;

    const circle = document.getElementById("hero-icon-circle");
    circle.classList.toggle("offline", !wanOnline);
    document.getElementById("hero-headline").textContent = wanOnline ? "Your network is online" : "Network offline";
    document.getElementById("hero-detail").textContent =
      `${wlan.privateSsid || "Wi-Fi"} · DNS: ${dns.dnsMode || "AUTO"}${(dns.servers || []).length ? ` (${dns.servers.join(", ")})` : ""}`;
    document.getElementById("hero-down").textContent = fmtMbps(traffic.receiveSpeedBps);
    document.getElementById("hero-up").textContent = fmtMbps(traffic.transmitSpeedBps);

    // Mesh Points
    const apStatuses = Object.fromEntries((data.status?.apStatuses || []).map((s) => [s.apId, s]));
    document.getElementById("points-count-label").textContent = `${aps.length} total`;
    document.getElementById("ap-list").innerHTML = aps.map((ap) => {
      const p = ap.accessPointProperties || {};
      const light = ap.accessPointSettings?.lightingSettings || {};
      const name = ap.accessPointSettings?.accessPointOtherSettings?.apName || ap.id;
      const role = p.isGroupRoot ? "Primary router" : "Mesh point";
      const stRaw = String(apStatuses[ap.id]?.apState || "UNKNOWN").replace(/^AP_/, "");
      const isOnline = stRaw === "ONLINE";
      const intensity = Number(light.intensity ?? 30);
      return `<div class="point-card">
        <div class="point-top">
          <div class="point-icon"><span class="material-symbols-rounded">${p.isGroupRoot ? "router" : "wifi_tethering"}</span></div>
          <div class="point-info">
            <div class="point-name">${esc(name)}</div>
            <div class="point-sub">${esc(role)} · ${esc(p.ipAddress || "?")}</div>
            <div class="point-sub">Firmware ${esc(p.firmwareVersion || "?")}</div>
          </div>
          <span class="badge ${isOnline ? "pill-ok" : "pill-warn"}">${esc(isOnline ? "Online" : stRaw)}</span>
        </div>
        <div class="point-slider-row">
          <span class="material-symbols-rounded" title="LED brightness">light_mode</span>
          <input type="range" min="0" max="100" value="${intensity}" class="m3-slider"
            oninput="this.nextElementSibling.textContent=this.value+'%'"
            onchange="submitLighting('${esc(ap.id)}', Number(this.value))" aria-label="LED brightness for ${esc(name)}" />
          <span class="slider-val">${intensity}%</span>
          <button class="icon-btn icon-btn-sm" title="Restart ${esc(name)}" onclick="requestReboot('${esc(ap.id)}', '${esc(name)}')">
            <span class="material-symbols-rounded">restart_alt</span>
          </button>
        </div>
      </div>`;
    }).join("") || '<div class="empty-state">No access points found.</div>';

    // Network Summary
    const guestOn = Boolean(guest.enabled ?? guest.guestWirelessEnabled ?? wlan.guestEnabled);
    const wpa3On = Boolean(wpa3.enabled ?? wlan.wpa3Enabled);
    const ipv6On = Boolean(wanCfg.ipv6Enabled ?? lan.ipv6Enabled);
    const upnpOn = Boolean(wanCfg.upnpEnabled ?? lan.upnpEnabled);
    document.getElementById("config-summary").innerHTML = [
      ["DNS mode", `${dns.dnsMode || "AUTO"}${(dns.servers || []).length ? ` · ${dns.servers.join(", ")}` : ""}`],
      ["Router IP", `${lan.ipAddress || "—"} / ${lan.netmask || "—"}`],
      ["DHCP pool", `${lan.dhcpPoolBegin || "—"} – ${lan.dhcpPoolEnd || "—"}`],
      ["IPv6", ipv6On ? "On" : "Off"],
      ["UPnP", upnpOn ? "On" : "Off"],
      ["WPA3", wpa3On ? "On" : "Off"],
      ["Guest Wi-Fi", guestOn ? (guest.guestSsid || "On") : "Off"],
    ].map(([k, v]) => `<div class="kv-row"><span class="kv-key">${esc(k)}</span><span class="kv-val">${esc(v)}</span></div>`).join("");

    // Sync controls silently with live state
    setDnsModeUI(String(dns.dnsMode || "CUSTOM").toLowerCase().includes("custom") ? "custom" : (String(dns.dnsMode || "").toLowerCase().includes("isp") ? "isp" : "auto"));
    if ((dns.servers || []).length && !document.getElementById("dns-v4").value) {
      document.getElementById("dns-v4").value = dns.servers.join(", ");
    }
    document.getElementById("sw-ipv6").checked = ipv6On;
    document.getElementById("sw-upnp").checked = upnpOn;
    document.getElementById("sw-wpa3").checked = wpa3On;
    document.getElementById("guest-enabled").checked = guestOn;
    document.getElementById("priv-cloud").checked = Boolean(privacy.backgroundDataCollectionOptIn ?? true);
    document.getElementById("priv-anon").checked = Boolean(privacy.anonymousStatsOptIn ?? false);
    document.getElementById("priv-nlos").checked = Boolean(privacy.nlosStatsOptIn ?? false);

    if (wlan.privateSsid && !document.getElementById("wifi-ssid").value) {
      document.getElementById("wifi-ssid").value = wlan.privateSsid;
    }
    if (guest.guestSsid && !document.getElementById("guest-ssid").value) {
      document.getElementById("guest-ssid").value = guest.guestSsid;
    }
    if (lan.ipAddress && !document.getElementById("lan-ip").value) {
      document.getElementById("lan-ip").value = lan.ipAddress;
      document.getElementById("lan-mask").value = lan.netmask || "255.255.255.0";
      document.getElementById("lan-start").value = lan.dhcpPoolBegin || "";
      document.getElementById("lan-end").value = lan.dhcpPoolEnd || "";
    }

    // Labels
    const sets = gs.familyHubSettings?.stationSets || gs.stationSets || [];
    renderLabels(sets);

    // Local router status
    renderLocalStatus(data.local_status);
  } catch (err) {
    recordLog("Overview", { error: err.message }, true);
    showSnackbar(`Overview error: ${err.message}`, true);
  }
}

function renderLocalStatus(ls) {
  const tiles = document.getElementById("local-status-tiles");
  const pre = document.getElementById("local-status-pre");
  if (!ls) {
    tiles.innerHTML = '<div class="body-small muted">Local router API unreachable from this host.</div>';
    pre.textContent = "Unavailable";
    return;
  }
  const items = [
    ["Setup state", ls.setupState || "—"],
    ["Firmware", ls.software?.softwareVersion || "—"],
    ["Channel", ls.software?.updateChannel || "—"],
    ["Model", ls.system?.modelId || "—"],
    ["WAN IP method", ls.wan?.ipMethod || "—"],
    ["WAN link", ls.wan?.online ? "Online" : "Offline"],
    ["Local DNS", `${ls.dns?.mode || "—"} ${(ls.dns?.servers || []).join(", ")}`.trim()],
    ["Uptime", ls.system?.uptime ? `${Math.round(ls.system.uptime / 3600)}h` : "—"],
  ];
  tiles.innerHTML = items.map(([k, v]) => `<div class="kv-tile"><div class="kv-tile-label">${esc(k)}</div><div class="kv-tile-val">${esc(v)}</div></div>`).join("");
  pre.textContent = JSON.stringify(ls, null, 2);
}

function toggleLocalJson() {
  document.getElementById("local-status-pre").classList.toggle("hidden");
}

function renderLabels(sets) {
  const el = document.getElementById("labels-list");
  if (!sets.length) {
    el.innerHTML = '<div class="empty-state">No Family Wi-Fi labels yet.</div>';
    return;
  }
  el.innerHTML = sets.map((s) => `
    <div class="list-row">
      <div class="row-leading"><span class="material-symbols-rounded">label</span></div>
      <div class="row-content">
        <div class="row-title">${esc(s.name || s.id)}</div>
        <div class="row-sub">${esc(s.id)} · ${(s.members || []).length} device(s)</div>
      </div>
      <div class="row-actions">
        <button class="icon-btn icon-btn-sm" title="Delete label" onclick="deleteLabel('${esc(s.id)}', '${esc(s.name || s.id)}')">
          <span class="material-symbols-rounded">delete</span>
        </button>
      </div>
    </div>
  `).join("");
}

async function loadUsage() {
  try {
    const data = await apiFetch("/api/usage");
    state.usage = data.usage || {};
    renderUsage();
  } catch (err) {
    document.getElementById("usage-total-value").textContent = "—";
    document.getElementById("usage-total-unit").textContent = err.message;
  }
}

function renderUsage() {
  const b = state.usage[state.usagePeriod] || { tx_gb: 0, rx_gb: 0, total_gb: 0 };
  const total = Number(b.total_gb || 0);
  const rx = Number(b.rx_gb || 0);
  const tx = Number(b.tx_gb || 0);
  const denom = Math.max(rx + tx, 0.001);
  document.getElementById("usage-total-value").textContent = `${total.toFixed(1)} GB`;
  document.getElementById("usage-total-unit").textContent =
    state.usagePeriod === "day" ? "last 24 hours" : (state.usagePeriod === "week" ? "last 7 days" : "last 30 days");
  document.getElementById("usage-bar-down").style.width = `${Math.round((rx / denom) * 100)}%`;
  document.getElementById("usage-bar-up").style.width = `${Math.round((tx / denom) * 100)}%`;
  document.getElementById("usage-down-label").textContent = `${rx.toFixed(1)} GB`;
  document.getElementById("usage-up-label").textContent = `${tx.toFixed(1)} GB`;
}

async function loadDevices() {
  try {
    const data = await apiFetch(`/api/devices?macs=${state.includeMacs ? "true" : "false"}`);
    state.devices = data.stations || [];
    state.pauses = data.pauses || {};
    state.staticIps = data.static_ips || {};
    renderDevices();
    renderStaticIps();
  } catch (err) {
    recordLog("Devices", { error: err.message }, true);
    showSnackbar(`Devices error: ${err.message}`, true);
  }
}

function renderDevices() {
  const q = state.searchQuery.trim().toLowerCase();
  const onlineCount = state.devices.filter((s) => s.connected).length;
  document.getElementById("nav-device-count").textContent = state.devices.length ? `${onlineCount}` : "";
  document.getElementById("devices-subtitle").textContent = `${onlineCount} online · ${state.devices.length} total`;

  const filtered = state.devices.filter((s) => {
    const paused = Boolean(state.pauses[s.id]);
    const hasStatic = Boolean(state.staticIps[s.id]);
    const band = String(s.wirelessBand || "").toUpperCase();
    const isEth = band.includes("ETHERNET") || band.includes("WIRED");

    if (state.deviceFilter === "online" && !s.connected) return false;
    if (state.deviceFilter === "offline" && s.connected) return false;
    if (state.deviceFilter === "static" && !hasStatic) return false;
    if (state.deviceFilter === "paused" && !paused) return false;
    if (state.deviceFilter === "ethernet" && !isEth) return false;
    if (state.deviceFilter === "wifi" && isEth) return false;

    if (!q) return true;
    const blob = `${s.friendlyName || ""} ${s.curatedOuiName || ""} ${s.ipAddress || ""} ${s.wirelessBand || ""} ${s.id || ""} ${s.macAddress || ""}`.toLowerCase();
    return blob.includes(q);
  });

  const el = document.getElementById("devices-list");
  if (!filtered.length) {
    el.innerHTML = '<div class="empty-state">No devices match your current filter.</div>';
    return;
  }

  el.innerHTML = filtered.map((s) => {
    const paused = Boolean(state.pauses[s.id]);
    const stIp = state.staticIps[s.id] || "";
    const leadingCls = paused ? "paused" : (s.connected ? "online" : "");
    const band = bandLabel(s.wirelessBand);
    const bandPart = band ? ` · ${band}` : "";
    const vendor = s.curatedOuiName ? ` · ${s.curatedOuiName}` : "";
    const mac = s.macAddress ? ` · ${s.macAddress}` : "";
    const name = s.friendlyName || s.curatedOuiName || "Unnamed device";

    return `<div class="list-row">
      <div class="row-leading ${leadingCls}">
        <span class="material-symbols-rounded">${deviceIcon(s)}</span>
      </div>
      <div class="row-content">
        <div class="row-title-line">
          <span class="row-title">${esc(name)}</span>
          ${paused ? '<span class="badge badge-sm pill-warn">Paused</span>' : ""}
          ${stIp ? `<span class="badge badge-sm pill-info">Static ${esc(stIp)}</span>` : ""}
          ${!s.connected && !paused ? '<span class="badge badge-sm">Offline</span>' : ""}
        </div>
        <div class="row-sub">${esc(s.ipAddress || "No IP")}${esc(bandPart)}${esc(vendor)}${esc(mac)}</div>
      </div>
      <div class="row-actions">
        <button class="icon-btn icon-btn-sm ${paused ? "active" : ""}" title="${paused ? "Resume device" : "Pause device"}"
          onclick="actionPause('${esc(s.id)}', ${!paused})">
          <span class="material-symbols-rounded">${paused ? "play_arrow" : "pause"}</span>
        </button>
        <button class="icon-btn icon-btn-sm" title="Prioritize for 1 hour"
          onclick="actionPrioritize('${esc(s.id)}')">
          <span class="material-symbols-rounded">bolt</span>
        </button>
        <button class="icon-btn icon-btn-sm" title="Assign or remove static IP"
          onclick="openStaticIpDialog('${esc(s.id)}', '${esc(stIp || s.ipAddress || "")}', '${esc(name)}')">
          <span class="material-symbols-rounded">pin_drop</span>
        </button>
        <button class="icon-btn icon-btn-sm" title="Rename device"
          onclick="openRenameDialog('${esc(s.id)}', '${esc(name)}')">
          <span class="material-symbols-rounded">edit</span>
        </button>
      </div>
    </div>`;
  }).join("");
}

function renderStaticIps() {
  const el = document.getElementById("static-ip-list");
  const entries = Object.entries(state.staticIps);
  if (!entries.length) {
    el.innerHTML = '<div class="empty-state">No static IP reservations configured.</div>';
    return;
  }
  const byId = Object.fromEntries(state.devices.map((d) => [d.id, d]));
  el.innerHTML = entries.map(([sid, ip]) => {
    const dev = byId[sid] || {};
    const name = dev.friendlyName || dev.curatedOuiName || sid;
    return `<div class="list-row">
      <div class="row-leading online"><span class="material-symbols-rounded">${deviceIcon(dev)}</span></div>
      <div class="row-content">
        <div class="row-title">${esc(name)}</div>
        <div class="row-sub">${esc(ip)} · ${esc(sid.slice(0, 16))}${sid.length > 16 ? "…" : ""}</div>
      </div>
      <div class="row-actions">
        <button class="btn btn-text btn-sm" onclick="removeStaticIp('${esc(sid)}', '${esc(name)}')">Remove</button>
      </div>
    </div>`;
  }).join("");
}

async function loadSystem() {
  try {
    const [ota, mr] = await Promise.all([apiFetch("/api/firmware/ota"), apiFetch("/api/mesh-results")]);
    const otaStatus = String(ota.status || "OK").replace(/_/g, " ");
    document.getElementById("ota-box").innerHTML =
      `<span class="badge pill-ok">${esc(otaStatus)}</span><span>${esc(ota.title || "Software up to date")} ${esc(ota.subtitle || "")}</span>`;
    const results = mr.results || [];
    const aps = (state.overview?.groups?.groups?.[0]?.accessPoints || []);
    const apNames = Object.fromEntries(
      aps.map((a) => [a.id, a.accessPointSettings?.accessPointOtherSettings?.apName || a.id])
    );
    document.getElementById("mesh-results-box").innerHTML = results.length
      ? results.map((r) => {
          const mbps = Number(r.receive_mbps || 0);
          const q = mbps >= 150 ? ["Great", "pill-ok"] : (mbps >= 60 ? ["OK", "pill-warn"] : ["Weak", "pill-err"]);
          return `<div class="diag-row">
            <div>
              <div class="row-title">${esc(apNames[r.client_ap_id] || r.client_ap_id)}</div>
              <div class="row-sub">${mbps.toFixed(1)} Mbps backhaul</div>
            </div>
            <span class="badge ${q[1]}">${q[0]}</span>
          </div>`;
        }).join("")
      : '<div class="body-small muted">No recent mesh test results.</div>';
  } catch (err) {
    document.getElementById("ota-box").textContent = err.message;
  }
}

/* Form & Action Handlers */
function setDnsModeUI(mode) {
  state.dnsMode = mode;
  document.querySelectorAll("#dns-mode-group .seg-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.dnsMode === mode);
  });
  document.getElementById("dns-custom-fields").classList.toggle("hidden", mode !== "custom");
}

function setWanModeUI(mode) {
  state.wanMode = mode;
  document.querySelectorAll("#wan-mode-group .seg-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.wanMode === mode);
  });
  document.getElementById("wan-pppoe-fields").classList.toggle("hidden", mode !== "pppoe");
  document.getElementById("wan-static-fields").classList.toggle("hidden", mode !== "static");
}

async function submitDns(dryRun) {
  await runAction(`DNS (${state.dnsMode})`, "/api/actions/dns", {
    mode: state.dnsMode,
    ipv4_servers: state.dnsMode === "custom" ? csvList("dns-v4") : [],
    ipv6_servers: state.dnsMode === "custom" ? csvList("dns-v6") : [],
    dry_run: dryRun,
    wait: !dryRun,
  }, { refreshAfter: true });
}

async function onSwitchToggle(setting, inputEl) {
  const enabled = inputEl.checked;
  const dryRun = state.dryRun;
  if (!dryRun && (setting === "bridge_mode" || setting === "wpa3" || setting === "bandwidth_160mhz")) {
    const ok = await confirmAction({
      icon: setting === "bridge_mode" ? "warning" : "tune",
      title: `Turn ${enabled ? "on" : "off"} ${setting.replace(/_/g, " ")}?`,
      message: setting === "bridge_mode"
        ? "Bridge mode only works on a single standalone router and disables mesh routing."
        : "This change may briefly disconnect wireless devices.",
      confirmLabel: enabled ? "Turn on" : "Turn off",
      danger: setting === "bridge_mode",
    });
    if (!ok) {
      inputEl.checked = !enabled;
      return;
    }
  }
  const res = await runAction(`Toggle ${setting}`, "/api/actions/toggle", {
    setting,
    enabled,
    dry_run: dryRun,
    wait: !dryRun,
  });
  if (!res) inputEl.checked = !enabled;
}

async function submitLan(dryRun) {
  if (!dryRun) {
    const ok = await confirmAction({
      icon: "lan",
      title: "Update LAN & DHCP pool?",
      message: "All wired and wireless clients will reconnect to renew DHCP leases.",
      confirmLabel: "Save LAN",
      danger: true,
    });
    if (!ok) return;
  }
  await runAction("LAN settings", "/api/actions/lan", {
    ip_address: document.getElementById("lan-ip").value.trim(),
    netmask: document.getElementById("lan-mask").value.trim(),
    dhcp_pool_begin: document.getElementById("lan-start").value.trim(),
    dhcp_pool_end: document.getElementById("lan-end").value.trim(),
    dry_run: dryRun,
    wait: !dryRun,
  }, { refreshAfter: true });
}

async function submitWan(dryRun) {
  if (!dryRun) {
    const ok = await confirmAction({
      icon: "public",
      title: "Change WAN configuration?",
      message: "This writes directly to your root router (:8443) and can temporarily drop internet access.",
      confirmLabel: "Apply WAN",
      danger: true,
    });
    if (!ok) return;
  }
  await runAction(`WAN (${state.wanMode})`, "/api/actions/wan", {
    mode: state.wanMode,
    router_ip: document.getElementById("wan-router-ip").value.trim() || null,
    username: document.getElementById("wan-user").value.trim(),
    password: document.getElementById("wan-pass").value,
    ip_address: document.getElementById("wan-ip").value.trim(),
    netmask: document.getElementById("wan-mask").value.trim(),
    gateway: document.getElementById("wan-gw").value.trim(),
    dry_run: dryRun,
  });
}

async function submitWifi(dryRun) {
  if (!dryRun) {
    const ok = await confirmAction({
      icon: "wifi",
      title: "Update primary Wi-Fi?",
      message: "Every wireless device will disconnect until re-authenticated with the new SSID or password.",
      confirmLabel: "Save Wi-Fi",
      danger: true,
    });
    if (!ok) return;
  }
  await runAction("Primary Wi-Fi", "/api/actions/wifi", {
    ssid: document.getElementById("wifi-ssid").value.trim(),
    psk: document.getElementById("wifi-psk").value,
    dry_run: dryRun,
    wait: !dryRun,
  });
}

async function submitGuestWifi(dryRun) {
  await runAction("Guest Wi-Fi", "/api/actions/guest-wifi", {
    enabled: document.getElementById("guest-enabled").checked,
    ssid: document.getElementById("guest-ssid").value.trim(),
    psk: document.getElementById("guest-psk").value,
    shared_station_ids: csvList("guest-shared"),
    dry_run: dryRun,
    wait: !dryRun,
  }, { refreshAfter: true });
}

async function submitPrivacy(dryRun) {
  await runAction("Privacy settings", "/api/actions/privacy", {
    cloud_services: document.getElementById("priv-cloud").checked,
    anonymous_stats: document.getElementById("priv-anon").checked,
    nlos_stats: document.getElementById("priv-nlos").checked,
    dry_run: dryRun,
    wait: !dryRun,
  });
}

async function submitSafeSearch(dryRun) {
  await runAction("SafeSearch", "/api/actions/safe-search", {
    label_ids: csvList("ss-labels"),
    enabled: document.getElementById("ss-enabled").checked,
    create: document.getElementById("ss-create").checked,
    dry_run: dryRun,
  });
}

async function submitSchedule(dryRun) {
  const days = [...document.querySelectorAll("#sch-days-chips .filter-chip.selected")].map((b) => b.dataset.day);
  await runAction("Pause schedule", "/api/actions/schedule", {
    action: "create",
    label_ids: csvList("sch-labels"),
    name: document.getElementById("sch-name").value.trim(),
    days,
    start: document.getElementById("sch-start").value,
    end: document.getElementById("sch-end").value,
    timezone: document.getElementById("sch-tz").value.trim() || "UTC",
    dry_run: dryRun,
  });
}

async function submitLighting(apId, intensity) {
  await runAction(`LED ${intensity}%`, "/api/actions/lighting", {
    ap_id: apId,
    intensity,
    automatic: false,
    dry_run: state.dryRun,
  });
}

async function runSpeedtestAction(kind) {
  await runAction(`Speed test (${kind})`, "/api/actions/speedtest", {
    kind,
    dry_run: state.dryRun,
    wait: !state.dryRun,
  });
  if (!state.dryRun && kind === "mesh") await loadSystem();
}

/* v1.0.0: Network Health Doctor */
let lastDoctorChecks = [];

async function runDoctorAudit() {
  const pill = document.getElementById("doctor-score-pill");
  const list = document.getElementById("doctor-checks-list");
  if (!pill || !list) return;
  pill.textContent = "Checking…";
  pill.className = "status-pill pill-info";
  try {
    const report = await apiFetch("/api/doctor");
    const grade = report.grade || "—";
    const score = Number(report.score ?? 0);
    pill.textContent = `${score}/100 (${grade})`;
    pill.className = `status-pill ${score >= 85 ? "pill-ok" : score >= 65 ? "pill-warn" : "pill-err"}`;
    lastDoctorChecks = report.checks || [];
    list.innerHTML = lastDoctorChecks.map((chk, idx) => {
      const sev = String(chk.severity || "info").toLowerCase();
      const badgeCls = sev === "pass" ? "pill-ok" : sev === "crit" ? "pill-err" : sev === "warn" ? "pill-warn" : "pill-info";
      const fixBtn = chk.fix_action
        ? `<button class="btn btn-tonal btn-sm" onclick="applyDoctorFix(${idx})">${state.dryRun ? "Preview: " : ""}${esc(chk.fix_action.label)}</button>`
        : "";
      return `<div class="doctor-row">
        <div class="doctor-row-main">
          <div class="doctor-row-head">
            <span class="badge badge-sm ${badgeCls}">${esc(sev.toUpperCase())}</span>
            <span class="row-title">${esc(chk.title)}</span>
          </div>
          <div class="body-small">${esc(chk.summary)}</div>
          ${chk.recommendation ? `<div class="body-small muted">${esc(chk.recommendation)}</div>` : ""}
        </div>
        ${fixBtn}
      </div>`;
    }).join("");
    recordLog("Doctor audit", report);
  } catch (err) {
    pill.textContent = "Error";
    pill.className = "status-pill pill-err";
    list.innerHTML = `<div class="body-small muted">Audit failed: ${esc(err.message)}</div>`;
  }
}

async function applyDoctorFix(idx) {
  const chk = lastDoctorChecks[idx];
  if (!chk || !chk.fix_action) return;
  const fix = chk.fix_action;
  if (!state.dryRun) {
    const ok = await confirmAction({
      icon: "build",
      title: `Apply fix: ${fix.label}?`,
      message: `This will run ${fix.cli || fix.endpoint} on your live Google Wifi network.`,
      confirmLabel: "Apply fix",
    });
    if (!ok) return;
  }
  await runAction(fix.label, fix.endpoint, {
    ...(fix.payload || {}),
    dry_run: state.dryRun,
    wait: !state.dryRun,
  }, { refreshAfter: true });
  if (!state.dryRun) await runDoctorAudit();
}

/* v1.0.0: Declarative Backup & Drift (YAML) */
async function exportYamlConfig() {
  const area = document.getElementById("iac-yaml-input");
  const out = document.getElementById("iac-plan-output");
  try {
    const data = await apiFetch("/api/export");
    area.value = data.yaml || "";
    out.classList.add("hidden");
    showSnackbar("Exported current router configuration (secrets redacted)");
    recordLog("Export YAML", data.state);
  } catch (err) {
    showSnackbar(`Export failed: ${err.message}`, true);
  }
}

function downloadYamlConfig() {
  const text = document.getElementById("iac-yaml-input").value;
  if (!text.trim()) {
    showSnackbar("Click Export YAML first");
    return;
  }
  const blob = new Blob([text], { type: "application/x-yaml;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "network.yaml";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function previewIacPlan() {
  const yaml_text = document.getElementById("iac-yaml-input").value;
  const prune = document.getElementById("iac-prune-check").checked;
  const out = document.getElementById("iac-plan-output");
  if (!yaml_text.trim()) {
    showSnackbar("Export or paste a YAML configuration first");
    return;
  }
  try {
    const plan = await apiFetch("/api/plan", {
      method: "POST",
      body: JSON.stringify({ yaml_text, prune }),
    });
    out.textContent = plan.formatted || JSON.stringify(plan, null, 2);
    out.classList.remove("hidden");
    recordLog("Drift plan", plan);
    showSnackbar(plan.has_changes ? `Drift detected: ${plan.summary.total} change(s)` : "No drift detected");
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
    out.classList.remove("hidden");
    showSnackbar(`Plan failed: ${err.message}`, true);
  }
}

async function applyIacPlan() {
  const yaml_text = document.getElementById("iac-yaml-input").value;
  const prune = document.getElementById("iac-prune-check").checked;
  if (!yaml_text.trim()) {
    showSnackbar("Export or paste a YAML configuration first");
    return;
  }
  if (!state.dryRun) {
    const ok = await confirmAction({
      icon: "sync",
      title: "Apply declarative config?",
      message: prune
        ? "This will apply all changes AND delete unmanaged list items on your live router."
        : "This will apply the planned changes to your live Google Wifi router.",
      confirmLabel: "Apply plan",
      danger: prune,
    });
    if (!ok) return;
  }
  await runAction("Apply YAML plan", "/api/apply", {
    yaml_text,
    prune,
    dry_run: state.dryRun,
    wait: !state.dryRun,
  }, { refreshAfter: true });
}

/* Home Graph User Preferences (UsersService/{Get,Set}UserPreferences) */
async function loadHomeGraphPrefs() {
  const list = document.getElementById("prefs-list");
  if (!list) return;
  list.innerHTML = '<div class="body-small muted">Loading Home Graph preferences…</div>';
  try {
    const data = await apiFetch("/api/prefs?selector=all");
    const sections = Object.values(data || {});
    const html = sections.map((sec) => {
      if (!sec || !sec.supported) {
        return `<div class="doctor-row"><div class="doctor-row-main"><div class="doctor-row-head"><span class="badge badge-sm pill-info">${esc(sec?.selector || "")}</span><span class="row-title">Unsupported on this hardware</span></div></div></div>`;
      }
      const items = sec.items || [];
      if (!items.length) return "";
      const rows = items.map((it) => {
        const checked = it.enabled === true ? "checked" : "";
        const catKey = esc(it.alias || it.category_id);
        const selKey = esc(sec.selector);
        return `<div class="inline-switch-row">
          <div>
            <div class="row-title">${esc(it.title || catKey)}</div>
            <div class="row-sub">${esc(it.description || `${sec.selector} · id ${it.category_id}`)}</div>
          </div>
          <label class="m3-switch" aria-label="${esc(it.title || catKey)}">
            <input type="checkbox" ${checked} onchange="toggleHomeGraphPref('${selKey}', '${catKey}', this)" />
            <span class="m3-track"><span class="m3-thumb"><span class="material-symbols-rounded">check</span></span></span>
          </label>
        </div>`;
      }).join("");
      return `<div class="mb-12"><div class="label-large mb-8">${esc(sec.selector.toUpperCase())}</div><div class="form-stack">${rows}</div></div>`;
    }).join("");
    list.innerHTML = html || '<div class="body-small muted">No preferences returned.</div>';
    recordLog("Load Home Graph preferences", data);
  } catch (err) {
    list.innerHTML = `<div class="body-small muted">Failed to load preferences: ${esc(err.message)}</div>`;
  }
}

async function toggleHomeGraphPref(selector, category, checkbox) {
  const enabled = Boolean(checkbox.checked);
  const res = await runAction(`Pref ${selector}/${category}=${enabled ? "on" : "off"}`, "/api/actions/prefs", {
    selector,
    category,
    enabled,
    dry_run: state.dryRun,
  });
  if (!res || res.dry_run) {
    // keep checkbox matching live state when dry-run previews only
    if (res && res.dry_run) checkbox.checked = !enabled;
  } else {
    await loadHomeGraphPrefs();
  }
}

async function requestReboot(apId = null, name = "entire mesh") {
  if (!state.dryRun) {
    const ok = await confirmAction({
      icon: "restart_alt",
      title: `Restart ${name}?`,
      message: "Connected devices will temporarily lose Wi-Fi and internet for 90–120 seconds.",
      confirmLabel: "Restart",
      danger: true,
    });
    if (!ok) return;
  }
  await runAction(`Restart ${name}`, "/api/actions/reboot", { ap_id: apId, dry_run: state.dryRun });
}

async function actionPause(stationId, paused) {
  await runAction(paused ? "Pause device" : "Resume device", "/api/actions/device/pause", {
    station_id: stationId,
    paused,
    dry_run: state.dryRun,
  }, { refreshAfter: true });
}

async function actionPrioritize(stationId) {
  await runAction("Prioritize device (1h)", "/api/actions/device/prioritize", {
    station_id: stationId,
    hours: 1,
    dry_run: state.dryRun,
  });
}

/* Dialog Forms */
function openRenameDialog(stationId, currentName) {
  openDialog({
    icon: "edit",
    title: "Rename device",
    bodyHtml: `<label class="field"><span class="field-label">Device name</span><input id="dlg-rename-val" class="outlined-input" value="${esc(currentName)}" /></label>`,
    actions: [
      { label: "Cancel", cls: "btn-text", onClick: closeDialog },
      { label: state.dryRun ? "Preview rename" : "Save", cls: "btn-filled", onClick: async () => {
        const name = document.getElementById("dlg-rename-val").value.trim();
        closeDialog();
        await runAction("Rename device", "/api/actions/device/rename", { station_id: stationId, name, dry_run: state.dryRun }, { refreshAfter: true });
      }},
    ],
  });
}

function openStaticIpDialog(stationId = "", suggestedIp = "", name = "") {
  const options = state.devices.map((d) =>
    `<option value="${esc(d.id)}" ${d.id === stationId ? "selected" : ""}>${esc(d.friendlyName || d.id)} (${esc(d.ipAddress || "no IP")})</option>`
  ).join("");
  openDialog({
    icon: "pin_drop",
    title: name ? `Static IP for ${name}` : "Add DHCP reservation",
    bodyHtml: `
      <label class="field"><span class="field-label">Device</span>
        <select id="dlg-sip-station" class="outlined-input">${options}</select>
      </label>
      <label class="field"><span class="field-label">Reserved IPv4 address</span>
        <input id="dlg-sip-ip" class="outlined-input" value="${esc(suggestedIp)}" placeholder="192.168.86.50" />
      </label>
    `,
    actions: [
      { label: "Cancel", cls: "btn-text", onClick: closeDialog },
      { label: state.dryRun ? "Preview" : "Save", cls: "btn-filled", onClick: async () => {
        const sid = document.getElementById("dlg-sip-station").value;
        const ip = document.getElementById("dlg-sip-ip").value.trim();
        closeDialog();
        await runAction("Static IP", "/api/actions/static-ip", { station_id: sid, ip_address: ip, remove: false, dry_run: state.dryRun, wait: !state.dryRun }, { refreshAfter: true });
      }},
    ],
  });
}

async function removeStaticIp(stationId, name) {
  if (!state.dryRun) {
    const ok = await confirmAction({
      icon: "pin_drop",
      title: `Remove reservation for ${name}?`,
      message: "The device will revert to dynamic DHCP addressing on its next lease renewal.",
      confirmLabel: "Remove",
      danger: true,
    });
    if (!ok) return;
  }
  await runAction("Remove static IP", "/api/actions/static-ip", { station_id: stationId, remove: true, dry_run: state.dryRun, wait: !state.dryRun }, { refreshAfter: true });
}

function openPortForwardDialog() {
  openDialog({
    icon: "swap_horiz",
    title: "Add port forwarding rule",
    bodyHtml: `
      <label class="field"><span class="field-label">Target LAN IPv4</span><input id="dlg-pf-ip" class="outlined-input" placeholder="192.168.86.20" /></label>
      <div class="three-col">
        <label class="field"><span class="field-label">WAN start</span><input id="dlg-pf-ws" type="number" class="outlined-input" placeholder="51820" /></label>
        <label class="field"><span class="field-label">WAN end</span><input id="dlg-pf-we" type="number" class="outlined-input" placeholder="51820" /></label>
        <label class="field"><span class="field-label">LAN start</span><input id="dlg-pf-ls" type="number" class="outlined-input" placeholder="51820" /></label>
      </div>
      <label class="field"><span class="field-label">Protocol</span>
        <select id="dlg-pf-proto" class="outlined-input">
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
          <option value="both">TCP &amp; UDP</option>
        </select>
      </label>
    `,
    actions: [
      { label: "Cancel", cls: "btn-text", onClick: closeDialog },
      { label: state.dryRun ? "Preview" : "Create rule", cls: "btn-filled", onClick: async () => {
        const ws = Number(document.getElementById("dlg-pf-ws").value);
        const we = Number(document.getElementById("dlg-pf-we").value || ws);
        const ls = Number(document.getElementById("dlg-pf-ls").value || ws);
        const ip = document.getElementById("dlg-pf-ip").value.trim();
        const protocol = document.getElementById("dlg-pf-proto").value;
        closeDialog();
        await runAction("Port forward", "/api/actions/port-forward", { ip, wan_start: ws, wan_end: we, lan_start: ls, protocol, dry_run: state.dryRun, wait: !state.dryRun });
      }},
    ],
  });
}

function openLabelDialog() {
  openDialog({
    icon: "label",
    title: "Create device label",
    bodyHtml: `
      <label class="field"><span class="field-label">Label name</span><input id="dlg-lbl-name" class="outlined-input" placeholder="Kids Devices" /></label>
      <label class="field"><span class="field-label">Station IDs (comma-separated, optional)</span><input id="dlg-lbl-sids" class="outlined-input" /></label>
    `,
    actions: [
      { label: "Cancel", cls: "btn-text", onClick: closeDialog },
      { label: state.dryRun ? "Preview" : "Create", cls: "btn-filled", onClick: async () => {
        const name = document.getElementById("dlg-lbl-name").value.trim();
        const station_ids = document.getElementById("dlg-lbl-sids").value.split(",").map((x) => x.trim()).filter(Boolean);
        closeDialog();
        await runAction("Create label", "/api/actions/labels", { action: "create", name, station_ids, dry_run: state.dryRun }, { refreshAfter: true });
      }},
    ],
  });
}

async function deleteLabel(id, name) {
  if (!state.dryRun) {
    const ok = await confirmAction({
      icon: "delete",
      title: `Delete label "${name}"?`,
      message: "This removes the device group label without affecting the devices themselves.",
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
  }
  await runAction(`Delete label ${name}`, "/api/actions/labels", { action: "delete", id, dry_run: state.dryRun, wait: !state.dryRun }, { refreshAfter: true });
}

/* Wire DOM Events */
document.addEventListener("DOMContentLoaded", () => {
  try {
    const saved = localStorage.getItem("gwifi_theme");
    if (saved) applyTheme(saved);
  } catch { /* ignore */ }

  document.querySelectorAll(".nav-item").forEach((el) => {
    el.addEventListener("click", () => switchTab(el.dataset.tab));
  });
  document.getElementById("btn-mobile-menu").addEventListener("click", () => {
    document.getElementById("nav-drawer").classList.toggle("open");
  });
  document.getElementById("btn-theme-toggle").addEventListener("click", toggleTheme);
  document.getElementById("btn-refresh").addEventListener("click", loadAll);
  document.getElementById("btn-open-inspector").addEventListener("click", openInspector);
  document.getElementById("btn-open-auth").addEventListener("click", openAuthDialog);
  document.getElementById("btn-reload-devices").addEventListener("click", loadDevices);

  document.getElementById("btn-dry-run-toggle").addEventListener("click", () => {
    state.dryRun = !state.dryRun;
    updateDryRunChip();
    showSnackbar(state.dryRun ? "Dry-run mode ON — changes preview only" : "Dry-run mode OFF — changes apply live");
  });

  document.getElementById("btn-toggle-macs").addEventListener("click", async (e) => {
    state.includeMacs = !state.includeMacs;
    e.currentTarget.classList.toggle("selected", state.includeMacs);
    e.currentTarget.setAttribute("aria-pressed", String(state.includeMacs));
    await loadDevices();
  });

  document.querySelectorAll("#device-filter-chips .filter-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.deviceFilter = chip.dataset.filter;
      document.querySelectorAll("#device-filter-chips .filter-chip").forEach((c) => c.classList.toggle("selected", c === chip));
      renderDevices();
    });
  });

  document.querySelectorAll("#usage-period-group .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.usagePeriod = btn.dataset.period;
      document.querySelectorAll("#usage-period-group .seg-btn").forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      renderUsage();
    });
  });

  document.querySelectorAll("#dns-mode-group .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => setDnsModeUI(btn.dataset.dnsMode));
  });
  document.querySelectorAll("#wan-mode-group .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => setWanModeUI(btn.dataset.wanMode));
  });
  document.querySelectorAll("#sch-days-chips .filter-chip").forEach((chip) => {
    chip.addEventListener("click", () => chip.classList.toggle("selected"));
  });

  const searchInp = document.getElementById("global-search");
  const clearBtn = document.getElementById("btn-clear-search");
  searchInp.addEventListener("input", () => {
    state.searchQuery = searchInp.value;
    clearBtn.classList.toggle("hidden", !state.searchQuery);
    if (state.searchQuery.trim()) switchTab("devices");
    renderDevices();
  });
  clearBtn.addEventListener("click", () => {
    searchInp.value = "";
    state.searchQuery = "";
    clearBtn.classList.add("hidden");
    renderDevices();
  });

  updateDryRunChip();
  if (window.gwifiDesktop) {
    document.documentElement.classList.add("is-electron", `platform-${window.gwifiDesktop.platform || "win32"}`);
    const currentTheme = document.documentElement.getAttribute("data-theme") || "light";
    if (typeof window.gwifiDesktop.setTheme === "function") {
      try { window.gwifiDesktop.setTheme(currentTheme); } catch { /* ignore */ }
    }
    if (typeof window.gwifiDesktop.onTrayAction === "function") {
      window.gwifiDesktop.onTrayAction((action) => {
        if (action === "speedtest-wan") runSpeedtestAction("wan");
        else if (action === "speedtest-mesh") runSpeedtestAction("mesh");
        else if (action === "open-inspector") openInspector();
        else if (action === "refresh") loadAll();
      });
    }
    if (typeof window.gwifiDesktop.onUpdateStatus === "function") {
      window.gwifiDesktop.onUpdateStatus((info) => {
        if (!info) return;
        if (info.status === "available") {
          openDialog({
            icon: "system_update",
            title: `Update available (v${info.version})`,
            bodyHtml: `<p style="margin:0">A new version of gwifi is available on GitHub Releases. Download and install it now?</p>`,
            actions: [
              { label: "Later", cls: "btn-text", onClick: closeDialog },
              { label: "Download & install", cls: "btn-filled", onClick: () => { closeDialog(); window.gwifiDesktop.installUpdate(); } },
            ],
          });
        } else if (info.status === "message" && info.message) {
          showSnackbar(info.message);
        }
      });
    }
    if (typeof window.gwifiDesktop.getApiToken === "function") {
      window.gwifiDesktop.getApiToken().then((tok) => {
        state.apiToken = tok || "";
        bootstrap();
      }).catch(() => bootstrap());
      return;
    }
  }
  bootstrap();
});
