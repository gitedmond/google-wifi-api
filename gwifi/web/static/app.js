const state = {
  devices: [],
  pauses: {},
  staticIps: {},
  overview: null,
  health: null,
};

function apiHeaders() {
  const headers = { "Content-Type": "application/json" };
  const tok = document.getElementById("ui-token-input").value.trim();
  if (tok) headers["X-GWIFI-Token"] = tok;
  return headers;
}

async function apiFetch(url, options = {}) {
  const resp = await fetch(url, { ...options, headers: { ...apiHeaders(), ...(options.headers || {}) } });
  const text = await resp.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  if (!resp.ok) {
    throw new Error(data.detail || `HTTP ${resp.status}`);
  }
  return data;
}

function showOutput(label, data) {
  const pre = document.getElementById("action-output");
  pre.textContent = `[${new Date().toLocaleTimeString()}] ${label}\n` + JSON.stringify(data, null, 2);
}

function clearOutput() {
  document.getElementById("action-output").textContent = "Cleared.";
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function fmtMbps(bps) {
  const num = Number(bps || 0);
  if (!num || Number.isNaN(num)) return "0.0 Mbps";
  return `${(num / 1_000_000).toFixed(1)} Mbps`;
}

function csvList(id) {
  return document.getElementById(id).value.split(",").map((x) => x.trim()).filter(Boolean);
}

function switchTab(tab) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === `tab-${tab}`));
  const titles = {
    overview: "Overview",
    devices: "Devices",
    network: "Advanced Network",
    wifi: "Wi-Fi & Guest",
    family: "Family & Privacy",
    system: "System & Speed",
  };
  document.getElementById("page-title").textContent = titles[tab] || tab;
}

async function init() {
  document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.getElementById("btn-refresh").addEventListener("click", loadAll);
  document.getElementById("btn-reload-devices").addEventListener("click", loadDevices);
  document.getElementById("toggle-macs").addEventListener("change", loadDevices);
  document.getElementById("device-search").addEventListener("input", renderDevices);
  document.getElementById("btn-open-auth").addEventListener("click", () => document.getElementById("auth-modal").classList.remove("hidden"));
  document.getElementById("btn-close-auth").addEventListener("click", () => document.getElementById("auth-modal").classList.add("hidden"));
  document.getElementById("btn-submit-auth").addEventListener("click", submitAuth);

  try {
    state.health = await apiFetch("/api/health");
    document.getElementById("version-badge").textContent = `gwifi v${state.health.version}`;
    const pill = document.getElementById("mode-pill");
    if (state.health.demo) {
      pill.textContent = "Demo Mode";
      pill.className = "pill warn";
    } else if (state.health.configured) {
      pill.textContent = "Connected";
      pill.className = "pill ok";
    } else {
      pill.textContent = "Not Signed In";
      pill.className = "pill err";
      document.getElementById("auth-modal").classList.remove("hidden");
    }
    if (state.health.auth_required) {
      document.getElementById("ui-token-input").classList.remove("hidden");
    }
    if (state.health.configured) await loadAll();
  } catch (err) {
    showOutput("Health Error", { error: err.message });
  }
}

async function loadAll() {
  await Promise.allSettled([loadOverview(), loadDevices(), loadUsage(), loadSystem()]);
}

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
    const wanRaw = data.status?.wanConnectionStatus;
    const wanOnline = typeof wanRaw === "string"
      ? wanRaw.toUpperCase().includes("ONLINE")
      : Boolean(wanRaw?.online);
    const wanLabel = typeof wanRaw === "string" ? wanRaw.replace(/^WAN_/, "") : (wanOnline ? "ONLINE" : "OFFLINE");
    const traffic = data.metrics?.groupTraffic || {};
    const aps = grp.accessPoints || [];

    document.getElementById("kpi-grid").innerHTML = [
      ["WAN Status", wanLabel],
      ["Down / Up", `${fmtMbps(traffic.receiveSpeedBps)} / ${fmtMbps(traffic.transmitSpeedBps)}`],
      ["Mesh Nodes", `${aps.length} AP(s)`],
      ["Primary SSID", wlan.privateSsid || "—"],
    ].map(([l, v]) => `<div class="kpi"><div class="kpi-label">${esc(l)}</div><div class="kpi-val">${esc(v)}</div></div>`).join("");

    const apStatuses = Object.fromEntries((data.status?.apStatuses || []).map((s) => [s.apId, s]));
    document.getElementById("ap-list").innerHTML = aps.map((ap) => {
      const p = ap.accessPointProperties || {};
      const name = ap.accessPointSettings?.accessPointOtherSettings?.apName || ap.id;
      const role = p.isGroupRoot ? "Root" : "Mesh Leaf";
      const stRaw = apStatuses[ap.id]?.apState || "UNKNOWN";
      const st = String(stRaw).replace(/^AP_/, "");
      const cls = st === "ONLINE" ? "ok" : "warn";
      return `<div class="ap-item">
        <div class="ap-top"><strong>${esc(name)}</strong><span class="pill ${cls}">${esc(st)}</span></div>
        <div class="muted small">${esc(role)} · ${esc(p.ipAddress || "?")} · FW ${esc(p.firmwareVersion || "?")}</div>
      </div>`;
    }).join("") || '<div class="muted">No APs found.</div>';

    const guestOn = Boolean(guest.enabled ?? guest.guestWirelessEnabled ?? wlan.guestEnabled);
    const wpa3On = Boolean(wpa3.enabled ?? wlan.wpa3Enabled);
    const ipv6On = Boolean(wanCfg.ipv6Enabled ?? lan.ipv6Enabled);
    const upnpOn = Boolean(wanCfg.upnpEnabled ?? lan.upnpEnabled);
    document.getElementById("config-summary").innerHTML = [
      ["DNS Mode", `${dns.dnsMode || "?"} (${(dns.servers || []).join(", ") || "auto"})`],
      ["LAN Subnet", `${lan.ipAddress || "?"} / ${lan.netmask || "?"}`],
      ["DHCP Pool", `${lan.dhcpPoolBegin || "?"} – ${lan.dhcpPoolEnd || "?"}`],
      ["IPv6 / UPnP", `IPv6: ${ipv6On ? "On" : "Off"} · UPnP: ${upnpOn ? "On" : "Off"}`],
      ["WPA3", wpa3On ? "Enabled" : "Disabled"],
      ["Guest Wi-Fi", guestOn ? (guest.guestSsid || wlan.guestSsid || "On") : "Disabled"],
    ].map(([k, v]) => `<div class="cfg-item"><div class="kpi-label">${esc(k)}</div><div>${esc(v)}</div></div>`).join("");

    if (data.local_status) {
      document.getElementById("local-status-pre").textContent = JSON.stringify(data.local_status, null, 2);
    }
    if (wlan.privateSsid && !document.getElementById("wifi-ssid").value) {
      document.getElementById("wifi-ssid").value = wlan.privateSsid;
    }
    if (lan.ipAddress && !document.getElementById("lan-ip").value) {
      document.getElementById("lan-ip").value = lan.ipAddress;
      document.getElementById("lan-mask").value = lan.netmask || "255.255.255.0";
      document.getElementById("lan-start").value = lan.dhcpPoolBegin || "";
      document.getElementById("lan-end").value = lan.dhcpPoolEnd || "";
    }
  } catch (err) {
    showOutput("Overview Error", { error: err.message });
  }
}

async function loadUsage() {
  try {
    const data = await apiFetch("/api/usage");
    const u = data.usage || {};
    const maxGb = Math.max(u.day?.total_gb || 0, u.week?.total_gb || 0, u.month?.total_gb || 0, 1);
    document.getElementById("usage-bars").innerHTML = ["day", "week", "month"].map((p) => {
      const b = u[p] || { tx_gb: 0, rx_gb: 0, total_gb: 0 };
      const pct = Math.min(100, Math.round((b.total_gb / maxGb) * 100));
      return `<div class="bar-wrap">
        <div class="bar-meta"><strong style="text-transform:capitalize">${p}</strong><span>${b.total_gb} GB (↓ ${b.rx_gb} / ↑ ${b.tx_gb})</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
      </div>`;
    }).join("");
  } catch (err) {
    document.getElementById("usage-bars").innerHTML = `<div class="muted">${esc(err.message)}</div>`;
  }
}

async function loadDevices() {
  try {
    const macs = document.getElementById("toggle-macs").checked;
    const data = await apiFetch(`/api/devices?macs=${macs ? "true" : "false"}`);
    state.devices = data.stations || [];
    state.pauses = data.pauses || {};
    state.staticIps = data.static_ips || {};
    renderDevices();
  } catch (err) {
    showOutput("Devices Error", { error: err.message });
  }
}

function renderDevices() {
  const q = document.getElementById("device-search").value.trim().toLowerCase();
  const rows = state.devices.filter((s) => {
    const blob = `${s.friendlyName || ""} ${s.ipAddress || ""} ${s.wirelessBand || ""} ${s.id || ""} ${s.macAddress || ""}`.toLowerCase();
    return !q || blob.includes(q);
  });
  document.getElementById("devices-tbody").innerHTML = rows.map((s) => {
    const paused = Boolean(state.pauses[s.id]);
    const stIp = state.staticIps[s.id] || "—";
    const statusPill = paused
      ? '<span class="pill warn">Paused</span>'
      : (s.connected ? '<span class="pill ok">Online</span>' : '<span class="pill">Offline</span>');
    return `<tr>
      <td><strong>${esc(s.friendlyName || "unnamed")}</strong><div class="muted small">${esc(s.id)}${s.macAddress ? " · " + esc(s.macAddress) : ""}</div></td>
      <td>${esc(s.ipAddress || "—")}</td>
      <td>${esc(s.wirelessBand || "—")}</td>
      <td>${statusPill}</td>
      <td>${esc(stIp)}</td>
      <td><div class="row">
        <button class="btn btn-ghost btn-sm" onclick="quickPause('${esc(s.id)}', ${!paused})">${paused ? "Resume" : "Pause"}</button>
        <button class="btn btn-ghost btn-sm" onclick="quickPrioritize('${esc(s.id)}')">Prioritize</button>
        <button class="btn btn-ghost btn-sm" onclick="quickRename('${esc(s.id)}', '${esc(s.friendlyName || "")}')">Rename</button>
      </div></td>
    </tr>`;
  }).join("") || '<tr><td colspan="6" class="muted">No matching devices.</td></tr>';
}

async function loadSystem() {
  try {
    const [ota, mr] = await Promise.all([apiFetch("/api/firmware/ota"), apiFetch("/api/mesh-results")]);
    document.getElementById("ota-box").innerHTML = `<span class="pill ok">${esc(ota.status || "OK")}</span> ${esc(ota.title || "")} ${esc(ota.subtitle || "")}`;
    const results = mr.results || [];
    document.getElementById("mesh-results-box").innerHTML = results.length
      ? results.map((r) => `<div><strong>${esc(r.client_ap_id)}</strong>: ${esc(r.receive_mbps)} Mbps</div>`).join("")
      : "No recent mesh speed results.";
  } catch (err) {
    document.getElementById("ota-box").textContent = err.message;
  }
}

async function submitAuth() {
  try {
    const data = await apiFetch("/api/auth/exchange", {
      method: "POST",
      body: JSON.stringify({
        email: document.getElementById("auth-email").value.trim(),
        oauth_token: document.getElementById("auth-token").value.trim(),
      }),
    });
    showOutput("Signed In", data);
    document.getElementById("auth-modal").classList.add("hidden");
    await init();
  } catch (err) {
    showOutput("Sign-In Error", { error: err.message });
  }
}

async function postAction(label, url, body, method = "POST") {
  try {
    const res = await apiFetch(url, { method, body: JSON.stringify(body) });
    showOutput(label, res);
  } catch (err) {
    showOutput(`${label} Error`, { error: err.message });
  }
}

function submitDns(dryRun) {
  postAction(`DNS (${dryRun ? "dry-run" : "apply"})`, "/api/actions/dns", {
    mode: document.getElementById("dns-mode").value,
    ipv4_servers: csvList("dns-v4"),
    ipv6_servers: csvList("dns-v6"),
    dry_run: dryRun,
    wait: !dryRun,
  });
}

function submitToggle(setting, enabled, dryRun) {
  if (!dryRun && !confirm(`Set ${setting} = ${enabled ? "ON" : "OFF"} on your router?`)) return;
  postAction(`Toggle ${setting}`, "/api/actions/toggle", { setting, enabled, dry_run: dryRun, wait: !dryRun });
}

function submitPortForward(dryRun) {
  postAction(`Port Forward (${dryRun ? "dry-run" : "apply"})`, "/api/actions/port-forward", {
    ip: document.getElementById("pf-ip").value.trim(),
    wan_start: Number(document.getElementById("pf-ws").value),
    wan_end: Number(document.getElementById("pf-we").value || document.getElementById("pf-ws").value),
    lan_start: Number(document.getElementById("pf-ls").value || document.getElementById("pf-ws").value),
    protocol: document.getElementById("pf-proto").value,
    dry_run: dryRun,
    wait: !dryRun,
  });
}

function toggleWanFields() {
  const mode = document.getElementById("wan-mode").value;
  document.getElementById("wan-pppoe-fields").classList.toggle("hidden", mode !== "pppoe");
  document.getElementById("wan-static-fields").classList.toggle("hidden", mode !== "static");
}

function submitWan(dryRun) {
  if (!dryRun && !confirm("Change router WAN configuration? This can disconnect internet access.")) return;
  postAction(`WAN (${dryRun ? "dry-run" : "apply"})`, "/api/actions/wan", {
    mode: document.getElementById("wan-mode").value,
    router_ip: document.getElementById("wan-router-ip").value.trim() || null,
    username: document.getElementById("wan-user").value.trim(),
    password: document.getElementById("wan-pass").value,
    ip_address: document.getElementById("wan-ip").value.trim(),
    netmask: document.getElementById("wan-mask").value.trim(),
    gateway: document.getElementById("wan-gw").value.trim(),
    dry_run: dryRun,
  });
}

function submitLan(dryRun) {
  if (!dryRun && !confirm("Change LAN subnet / DHCP pool? All LAN devices will reconnect.")) return;
  postAction(`LAN (${dryRun ? "dry-run" : "apply"})`, "/api/actions/lan", {
    ip_address: document.getElementById("lan-ip").value.trim(),
    netmask: document.getElementById("lan-mask").value.trim(),
    dhcp_pool_begin: document.getElementById("lan-start").value.trim(),
    dhcp_pool_end: document.getElementById("lan-end").value.trim(),
    dry_run: dryRun,
    wait: !dryRun,
  });
}

function submitWifi(dryRun) {
  if (!dryRun && !confirm("Update primary Wi-Fi SSID/password? All wireless clients will disconnect.")) return;
  postAction(`Primary Wi-Fi (${dryRun ? "dry-run" : "apply"})`, "/api/actions/wifi", {
    ssid: document.getElementById("wifi-ssid").value.trim(),
    psk: document.getElementById("wifi-psk").value,
    dry_run: dryRun,
    wait: !dryRun,
  });
}

function submitGuestWifi(dryRun) {
  postAction(`Guest Wi-Fi (${dryRun ? "dry-run" : "apply"})`, "/api/actions/guest-wifi", {
    enabled: document.getElementById("guest-enabled").checked,
    ssid: document.getElementById("guest-ssid").value.trim(),
    psk: document.getElementById("guest-psk").value,
    shared_station_ids: csvList("guest-shared"),
    dry_run: dryRun,
    wait: !dryRun,
  });
}

function submitPrivacy(dryRun) {
  postAction(`Privacy (${dryRun ? "dry-run" : "apply"})`, "/api/actions/privacy", {
    cloud_services: document.getElementById("priv-cloud").checked,
    anonymous_stats: document.getElementById("priv-anon").checked,
    nlos_stats: document.getElementById("priv-nlos").checked,
    dry_run: dryRun,
    wait: !dryRun,
  });
}

function submitSafeSearch(dryRun) {
  postAction(`SafeSearch (${dryRun ? "dry-run" : "apply"})`, "/api/actions/safe-search", {
    label_ids: csvList("ss-labels"),
    enabled: document.getElementById("ss-enabled").checked,
    create: document.getElementById("ss-create").checked,
    dry_run: dryRun,
  });
}

function submitSpeedtest(kind, dryRun) {
  postAction(`Speedtest ${kind}`, "/api/actions/speedtest", { kind, dry_run: dryRun, wait: !dryRun });
}

function submitReboot(apId, dryRun) {
  if (!dryRun && !confirm("Reboot mesh network now? Wi-Fi and LAN will drop for ~90-120s.")) return;
  postAction(`Reboot (${dryRun ? "dry-run" : "apply"})`, "/api/actions/reboot", { ap_id: apId, dry_run: dryRun });
}

function quickPause(stationId, paused) {
  postAction(`${paused ? "Pause" : "Resume"} ${stationId}`, "/api/actions/device/pause", {
    station_id: stationId,
    paused,
    dry_run: Boolean(state.health?.demo),
  });
}

function quickPrioritize(stationId) {
  postAction(`Prioritize ${stationId}`, "/api/actions/device/prioritize", {
    station_id: stationId,
    hours: 1,
    dry_run: Boolean(state.health?.demo),
  });
}

function quickRename(stationId, current) {
  const name = prompt("New device name:", current);
  if (!name) return;
  postAction(`Rename ${stationId}`, "/api/actions/device/rename", {
    station_id: stationId,
    name,
    dry_run: Boolean(state.health?.demo),
  });
}

document.addEventListener("DOMContentLoaded", init);
