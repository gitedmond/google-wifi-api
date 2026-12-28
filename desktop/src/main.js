"use strict";

const { app, BrowserWindow, Menu, Tray, dialog, ipcMain, nativeTheme, session, shell } = require("electron");
const { execFileSync, spawn } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const args = process.argv.slice(1);
const isDemo = args.includes("--demo");
const isSmokeTest = args.includes("--smoke-test");

const APP_TITLE = "gwifi";
const PREFS_FILE = () => path.join(app.getPath("userData"), "desktop-prefs.json");
const ASSETS_DIR = path.resolve(__dirname, "..", "assets");
const ICON_PATH = path.join(
  ASSETS_DIR,
  process.platform === "win32" ? "icon.ico" : "icon.png"
);
const TRAY_ICON_PATH = path.join(ASSETS_DIR, "tray-icon.png");

const TITLEBAR_COLORS = {
  light: { color: "#f0f4f9", symbolColor: "#1f1f1f", height: 48 },
  dark: { color: "#1e1f20", symbolColor: "#e3e3e3", height: 48 },
};

const apiToken = crypto.randomBytes(32).toString("hex");

let prefs = { minimizeToTray: false };
let sidecarProc = null;
let sidecarUrl = null;
let mainWin = null;
let splashWin = null;
let tray = null;
let isQuitting = false;
let autoUpdater = null;

function loadPrefs() {
  try {
    const file = PREFS_FILE();
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, "utf-8"));
      if (parsed && typeof parsed === "object") {
        prefs = { minimizeToTray: Boolean(parsed.minimizeToTray) };
      }
    }
  } catch {
    prefs = { minimizeToTray: false };
  }
}

function savePrefs() {
  try {
    const file = PREFS_FILE();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(prefs, null, 2), "utf-8");
  } catch {
    // non-fatal
  }
}

function resolveSidecarCommand() {
  const cliFlags = ["--host", "127.0.0.1", "--port", "0"];
  if (isDemo) cliFlags.push("--demo");

  if (app.isPackaged) {
    const binName = process.platform === "win32" ? "gwifi-server.exe" : "gwifi-server";
    const binPath = path.join(process.resourcesPath, "bin", binName);
    return { cmd: binPath, args: cliFlags, cwd: path.dirname(binPath) };
  }

  const repoRoot = path.resolve(__dirname, "..", "..");
  const venvPython =
    process.platform === "win32"
      ? path.join(repoRoot, ".venv", "Scripts", "python.exe")
      : path.join(repoRoot, ".venv", "bin", "python");
  const pyCmd = fs.existsSync(venvPython) ? venvPython : "python";
  return {
    cmd: pyCmd,
    args: ["-m", "gwifi.server", ...cliFlags],
    cwd: repoRoot,
  };
}

function stopSidecar() {
  if (!sidecarProc) return;
  const proc = sidecarProc;
  sidecarProc = null;
  if (proc.exitCode !== null || proc.killed) return;
  try {
    if (process.platform === "win32" && proc.pid) {
      execFileSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
    } else {
      proc.kill("SIGTERM");
    }
  } catch {
    try {
      proc.kill();
    } catch {
      // already exited
    }
  }
}

function startSidecar() {
  const { cmd, args: spawnArgs, cwd } = resolveSidecarCommand();

  if (app.isPackaged && !fs.existsSync(cmd)) {
    return Promise.reject(new Error(`Bundled backend binary not found: ${cmd}`));
  }

  return new Promise((resolve, reject) => {
    const proc = spawn(cmd, spawnArgs, {
      cwd,
      env: { ...process.env, GWIFI_UI_TOKEN: apiToken },
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    sidecarProc = proc;

    let stdoutBuf = "";
    let stderrBuf = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(
        new Error(
          `Timed out waiting for gwifi backend to start.${stderrBuf ? `\n\n${stderrBuf.trim()}` : ""}`
        )
      );
    }, 25000);

    proc.stdout.on("data", (chunk) => {
      stdoutBuf += chunk.toString("utf-8");
      const lines = stdoutBuf.split(/\r?\n/);
      stdoutBuf = lines.pop() || "";
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg && msg.ready && msg.url) {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              resolve(String(msg.url));
            }
          }
        } catch {
          // ignore non-JSON stdout lines
        }
      }
    });

    proc.stderr.on("data", (chunk) => {
      stderrBuf += chunk.toString("utf-8");
      if (stderrBuf.length > 4000) stderrBuf = stderrBuf.slice(-4000);
    });

    proc.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    proc.on("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(
        new Error(
          `gwifi backend exited unexpectedly (code ${code}).${stderrBuf ? `\n\n${stderrBuf.trim()}` : ""}`
        )
      );
    });
  });
}

function createSplashWindow() {
  splashWin = new BrowserWindow({
    width: 400,
    height: 280,
    frame: false,
    transparent: true,
    resizable: false,
    center: true,
    alwaysOnTop: true,
    skipTaskbar: false,
    icon: fs.existsSync(ICON_PATH) ? ICON_PATH : undefined,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  splashWin.loadFile(path.join(__dirname, "splash.html"));
  splashWin.on("closed", () => {
    splashWin = null;
  });
}

function getTitleBarOptions() {
  const isDark = nativeTheme.shouldUseDarkColors;
  return isDark ? TITLEBAR_COLORS.dark : TITLEBAR_COLORS.light;
}

function createMainWindow(url) {
  const isMac = process.platform === "darwin";
  const winOpts = {
    title: APP_TITLE,
    width: 1280,
    height: 840,
    minWidth: 960,
    minHeight: 640,
    show: false,
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#1e1f20" : "#f0f4f9",
    icon: fs.existsSync(ICON_PATH) ? ICON_PATH : undefined,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  };

  if (isMac) {
    winOpts.titleBarStyle = "hiddenInset";
    winOpts.trafficLightPosition = { x: 16, y: 22 };
  } else {
    winOpts.titleBarStyle = "hidden";
    winOpts.titleBarOverlay = getTitleBarOptions();
  }

  mainWin = new BrowserWindow(winOpts);
  mainWin.removeMenu();

  mainWin.webContents.setWindowOpenHandler(({ url: targetUrl }) => {
    if (/^https?:\/\//i.test(targetUrl)) {
      shell.openExternal(targetUrl);
    }
    return { action: "deny" };
  });

  mainWin.on("close", (event) => {
    if (!isQuitting && !isSmokeTest && prefs.minimizeToTray) {
      event.preventDefault();
      mainWin.hide();
    }
  });

  mainWin.on("closed", () => {
    mainWin = null;
  });

  mainWin.once("ready-to-show", () => {
    if (splashWin) {
      splashWin.close();
      splashWin = null;
    }
    if (!isSmokeTest) {
      mainWin.show();
    }
  });

  return mainWin.loadURL(url);
}

function sendToMain(channel, payload) {
  if (mainWin && !mainWin.isDestroyed()) {
    if (!mainWin.isVisible()) mainWin.show();
    mainWin.focus();
    mainWin.webContents.send(channel, payload);
  }
}

function rebuildTrayMenu() {
  if (!tray) return;
  const menu = Menu.buildFromTemplate([
    {
      label: "Show gwifi",
      click: () => {
        if (mainWin) {
          mainWin.show();
          mainWin.focus();
        }
      },
    },
    { type: "separator" },
    {
      label: "Test Internet Speed",
      click: () => sendToMain("tray:action", "speedtest-wan"),
    },
    {
      label: "Test Mesh Speed",
      click: () => sendToMain("tray:action", "speedtest-mesh"),
    },
    {
      label: "API Inspector",
      click: () => sendToMain("tray:action", "open-inspector"),
    },
    { type: "separator" },
    {
      label: "Minimize to tray on close",
      type: "checkbox",
      checked: prefs.minimizeToTray,
      click: (item) => {
        prefs.minimizeToTray = Boolean(item.checked);
        savePrefs();
      },
    },
    {
      label: "Check for Updates",
      click: () => checkForUpdates(true),
    },
    { type: "separator" },
    {
      label: "Quit gwifi",
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(menu);
}

function createTray() {
  if (!fs.existsSync(TRAY_ICON_PATH)) return;
  tray = new Tray(TRAY_ICON_PATH);
  tray.setToolTip("gwifi — Google Wifi Control Panel");
  tray.on("click", () => {
    if (!mainWin) return;
    if (mainWin.isVisible()) {
      mainWin.focus();
    } else {
      mainWin.show();
      mainWin.focus();
    }
  });
  rebuildTrayMenu();
}

function setupAutoUpdater() {
  if (!app.isPackaged || isSmokeTest) return;
  try {
    ({ autoUpdater } = require("electron-updater"));
  } catch {
    return;
  }
  autoUpdater.autoDownload = false;
  autoUpdater.on("update-available", (info) => {
    if (mainWin && !mainWin.isDestroyed()) {
      mainWin.webContents.send("update:status", { status: "available", version: info.version });
    }
  });
  autoUpdater.on("update-downloaded", () => {
    autoUpdater.quitAndInstall();
  });
  autoUpdater.on("error", () => {
    // silently ignore offline/rate-limit background update checks
  });
  setTimeout(() => checkForUpdates(false), 6000);
}

async function checkForUpdates(userInitiated) {
  if (!app.isPackaged || !autoUpdater) {
    if (userInitiated) {
      sendToMain("update:status", {
        status: "message",
        message: "Update checks are available in packaged release builds.",
      });
    }
    return;
  }
  try {
    const result = await autoUpdater.checkForUpdates();
    if (userInitiated && result && result.updateInfo && result.updateInfo.version === app.getVersion()) {
      sendToMain("update:status", {
        status: "message",
        message: `You are on the latest version (v${app.getVersion()}).`,
      });
    }
  } catch {
    if (userInitiated) {
      sendToMain("update:status", {
        status: "message",
        message: "Could not reach GitHub Releases to check for updates.",
      });
    }
  }
}

function registerIpc() {
  ipcMain.handle("app:get-api-token", () => apiToken);

  ipcMain.handle("app:set-theme", (_event, theme) => {
    const next = theme === "dark" ? "dark" : "light";
    nativeTheme.themeSource = next;
    if (mainWin && !mainWin.isDestroyed() && process.platform !== "darwin") {
      try {
        mainWin.setTitleBarOverlay(TITLEBAR_COLORS[next]);
      } catch {
        // unsupported on older Linux DEs
      }
    }
    return next;
  });

  ipcMain.handle("app:check-updates", async () => {
    await checkForUpdates(true);
    return { ok: true };
  });

  ipcMain.handle("app:install-update", async () => {
    if (autoUpdater) {
      try {
        await autoUpdater.downloadUpdate();
      } catch {
        sendToMain("update:status", { status: "message", message: "Failed to download update." });
      }
    }
    return { ok: true };
  });

  ipcMain.handle("auth:google-signin", () => {
    return new Promise((resolve) => {
      const partition = "temp:google-auth";
      const authSession = session.fromPartition(partition);
      let settled = false;
      let capturedEmail = "";

      const finish = async (result) => {
        if (settled) return;
        settled = true;
        try {
          authSession.cookies.removeListener("changed", onCookieChanged);
        } catch {
          // ignore
        }
        try {
          await authSession.clearStorageData();
        } catch {
          // ignore
        }
        if (authWin && !authWin.isDestroyed()) {
          authWin.close();
        }
        resolve(result);
      };

      const sniffEmail = async () => {
        if (capturedEmail || !authWin || authWin.isDestroyed()) return;
        try {
          const found = await authWin.webContents.executeJavaScript(
            `(() => {
              const inp = document.querySelector('input[type="email"]');
              if (inp && inp.value && inp.value.includes('@')) return inp.value.trim();
              const el = document.querySelector('[data-email]');
              if (el) {
                const v = el.getAttribute('data-email');
                if (v && v.includes('@')) return v.trim();
              }
              return '';
            })()`,
            true
          );
          if (typeof found === "string" && found.includes("@")) {
            capturedEmail = found;
          }
        } catch {
          // ignore cross-frame/navigation races
        }
      };

      const onCookieChanged = (_event, cookie, _cause, removed) => {
        if (removed || settled) return;
        const domain = String(cookie.domain || "");
        if (
          cookie.name === "oauth_token" &&
          cookie.value &&
          (domain.includes("google.com") || domain.includes("googleusercontent.com"))
        ) {
          finish({ ok: true, oauth_token: cookie.value, email: capturedEmail });
        }
      };

      const authWin = new BrowserWindow({
        title: "Sign in with Google — gwifi",
        width: 500,
        height: 680,
        parent: mainWin || undefined,
        modal: Boolean(mainWin),
        autoHideMenuBar: true,
        icon: fs.existsSync(ICON_PATH) ? ICON_PATH : undefined,
        webPreferences: {
          partition,
          contextIsolation: true,
          nodeIntegration: false,
          sandbox: true,
        },
      });
      authWin.removeMenu();

      authSession.cookies.on("changed", onCookieChanged);
      authWin.webContents.on("did-navigate", sniffEmail);
      authWin.webContents.on("did-finish-load", sniffEmail);
      authWin.on("closed", () => {
        if (!settled) finish({ ok: false, cancelled: true });
      });

      authWin.loadURL("https://accounts.google.com/EmbeddedSetup").catch((err) => {
        finish({ ok: false, error: err.message });
      });
    });
  });
}

async function runSmokeTest() {
  const ok = await mainWin.webContents.executeJavaScript(
    `(() => ({
      title: document.title,
      hasOverview: Boolean(document.getElementById('tab-overview')),
      isElectron: Boolean(window.gwifiDesktop && window.gwifiDesktop.isElectron),
    }))()`
  );
  if (!ok || ok.title !== "Google Wifi" || !ok.hasOverview || !ok.isElectron) {
    throw new Error(`Smoke test assertion failed: ${JSON.stringify(ok)}`);
  }
  console.log("SMOKE_TEST_OK", JSON.stringify(ok));
}

if (!isSmokeTest) {
  const gotLock = app.requestSingleInstanceLock();
  if (!gotLock) {
    app.quit();
  } else {
    app.on("second-instance", () => {
      if (mainWin) {
        if (mainWin.isMinimized()) mainWin.restore();
        mainWin.show();
        mainWin.focus();
      }
    });
  }
}

app.whenReady().then(async () => {
  loadPrefs();
  registerIpc();
  if (!isSmokeTest) {
    createSplashWindow();
  }

  try {
    sidecarUrl = await startSidecar();
    await createMainWindow(sidecarUrl);

    if (isSmokeTest) {
      await new Promise((r) => setTimeout(r, 800));
      await runSmokeTest();
      isQuitting = true;
      stopSidecar();
      app.exit(0);
      return;
    }

    createTray();
    setupAutoUpdater();
  } catch (err) {
    stopSidecar();
    if (splashWin) {
      splashWin.close();
      splashWin = null;
    }
    if (isSmokeTest) {
      console.error("SMOKE_TEST_FAILED:", err);
      app.exit(1);
      return;
    }
    dialog.showErrorBox("gwifi could not start", String(err.message || err));
    isQuitting = true;
    app.quit();
  }
});

app.on("before-quit", () => {
  isQuitting = true;
  stopSidecar();
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin" || isQuitting || !prefs.minimizeToTray) {
    isQuitting = true;
    stopSidecar();
    app.quit();
  }
});

app.on("activate", () => {
  if (mainWin) {
    mainWin.show();
    mainWin.focus();
  } else if (sidecarUrl) {
    createMainWindow(sidecarUrl);
  }
});
