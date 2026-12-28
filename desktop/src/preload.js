"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld(
  "gwifiDesktop",
  Object.freeze({
    isElectron: true,
    platform: process.platform,
    getApiToken: () => ipcRenderer.invoke("app:get-api-token"),
    setTheme: (theme) => ipcRenderer.invoke("app:set-theme", theme),
    startGoogleSignIn: () => ipcRenderer.invoke("auth:google-signin"),
    checkForUpdates: () => ipcRenderer.invoke("app:check-updates"),
    installUpdate: () => ipcRenderer.invoke("app:install-update"),
    onTrayAction: (callback) => {
      const listener = (_event, action) => callback(action);
      ipcRenderer.on("tray:action", listener);
      return () => ipcRenderer.removeListener("tray:action", listener);
    },
    onUpdateStatus: (callback) => {
      const listener = (_event, info) => callback(info);
      ipcRenderer.on("update:status", listener);
      return () => ipcRenderer.removeListener("update:status", listener);
    },
  })
);
