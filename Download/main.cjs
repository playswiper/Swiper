const { app, BrowserWindow, Menu, shell, net, ipcMain } = require("electron");
const path = require("node:path");

const ONLINE_URL = "https://playswiper.com/?desktop=1";
let mainWindow;
let loadingOffline = false;

function isSafeExternal(url) {
  try { return ["https:", "http:"].includes(new URL(url).protocol); }
  catch { return false; }
}

function isTrustedAppUrl(url) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host === "playswiper.com" ||
      host.endsWith(".playswiper.com") ||
      host === "upghyzhawctughyojwpo.supabase.co" ||
      ["accounts.google.com", "appleid.apple.com", "github.com", "www.facebook.com"].includes(host);
  } catch { return false; }
}

async function loadOffline(reason = "connection-unavailable") {
  if (!mainWindow || mainWindow.isDestroyed() || loadingOffline) return;
  loadingOffline = true;
  try {
    await mainWindow.loadFile(path.join(__dirname, "offline.html"), { query: { reason } });
  } finally {
    loadingOffline = false;
  }
}

async function loadOnline() {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  if (!net.isOnline()) return loadOffline("offline");
  loadingOffline = false;
  try {
    await mainWindow.loadURL(ONLINE_URL);
  } catch {
    await loadOffline("connection-unavailable");
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1050,
    minHeight: 720,
    show: false,
    backgroundColor: "#090c12",
    title: "Swiper",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false
    }
  });

  mainWindow.once("ready-to-show", () => mainWindow.show());
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    try {
      if (isTrustedAppUrl(url)) {
        mainWindow.loadURL(url);
      } else if (isSafeExternal(url)) {
        shell.openExternal(url);
      }
    } catch {}
    return { action: "deny" };
  });
  mainWindow.webContents.on("will-navigate", (event, url) => {
    const current = mainWindow.webContents.getURL();
    if (url.startsWith("file:")) return;
    try {
      if (isTrustedAppUrl(url)) return;
    } catch {}
    event.preventDefault();
    if (isSafeExternal(url)) shell.openExternal(url);
  });
  mainWindow.webContents.on("did-fail-load", (_event, code, _description, _url, isMainFrame) => {
    if (isMainFrame && code !== -3 && !mainWindow.webContents.getURL().startsWith("file:")) {
      loadOffline("connection-unavailable");
    }
  });

  const menu = Menu.buildFromTemplate([
    { label: "Swiper", submenu: [
      { label: "Reload online Swiper", click: () => loadOnline() },
      { label: "Offline practice", click: () => loadOffline("manual") },
      { type: "separator" },
      { role: "togglefullscreen" },
      { role: "quit" }
    ]},
    { label: "View", submenu: [
      { role: "reload" }, { role: "forceReload" }, { type: "separator" },
      { role: "resetZoom" }, { role: "zoomIn" }, { role: "zoomOut" },
      { type: "separator" }, { role: "toggleDevTools" }
    ]}
  ]);
  Menu.setApplicationMenu(menu);
  loadOnline();
}

ipcMain.on("swiper:open-online", () => loadOnline());

app.whenReady().then(() => {
  createWindow();
  app.on("activate", () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});
app.on("window-all-closed", () => { if (process.platform !== "darwin") app.quit(); });
app.on("second-instance", () => { if (mainWindow) { if (mainWindow.isMinimized()) mainWindow.restore(); mainWindow.focus(); } });
