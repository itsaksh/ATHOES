import { app, BrowserWindow, ipcMain, Notification } from 'electron';
import * as path from 'path';
import { copyFile, mkdir, access } from 'fs/promises';

import { registerStatusHandlers } from './ipc/statusHandlers';
import { registerQuarantineHandlers } from './ipc/quarantineHandlers';
import { registerSettingsHandlers, reconcileWatcher } from './ipc/settingsHandlers';
import { registerPairingHandlers } from './ipc/pairingHandlers';
import { registerScanHandlers } from './ipc/scanHandlers';
import { registerSafetyHandlers } from './ipc/safetyHandlers';
import { registerIncidentHandlers } from './ipc/incidentHandlers';
import { registerAnalyticsHandlers } from './ipc/analyticsHandlers';
import { registerAnalystHandlers } from './ipc/analystHandlers';
import { registerReportHandlers } from './ipc/reportHandlers';

import { ThreatIntel } from './intel/threatIntel';
import { seedThreatIntel } from './intel/seed';
import { Store } from './database/store';
import { PairingToken } from './api/token';
import { DownloadsWatcher } from './watcher/downloadsWatcher';
import { createApiServer, listen, webProtectionActive } from './api/server';
import { notifyScanResult, notifyUrlBlocked } from './notifications/notify';
import { createTray } from './tray';
import { checkUrl } from './scanner/urlScanner';
import { randomUUID } from 'crypto';
import { initLogger } from './logger';

// Electron defaults app.getPath('userData') etc. to package.json's lowercase
// "name" unless overridden — set the display name so installed data lives
// under a properly-cased %APPDATA%\ATHOES instead of %APPDATA%\athoes.
app.setName('ATHOES');

/**
 * Whether to load the renderer from the Vite dev server.
 *
 * This is an explicit opt-in rather than `!app.isPackaged`, because those are
 * two different questions. Running from source without the dev server — which
 * is exactly what `npm start` does, and what anyone who clones the repository
 * does first — used to be treated as "development" and tried to load
 * http://localhost:5173, so the window failed with ERR_CONNECTION_REFUSED even
 * though the renderer had just been built.
 *
 * The flag matches the existing `--devtools` convention and works on every
 * platform without an env-var shim.
 */
const useDevServer = !app.isPackaged && process.argv.includes('--dev');
const API_PORT = 8765;

let mainWindow: BrowserWindow | null = null;
let store: Store | null = null;
let isQuitting = false;

// Only one ATHOES instance should ever watch Downloads / hold the API port
// at a time — a second launch (Start Menu, startup + manual open) just
// raises the existing window instead of spawning a competing instance.
const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function getDataDir(): string {
  // Keyed on whether this is an installed build, not on whether the dev
  // server is running: anything launched from the repository (npm run dev or
  // npm start) keeps its data in the source tree, where the seed blocklists
  // already sit, while an installed copy uses %APPDATA%\ATHOES.
  return app.isPackaged ? app.getPath('userData') : path.join(process.cwd(), 'desktop', 'data');
}

async function fileExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

/** In a packaged build, seed the user's blocklist files from the bundled defaults on first run. */
async function seedBlocklists(dataDir: string): Promise<void> {
  // Only an installed build has a resources directory to seed from; running
  // from source already has the blocklists in desktop/data.
  if (!app.isPackaged) return;
  const seedDir = path.join(process.resourcesPath, 'seed-data');
  await mkdir(dataDir, { recursive: true });
  for (const file of ['hash-blocklist.json', 'domain-blocklist.json']) {
    const dest = path.join(dataDir, file);
    if (!(await fileExists(dest)) && (await fileExists(path.join(seedDir, file)))) {
      await copyFile(path.join(seedDir, file), dest);
    }
  }
}

function createMainWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 1080,
    height: 720,
    minWidth: 860,
    minHeight: 600,
    title: 'ATHOES',
    // Matches --bg-app. Without it Electron paints the window white
    // before the renderer's first frame, which reads as a flash on
    // every launch.
    backgroundColor: '#0b0f14',
    icon: path.join(__dirname, 'assets', 'icon-256.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  win.setMenuBarVisibility(false);

  if (useDevServer) {
    win.loadURL('http://localhost:5173');
    if (process.argv.includes('--devtools')) {
      win.webContents.openDevTools({ mode: 'detach' });
    }
  } else {
    win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  }

  // Keep ATHOES running in the tray instead of quitting when the window closes.
  win.on('close', (event) => {
    if (!isQuitting) {
      event.preventDefault();
      win.hide();
    }
  });

  return win;
}

app.whenReady().then(async () => {
  if (!gotSingleInstanceLock) return;

  const dataDir = getDataDir();
  await initLogger(path.join(dataDir, 'logs'));
  console.log('[ATHOES] starting, packaged =', app.isPackaged, 'dataDir =', dataDir);
  await seedBlocklists(dataDir);

  const downloadsDir = app.getPath('downloads');
  const quarantineDir = path.join(dataDir, 'quarantine');

  const localStore = new Store(dataDir, downloadsDir);
  await localStore.load();
  store = localStore;

  // Local threat intelligence shares the app's single SQLite connection and
  // migration history — no second database, no new native dependency. The
  // JSON blocklists are now seed input rather than the lookup path.
  const blocklist = new ThreatIntel(localStore.getDatabaseHandle());
  const seeded = await seedThreatIntel(
    blocklist,
    path.join(dataDir, 'hash-blocklist.json'),
    path.join(dataDir, 'domain-blocklist.json'),
  );
  console.log(
    `[ATHOES] local threat intelligence ready — ${blocklist.count()} indicators ` +
      `(${seeded.builtIn} built-in added, ${seeded.imported} imported this run)`,
  );

  if (app.isPackaged) {
    app.setLoginItemSettings({ openAtLogin: localStore.getSettings().startOnLogin });
  }

  const token = new PairingToken(dataDir);
  await token.load();

  const broadcast = (channel: string, payload: unknown) => {
    mainWindow?.webContents.send(channel, payload);
  };

  const watcher = new DownloadsWatcher(localStore.getSettings().watchedFolder, quarantineDir, blocklist, localStore, {
    onScan: (result) => {
      notifyScanResult(result, localStore.getSettings().scanNotificationsEnabled, () => {
        mainWindow?.show();
        mainWindow?.focus();
        broadcast('athoes:event', { type: 'focus-scan', id: result.id });
      });
      broadcast('athoes:event', { type: 'scan', result });
    },
    onQuarantine: (record) => {
      broadcast('athoes:event', { type: 'quarantine', record });
    },
  });

  // Single source of truth for "should the watcher be running" — the same
  // function the settings handler calls when the user flips a toggle.
  await reconcileWatcher(localStore, watcher);

  const onDownloadDetected = (info: { url: string; filename: string }) => {
    broadcast('athoes:event', { type: 'download-detected', info });
    if (!webProtectionActive(localStore)) return;
    const result = checkUrl(info.url, blocklist);
    if (result.blocked && result.hostname) {
      notifyUrlBlocked(result.hostname);
    }
  };
  const apiServer = createApiServer({
    token,
    blocklist,
    store: localStore,
    quarantineDir,
    watcher,
    onDownloadDetected,
    intelStats: () => blocklist.stats(),
    onWebAssessment: (assessment) => {
      // Record only decisions worth keeping. A CLEAN navigation is the
      // overwhelming majority of browsing and logging it would turn this
      // into browsing history, which is exactly what it must not be.
      if (assessment.riskLevel === 'CLEAN') return;
      localStore.addWebEvent({
        id: randomUUID(),
        occurredAt: assessment.assessedAt,
        hostname: assessment.hostname,
        scheme: assessment.scheme,
        riskLevel: assessment.riskLevel,
        riskScore: assessment.score,
        confidence: assessment.confidence,
        action: assessment.action,
        intelMatched: assessment.intelMatched,
        reasons: assessment.reasons,
      });
      broadcast('athoes:event', {
        type: 'web-assessment',
        hostname: assessment.hostname,
        riskLevel: assessment.riskLevel,
        action: assessment.action,
      });
    },
  });
  // Retry on the SAME server instance — building a second one here left the
  // first allocated and unreferenced for the lifetime of the app.
  const boundPort = await listen(apiServer, API_PORT).catch(async (err) => {
    console.error('[ATHOES] failed to bind primary API port, retrying on an ephemeral port', err);
    return listen(apiServer, 0);
  });
  console.log(`[ATHOES] localhost API listening on 127.0.0.1:${boundPort}`);

  registerStatusHandlers(ipcMain, localStore);
  registerQuarantineHandlers(ipcMain, localStore, watcher, quarantineDir);
  registerSettingsHandlers(ipcMain, localStore, watcher);
  registerPairingHandlers(ipcMain, token, boundPort);
  registerScanHandlers(ipcMain, watcher, () => mainWindow, localStore);
  registerSafetyHandlers(ipcMain, localStore);
  registerIncidentHandlers(ipcMain, localStore);
  registerAnalyticsHandlers(ipcMain, localStore);
  registerAnalystHandlers(ipcMain, localStore);
  registerReportHandlers(ipcMain, localStore, () => mainWindow);

  mainWindow = createMainWindow();
  createTray(
    () => mainWindow,
    () => {
      isQuitting = true;
      app.quit();
    },
  );

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      mainWindow = createMainWindow();
    } else {
      mainWindow?.show();
    }
  });

  if (Notification.isSupported() && watcher.isRunning()) {
    console.log('[ATHOES] real-time protection active, watching', watcher.getWatchDir());
  }
});

app.on('window-all-closed', () => {
  // ATHOES stays alive in the tray — window-all-closed does not quit it.
});

app.on('before-quit', () => {
  isQuitting = true;
  store?.close();
});
