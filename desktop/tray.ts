import { Tray, Menu, nativeImage, app, BrowserWindow } from 'electron';
import * as path from 'path';

export function createTray(getWindow: () => BrowserWindow | null, onQuit: () => void): Tray {
  const icon = nativeImage.createFromPath(path.join(__dirname, 'assets', 'icon-32.png'));
  const tray = new Tray(icon.resize({ width: 16, height: 16 }));
  tray.setToolTip('ATHOES — running');

  const showDashboard = () => {
    const win = getWindow();
    if (win) {
      win.show();
      win.focus();
    }
  };

  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: 'Open ATHOES Dashboard', click: showDashboard },
      { type: 'separator' },
      { label: 'Quit ATHOES', click: onQuit },
    ]),
  );

  tray.on('click', showDashboard);
  return tray;
}
