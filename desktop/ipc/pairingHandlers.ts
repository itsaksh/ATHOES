import type { IpcMain } from 'electron';
import type { PairingToken } from '../api/token';

export function registerPairingHandlers(ipcMain: IpcMain, token: PairingToken, apiPort: number): void {
  ipcMain.handle('athoes:get-pairing-info', async () => ({
    token: token.get(),
    apiPort,
    tokenFilePath: token.path,
  }));

  ipcMain.handle('athoes:rotate-pairing-token', async () => {
    const newToken = await token.rotate();
    return { token: newToken, apiPort, tokenFilePath: token.path };
  });
}
