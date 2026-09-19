import { Notification } from 'electron';
import * as path from 'path';
import type { ScanResult } from '../scanner/types';

const ICON_PATH = path.join(__dirname, '..', 'assets', 'icon-256.png');

function show(title: string, body: string, urgency: 'normal' | 'critical' = 'normal'): void {
  if (!Notification.isSupported()) return;
  new Notification({ title, body, icon: ICON_PATH, urgency }).show();
}

export function notifyScanResult(result: ScanResult): void {
  if (result.verdict === 'clean') return;

  if (result.verdict === 'malicious') {
    show(
      'ATHOES blocked a threat',
      result.quarantined
        ? `"${result.fileName}" was quarantined after download.`
        : `"${result.fileName}" looks malicious but could not be quarantined.`,
      'critical',
    );
  } else {
    show('ATHOES flagged a file', `"${result.fileName}" looks suspicious — review it in the dashboard.`, 'normal');
  }
}

export function notifyProtectionStatus(enabled: boolean): void {
  show('ATHOES', enabled ? 'Real-time protection is on.' : 'Real-time protection is off.', 'normal');
}

export function notifyUrlBlocked(hostname: string): void {
  show('ATHOES web protection', `Blocked a known-malicious site: ${hostname}`, 'critical');
}
