import { Notification } from 'electron';
import * as path from 'path';
import type { ScanResult } from '../scanner/types';
import { buildScanNotification, ScanNotificationDeduper, shouldShowScanNotification } from './scanNotification';

const ICON_PATH = path.join(__dirname, '..', 'assets', 'icon-256.png');

const scanNotificationDeduper = new ScanNotificationDeduper();

function show(title: string, body: string, urgency: 'normal' | 'critical' = 'normal', onClick?: () => void): void {
  if (!Notification.isSupported()) return;
  const notification = new Notification({ title, body, icon: ICON_PATH, urgency });
  if (onClick) notification.on('click', onClick);
  notification.show();
}

/**
 * Shows a desktop notification for a finished automatic scan, gated by the
 * user's "scan result notifications" setting and deduped against duplicate
 * filesystem events for the same file. `onClick` (if given) runs when the
 * user clicks the notification — main.ts uses it to focus the dashboard and
 * jump to this scan's row.
 */
export function notifyScanResult(result: ScanResult, notificationsEnabled: boolean, onClick?: () => void): void {
  if (!shouldShowScanNotification(scanNotificationDeduper, notificationsEnabled, result)) return;
  const { title, body, urgency } = buildScanNotification(result);
  show(title, body, urgency, onClick);
}

export function notifyProtectionStatus(enabled: boolean): void {
  show('ATHOES', enabled ? 'Real-time protection is on.' : 'Real-time protection is off.', 'normal');
}

export function notifyUrlBlocked(hostname: string): void {
  show('ATHOES web protection', `Blocked a known-malicious site: ${hostname}`, 'critical');
}
