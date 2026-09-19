import { appendFile, mkdir, stat, rename } from 'fs/promises';
import * as path from 'path';

const MAX_LOG_BYTES = 2 * 1024 * 1024; // rotate at 2MB — this is a debug trail, not an audit log

let logFilePath: string | null = null;
let writeQueue: Promise<void> = Promise.resolve();

function format(level: string, args: unknown[]): string {
  const line = args
    .map((a) => (typeof a === 'string' ? a : a instanceof Error ? `${a.message}\n${a.stack}` : JSON.stringify(a)))
    .join(' ');
  return `[${new Date().toISOString()}] [${level}] ${line}\n`;
}

function enqueueWrite(text: string): void {
  if (!logFilePath) return;
  const target = logFilePath;
  writeQueue = writeQueue.then(() => appendFile(target, text, 'utf8')).catch(() => {});
}

async function rotateIfNeeded(filePath: string): Promise<void> {
  try {
    const s = await stat(filePath);
    if (s.size > MAX_LOG_BYTES) {
      await rename(filePath, filePath.replace(/\.log$/, '.old.log'));
    }
  } catch {
    // no existing log file — nothing to rotate
  }
}

/**
 * Mirrors console.log/warn/error into a rotating file under logDir, in
 * addition to their normal behavior. A packaged Windows GUI app has no
 * attached console, so without this, everything logged today is silently
 * lost — this is the only place to look when something goes wrong post-install.
 */
export async function initLogger(logDir: string): Promise<void> {
  await mkdir(logDir, { recursive: true });
  logFilePath = path.join(logDir, 'athoes.log');
  await rotateIfNeeded(logFilePath);

  const originalLog = console.log.bind(console);
  const originalWarn = console.warn.bind(console);
  const originalError = console.error.bind(console);

  console.log = (...args: unknown[]) => {
    originalLog(...args);
    enqueueWrite(format('INFO', args));
  };
  console.warn = (...args: unknown[]) => {
    originalWarn(...args);
    enqueueWrite(format('WARN', args));
  };
  console.error = (...args: unknown[]) => {
    originalError(...args);
    enqueueWrite(format('ERROR', args));
  };

  process.on('uncaughtException', (err) => {
    enqueueWrite(format('FATAL', [err]));
  });
  process.on('unhandledRejection', (reason) => {
    enqueueWrite(format('FATAL', [reason]));
  });

  console.log('[ATHOES] logger initialized at', logFilePath);
}
