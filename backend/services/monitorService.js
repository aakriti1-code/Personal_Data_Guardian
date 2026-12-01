const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const nodemailer = require('nodemailer');
const db = require('../config/db');
const { executeFullScan } = require('./scannerService');

const activeWatchers = new Map(); // folderId -> { watcher, folderPath }
const debounceTimers = new Map();

function triggerDesktopToast(title, message) {
  if (process.platform !== 'win32' || process.env.DISABLE_OS_TOAST === '1') return;
  const safeTitle = String(title).replace(/'/g, "''").slice(0, 80);
  const safeMsg = String(message).replace(/'/g, "''").slice(0, 160);
  const ps = `
    try {
      [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null;
      $template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);
      $textNodes = $template.GetElementsByTagName('text');
      $textNodes.Item(0).AppendChild($template.CreateTextNode('${safeTitle}')) | Out-Null;
      $textNodes.Item(1).AppendChild($template.CreateTextNode('${safeMsg}')) | Out-Null;
      $toast = [Windows.UI.Notifications.ToastNotification]::new($template);
      [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Personal Data Guardian').Show($toast);
    } catch {}
  `;
  execFile('powershell', ['-NoProfile', '-Command', ps], { timeout: 4000 }, () => {});
}

async function sendEmailAlertIfConfigured(toEmail, title, message) {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) {
    return 'simulated_no_smtp';
  }
  try {
    const transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: Number(process.env.SMTP_PORT || 587) === 465,
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
      }
    });
    await transporter.sendMail({
      from: process.env.SMTP_USER,
      to: toEmail || process.env.ALERT_EMAIL_TO || process.env.SMTP_USER,
      subject: `[Personal Data Guardian] ${title}`,
      text: message
    });
    return 'sent_smtp';
  } catch (err) {
    return `smtp_error:${err.message}`;
  }
}

async function dispatchNotification({ userId, title, message, severity = 'warning' }) {
  // 1. In-app + Desktop notification record
  await db.query(
    `INSERT INTO notifications (user_id, channel, title, message, severity, delivery_status)
     VALUES (?, 'desktop', ?, ?, ?, 'delivered')`,
    [userId, title, message, severity]
  );
  triggerDesktopToast(title, message);

  // 2. Email notification record
  const users = await db.query('SELECT email FROM users WHERE id = ?', [userId]);
  const userEmail = users[0]?.email || '';
  const emailStatus = await sendEmailAlertIfConfigured(userEmail, title, message);
  await db.query(
    `INSERT INTO notifications (user_id, channel, title, message, severity, delivery_status)
     VALUES (?, 'email', ?, ?, ?, ?)`,
    [userId, title, `${message} (Recipient: ${userEmail || 'admin'})`, severity, emailStatus]
  );
}

function attachWatcher(folderRecord) {
  const { id, user_id: userId, folder_path: folderPath, is_downloads_watch: isDownloads } = folderRecord;
  if (activeWatchers.has(id) || !fs.existsSync(folderPath)) return false;

  const knownMtimes = new Map();
  const inFlight = new Set();
  try {
    for (const entry of fs.readdirSync(folderPath, { withFileTypes: true })) {
      if (entry.isFile()) {
        const p = path.join(folderPath, entry.name);
        try { knownMtimes.set(p, fs.statSync(p).mtimeMs); } catch (_) {}
      }
    }
  } catch (_) {}

  const scheduleFileScan = (fullPath) => {
    const key = `${id}:${fullPath}`;
    if (debounceTimers.has(key)) clearTimeout(debounceTimers.get(key));
    debounceTimers.set(
      key,
      setTimeout(async () => {
        debounceTimers.delete(key);
        if (!fs.existsSync(fullPath) || inFlight.has(fullPath)) return;
        inFlight.add(fullPath);
        try {
          const stat = fs.statSync(fullPath);
          if (!stat.isFile()) return;
          knownMtimes.set(fullPath, stat.mtimeMs);
          await db.query('UPDATE monitored_folders SET last_event_at = NOW() WHERE id = ?', [id]);
          await executeFullScan({
            userId,
            targetPath: fullPath,
            triggerType: isDownloads ? 'auto_download' : 'realtime',
            notifyFn: dispatchNotification
          });
        } catch (err) {
          console.error('[Monitor] Auto-scan error:', err.message);
        } finally {
          inFlight.delete(fullPath);
        }
      }, 450)
    );
  };

  try {
    const watcher = fs.watch(folderPath, { recursive: false }, (eventType, filename) => {
      if (!filename) return;
      scheduleFileScan(path.join(folderPath, filename));
    });

    // Polling backup in case OS file watcher drops rapid events
    const pollTimer = setInterval(() => {
      if (!fs.existsSync(folderPath)) return;
      try {
        for (const entry of fs.readdirSync(folderPath, { withFileTypes: true })) {
          if (!entry.isFile()) continue;
          const p = path.join(folderPath, entry.name);
          const mtime = fs.statSync(p).mtimeMs;
          const prev = knownMtimes.get(p);
          if (prev === undefined || mtime > prev + 50) {
            knownMtimes.set(p, mtime);
            scheduleFileScan(p);
          }
        }
      } catch (_) {}
    }, 1500);

    activeWatchers.set(id, { watcher, pollTimer, folderPath });
    return true;
  } catch (err) {
    console.error(`[Monitor] Could not watch ${folderPath}:`, err.message);
    return false;
  }
}

function detachWatcher(folderId) {
  const entry = activeWatchers.get(Number(folderId));
  if (entry) {
    try { entry.watcher.close(); } catch (_) {}
    if (entry.pollTimer) clearInterval(entry.pollTimer);
    activeWatchers.delete(Number(folderId));
  }
}

async function restoreWatchers() {
  const rows = await db.query('SELECT * FROM monitored_folders WHERE active = 1');
  for (const row of rows) {
    attachWatcher(row);
  }
}

function getDefaultDownloadsFolder() {
  return path.join(os.homedir(), 'Downloads');
}

function getActiveWatcherIds() {
  return Array.from(activeWatchers.keys());
}

module.exports = {
  dispatchNotification,
  attachWatcher,
  detachWatcher,
  restoreWatchers,
  getDefaultDownloadsFolder,
  getActiveWatcherIds
};
