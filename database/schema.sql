-- Personal Data Guardian - MySQL 8.0 Database Schema
-- Phase II & IV: Users, Files, Scan History, Security Logs, Quarantine, Monitoring, Notifications, Reports

CREATE DATABASE IF NOT EXISTS personal_data_guardian
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE personal_data_guardian;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  email VARCHAR(160) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('user', 'admin') NOT NULL DEFAULT 'user',
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scan_sessions (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  target_path VARCHAR(512) NOT NULL,
  trigger_type VARCHAR(32) NOT NULL DEFAULT 'manual',
  total_files INT NOT NULL DEFAULT 0,
  sensitive_files INT NOT NULL DEFAULT 0,
  duplicate_groups INT NOT NULL DEFAULT 0,
  avg_risk_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
  max_risk_score INT NOT NULL DEFAULT 0,
  duration_ms INT NOT NULL DEFAULT 0,
  status VARCHAR(32) NOT NULL DEFAULT 'completed',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scanned_files (
  id INT AUTO_INCREMENT PRIMARY KEY,
  session_id INT NOT NULL,
  user_id INT NOT NULL,
  file_name VARCHAR(255) NOT NULL,
  file_path VARCHAR(768) NOT NULL,
  file_type VARCHAR(32) NOT NULL,
  extension VARCHAR(32) DEFAULT '',
  size_bytes BIGINT NOT NULL DEFAULT 0,
  content_hash VARCHAR(64) DEFAULT '',
  simhash VARCHAR(64) DEFAULT '',
  entropy DECIMAL(6,4) DEFAULT 0.0000,
  risk_score INT NOT NULL DEFAULT 0,
  severity VARCHAR(24) NOT NULL DEFAULT 'Safe',
  ml_label VARCHAR(32) NOT NULL DEFAULT 'non-sensitive',
  ml_confidence DECIMAL(5,4) NOT NULL DEFAULT 0.0000,
  doc_category VARCHAR(64) DEFAULT 'General',
  findings_json LONGTEXT,
  matched_keywords_json TEXT,
  ocr_used TINYINT(1) NOT NULL DEFAULT 0,
  is_duplicate TINYINT(1) NOT NULL DEFAULT 0,
  duplicate_of VARCHAR(768) DEFAULT '',
  status VARCHAR(24) NOT NULL DEFAULT 'clean',
  scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NULL,
  event_type VARCHAR(64) NOT NULL,
  severity VARCHAR(24) NOT NULL DEFAULT 'info',
  message VARCHAR(512) NOT NULL,
  details_json TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS quarantine_items (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  file_id INT NULL,
  original_path VARCHAR(768) NOT NULL,
  quarantine_path VARCHAR(768) NOT NULL,
  file_name VARCHAR(255) NOT NULL,
  risk_score INT NOT NULL DEFAULT 0,
  reason VARCHAR(512) NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'quarantined',
  quarantined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  resolved_at TIMESTAMP NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS monitored_folders (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  folder_path VARCHAR(512) NOT NULL,
  auto_scan TINYINT(1) NOT NULL DEFAULT 1,
  auto_quarantine TINYINT(1) NOT NULL DEFAULT 0,
  is_downloads_watch TINYINT(1) NOT NULL DEFAULT 0,
  active TINYINT(1) NOT NULL DEFAULT 1,
  last_event_at TIMESTAMP NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notifications (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  channel VARCHAR(24) NOT NULL DEFAULT 'in_app',
  title VARCHAR(180) NOT NULL,
  message VARCHAR(512) NOT NULL,
  severity VARCHAR(24) NOT NULL DEFAULT 'warning',
  is_read TINYINT(1) NOT NULL DEFAULT 0,
  delivery_status VARCHAR(32) NOT NULL DEFAULT 'delivered',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  session_id INT NULL,
  report_type VARCHAR(32) NOT NULL DEFAULT 'pdf',
  file_name VARCHAR(255) NOT NULL,
  file_path VARCHAR(768) NOT NULL,
  is_password_protected TINYINT(1) NOT NULL DEFAULT 0,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
