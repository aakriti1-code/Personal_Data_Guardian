-- Seed initial security log entry (users are seeded securely by backend/config/db.js using salted PBKDF2 hashes)
USE personal_data_guardian;

INSERT INTO security_logs (user_id, event_type, severity, message, details_json)
VALUES (NULL, 'SYSTEM_INIT', 'info', 'Personal Data Guardian MySQL schema initialized', '{"version":"1.0.0"}');
