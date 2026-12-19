-- Optional: apply only when testing the internal reset capability.
-- Run after ddl.sql and db-user.sql. No IAM schema privileges are granted.
GRANT UPDATE (password_hash) ON `acloud-account`.scoped_user TO 'acloud-account'@'%';
GRANT SELECT, INSERT ON `acloud-account`.scoped_password_reset_receipt TO 'acloud-account'@'%';
