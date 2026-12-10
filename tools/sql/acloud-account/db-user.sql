-- Run after ddl.sql on this database host. Replace the placeholder in a private copy.
-- Use the same password for Kubernetes Secret key account-db-password.
CREATE USER IF NOT EXISTS 'acloud-account'@'%' IDENTIFIED BY 'REPLACE_ACCOUNT_DB_PASSWORD';

GRANT SELECT (id,name,password_hash), INSERT (id,name,password_hash), UPDATE (name)
 ON `acloud-account`.scoped_user TO 'acloud-account'@'%';
GRANT SELECT, INSERT ON `acloud-account`.scoped_user_login TO 'acloud-account'@'%';
GRANT SELECT, INSERT, UPDATE ON `acloud-account`.scoped_person_details TO 'acloud-account'@'%';
