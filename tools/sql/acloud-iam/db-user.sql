-- Run after ddl.sql on this database host. Replace the placeholder in a private copy.
-- Use the same password for Kubernetes Secret key iam-db-password.
CREATE USER IF NOT EXISTS 'acloud-iam'@'%' IDENTIFIED BY 'REPLACE_IAM_DB_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE ON `acloud-iam`.* TO 'acloud-iam'@'%';
