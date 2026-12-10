-- Run after ddl.sql on this database host. Replace the placeholder in a private copy.
-- Use the same password for Kubernetes Secret key dns-db-password.
CREATE USER IF NOT EXISTS 'acloud-dns'@'%' IDENTIFIED BY 'REPLACE_DNS_DB_PASSWORD';

GRANT SELECT, INSERT, UPDATE, DELETE ON `acloud-dns`.* TO 'acloud-dns'@'%';
