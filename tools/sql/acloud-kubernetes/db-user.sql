-- Run after ddl.sql on this database host. Replace the placeholder in a private copy.
-- Use the same password for Kubernetes Secret key kubernetes-db-password.
CREATE USER IF NOT EXISTS 'acloud-kubernetes'@'%' IDENTIFIED BY 'REPLACE_KUBERNETES_DB_PASSWORD';

-- The runtime has no SQL access outside its own product schema.
GRANT SELECT, INSERT, UPDATE ON `acloud-kubernetes`.* TO 'acloud-kubernetes'@'%';
