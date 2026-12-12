-- Run once only on an existing IAM database with the two-column primary key.
-- New installations already include this change in ddl.sql / acloud-init.sql.
USE `acloud-iam`;
ALTER TABLE scoped_role_grant_audit
  DROP PRIMARY KEY, ADD PRIMARY KEY (scope_number, revision, role_id);
