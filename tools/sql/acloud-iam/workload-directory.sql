-- Optional IAM workload metadata prototype, after ddl.sql. No production opener uses it.
USE `acloud-iam`;

-- Durable allocation ledger. Retired rows have no dependency on a live workspace.
-- The consuming service must register and retire each identity transactionally.
CREATE TABLE IF NOT EXISTS scoped_workload_id (
 id CHAR(34) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 account_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 project_slug VARCHAR(48) CHARACTER SET ascii NOT NULL,
 allocation_state ENUM('registered','retired') NOT NULL DEFAULT 'registered',
 CONSTRAINT ck_workload_id_shape CHECK (REGEXP_LIKE(id,'^w_[0-9a-f]{32}$','c')),
 CONSTRAINT ck_workload_account_scope CHECK (REGEXP_LIKE(account_id,'^a/[a-z0-9_-]{1,48}$','c')),
 UNIQUE KEY workload_registration (id,account_id,project_slug,allocation_state)
) ENGINE=InnoDB;

-- Only metadata. It is not an IAM user, token, grant, or trust policy.
-- Existing (parent_id,slug) sibling key fences membership of the live project
-- in the selected account and restricts parent/slug changes while referenced.
CREATE TABLE IF NOT EXISTS scoped_workload_identity (
 id CHAR(34) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 account_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 project_slug VARCHAR(48) CHARACTER SET ascii NOT NULL,
 allocation_state ENUM('registered','retired') NOT NULL DEFAULT 'registered',
 owner_user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 code VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 display_name VARCHAR(128) CHARACTER SET utf8mb4 NOT NULL,
 enabled TINYINT UNSIGNED NOT NULL DEFAULT 0,
 created_revision BIGINT UNSIGNED NOT NULL,
 updated_revision BIGINT UNSIGNED NOT NULL,
 UNIQUE KEY workload_code_in_project (account_id,project_slug,code),
 KEY workload_owner_in_account (owner_user_id,account_id,id),
 CONSTRAINT ck_workload_live_registration CHECK (allocation_state='registered'),
 CONSTRAINT ck_workload_code_shape CHECK (REGEXP_LIKE(code,'^[a-z][a-z0-9-]{0,47}$','c')),
 CONSTRAINT ck_workload_enabled CHECK (enabled IN (0,1)),
 CONSTRAINT ck_workload_revision CHECK (created_revision>0 AND updated_revision>=created_revision),
 FOREIGN KEY (id,account_id,project_slug,allocation_state)
     REFERENCES scoped_workload_id(id,account_id,project_slug,allocation_state),
 FOREIGN KEY (account_id,project_slug) REFERENCES scoped_scope(parent_id,slug),
 FOREIGN KEY (owner_user_id,account_id) REFERENCES scoped_member(user_id,scope_id)
) ENGINE=InnoDB;
