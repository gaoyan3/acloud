-- IAM schema only. Apply on the IAM MySQL instance.
CREATE DATABASE IF NOT EXISTS `acloud-iam` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE `acloud-iam`;
CREATE TABLE IF NOT EXISTS scoped_revision (id TINYINT PRIMARY KEY, revision BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_scope (
 id VARCHAR(140) CHARACTER SET ascii PRIMARY KEY,
 parent_id VARCHAR(140) CHARACTER SET ascii NULL,
 kind ENUM('system','account','project') NOT NULL,
 slug VARCHAR(48) CHARACTER SET ascii NOT NULL, name VARCHAR(128) NOT NULL,
 UNIQUE KEY sibling (parent_id,slug),
 FOREIGN KEY (parent_id) REFERENCES scoped_scope(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_scope_metadata (
 scope_id VARCHAR(140) CHARACTER SET ascii PRIMARY KEY,
 description VARCHAR(500) NOT NULL,
 FOREIGN KEY (scope_id) REFERENCES scoped_scope(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_workspace_number (
 public_id VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 scope_id VARCHAR(140) CHARACTER SET ascii NULL UNIQUE,
 CONSTRAINT ck_workspace_number_shape CHECK (REGEXP_LIKE(public_id,'^[1-9]([0-9]{11}|[0-9]{15}|[0-9]{17})$','c')),
 FOREIGN KEY (scope_id) REFERENCES scoped_scope(id) ON DELETE SET NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_user (
 id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY, name VARCHAR(128) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_person_signin_block (
 user_id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY,
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE
) ENGINE=InnoDB;
-- The unfinished reset hold is separate from an administrator's sign-in block.
-- Do not expire holds: an uncertain Account write can have already committed.
CREATE TABLE IF NOT EXISTS scoped_person_reset_operation (
 operation_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 started_revision BIGINT UNSIGNED NOT NULL,
 completed_revision BIGINT UNSIGNED NULL,
 UNIQUE KEY reset_operation_owner (operation_id,user_id),
 CONSTRAINT ck_reset_operation_order CHECK (completed_revision IS NULL OR completed_revision > started_revision),
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_person_reset_hold (
 user_id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY,
 operation_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 FOREIGN KEY (operation_id,user_id) REFERENCES scoped_person_reset_operation(operation_id,user_id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_console_session_guard (
 id TINYINT PRIMARY KEY
) ENGINE=InnoDB;
INSERT IGNORE INTO scoped_console_session_guard(id) VALUES(1);
CREATE TABLE IF NOT EXISTS scoped_console_session (
 digest BINARY(32) PRIMARY KEY, user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 expires_at DATETIME(6) NOT NULL,
 KEY scoped_console_session_expiry (expires_at), KEY scoped_console_session_user (user_id),
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_member (
 user_id VARCHAR(48) CHARACTER SET ascii NOT NULL, scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 PRIMARY KEY (user_id,scope_id), KEY scope_members (scope_id,user_id),
 FOREIGN KEY (user_id) REFERENCES scoped_user(id), FOREIGN KEY (scope_id) REFERENCES scoped_scope(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_account_owner (
 account_id VARCHAR(140) CHARACTER SET ascii PRIMARY KEY,
 user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 KEY owner_accounts (user_id,account_id),
 FOREIGN KEY (account_id) REFERENCES scoped_scope(id) ON DELETE CASCADE,
 FOREIGN KEY (user_id) REFERENCES scoped_user(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_policy (
 id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY, owner VARCHAR(140) CHARACTER SET ascii NOT NULL,
 name VARCHAR(128) NOT NULL, reusable BOOLEAN NOT NULL, doc LONGTEXT NOT NULL,
 FOREIGN KEY (owner) REFERENCES scoped_scope(id), KEY scope_policies (owner,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_role (
 id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY, owner VARCHAR(140) CHARACTER SET ascii NOT NULL,
 name VARCHAR(128) NOT NULL, reusable BOOLEAN NOT NULL,
 FOREIGN KEY (owner) REFERENCES scoped_scope(id), KEY scope_roles (owner,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_role_policy (
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL, policy_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 PRIMARY KEY (role_id,policy_id), FOREIGN KEY (role_id) REFERENCES scoped_role(id),
 FOREIGN KEY (policy_id) REFERENCES scoped_policy(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_group (
 id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY, owner VARCHAR(140) CHARACTER SET ascii NOT NULL,
 name VARCHAR(128) NOT NULL, FOREIGN KEY (owner) REFERENCES scoped_scope(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_group_created (
 group_id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY,
 created_at DATETIME(6) NOT NULL DEFAULT (UTC_TIMESTAMP(6)),
 FOREIGN KEY (group_id) REFERENCES scoped_group(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_group_member (
 group_id VARCHAR(200) CHARACTER SET ascii NOT NULL, user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 PRIMARY KEY (group_id,user_id), KEY user_groups(user_id,group_id),
 FOREIGN KEY (group_id) REFERENCES scoped_group(id), FOREIGN KEY (user_id) REFERENCES scoped_user(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_group_member_added (
 group_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 added_at DATETIME(6) NOT NULL DEFAULT (UTC_TIMESTAMP(6)),
 PRIMARY KEY (group_id,user_id),
 FOREIGN KEY (group_id,user_id) REFERENCES scoped_group_member(group_id,user_id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_grant (
 subject_kind ENUM('user','group') NOT NULL, subject_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL, scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 PRIMARY KEY (subject_kind,subject_id,scope_id,role_id), KEY scope_grants(scope_id,subject_id),
 FOREIGN KEY (role_id) REFERENCES scoped_role(id), FOREIGN KEY (scope_id) REFERENCES scoped_scope(id)
) ENGINE=InnoDB;
-- Never put restricted roles in scoped_grant: legacy readers treat those as unrestricted.
CREATE TABLE IF NOT EXISTS scoped_limited_grant (
 grant_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 subject_kind ENUM('user','group') NOT NULL, subject_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL, scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 owner_id VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 service ENUM('dns') NOT NULL, resource_type ENUM('zone') NOT NULL, mode ENUM('include') NOT NULL,
 UNIQUE KEY limited_binding(subject_kind,subject_id,scope_id,role_id),
 KEY limited_scope(scope_id,subject_id),
 KEY limited_page(scope_id,owner_id,grant_id),
 KEY limited_subject_page(scope_id,owner_id,subject_kind,subject_id,grant_id),
 KEY limited_role_page(scope_id,owner_id,role_id,grant_id),
 FOREIGN KEY (role_id) REFERENCES scoped_role(id), FOREIGN KEY (scope_id) REFERENCES scoped_scope(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_limited_grant_resource (
 grant_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 resource_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 PRIMARY KEY (grant_id,resource_id),
 FOREIGN KEY (grant_id) REFERENCES scoped_limited_grant(grant_id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_project_wildcard_grant (
 subject_kind ENUM('user','group') NOT NULL, subject_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL, account_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 PRIMARY KEY (subject_kind,subject_id,account_id,role_id), KEY project_wildcard_account(account_id,role_id,subject_id),
 FOREIGN KEY (role_id) REFERENCES scoped_role(id), FOREIGN KEY (account_id) REFERENCES scoped_scope(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_resource (
 id VARCHAR(600) CHARACTER SET ascii PRIMARY KEY, owner VARCHAR(140) CHARACTER SET ascii NOT NULL,
 name VARCHAR(128) NOT NULL, resource_type VARCHAR(48) CHARACTER SET ascii NOT NULL,
 FOREIGN KEY (owner) REFERENCES scoped_scope(id), KEY scope_resources(owner,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_audit (
 revision BIGINT UNSIGNED PRIMARY KEY, actor VARCHAR(48) CHARACTER SET ascii NOT NULL,
 operation VARCHAR(48) CHARACTER SET ascii NOT NULL, target VARCHAR(600) CHARACTER SET ascii NOT NULL,
 created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_limited_grant_audit (
 revision BIGINT UNSIGNED NOT NULL,
 grant_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 owner_id VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 subject_kind ENUM('user','group') NOT NULL,
 subject_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 service VARCHAR(48) CHARACTER SET ascii NOT NULL,
 resource_type VARCHAR(48) CHARACTER SET ascii NOT NULL,
 mode ENUM('include') NOT NULL,
 removed_resources JSON NOT NULL,
 PRIMARY KEY (revision,grant_id),
 KEY limited_grant_audit_scope (scope_id,revision,grant_id),
 FOREIGN KEY (revision) REFERENCES scoped_audit(revision)
) ENGINE=InnoDB;
-- Preserve the originally granted scope independently of later replacements or removal.
CREATE TABLE IF NOT EXISTS scoped_limited_grant_creation (
 revision BIGINT UNSIGNED PRIMARY KEY,
 grant_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 owner_id VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 subject_kind ENUM('user','group') NOT NULL,
 subject_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 service ENUM('dns') NOT NULL,
 resource_type ENUM('zone') NOT NULL,
 resource_ids JSON NOT NULL,
 FOREIGN KEY (revision) REFERENCES scoped_audit(revision)
) ENGINE=InnoDB;
-- Private audit journal for atomic scope changes; survives binding removal.
CREATE TABLE IF NOT EXISTS scoped_limited_grant_replacement (
 revision BIGINT UNSIGNED PRIMARY KEY,
 grant_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 owner_id VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 subject_kind ENUM('user','group') NOT NULL,
 subject_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 service ENUM('dns') NOT NULL,
 resource_type ENUM('zone') NOT NULL,
 before_mode ENUM('include','all') NOT NULL,
 before_resources JSON NOT NULL,
 after_mode ENUM('include','all') NOT NULL,
 after_resources JSON NOT NULL,
 CHECK (JSON_TYPE(before_resources)='ARRAY' AND
        ((before_mode='include' AND JSON_LENGTH(before_resources) BETWEEN 1 AND 128)
          OR (before_mode='all' AND JSON_LENGTH(before_resources)=0))),
 CHECK (JSON_TYPE(after_resources)='ARRAY' AND
        ((after_mode='include' AND JSON_LENGTH(after_resources) BETWEEN 1 AND 128)
          OR (after_mode='all' AND JSON_LENGTH(after_resources)=0))),
 CHECK (before_mode='include' OR after_mode='include'),
 FOREIGN KEY (revision) REFERENCES scoped_audit(revision)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_role_policy_audit (
 revision BIGINT UNSIGNED PRIMARY KEY,
 scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 role_arn VARCHAR(600) CHARACTER SET ascii NOT NULL,
 attached JSON NOT NULL, detached JSON NOT NULL,
 KEY role_policy_audit_scope_role (scope_id,role_id,revision),
 FOREIGN KEY (revision) REFERENCES scoped_audit(revision)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_user_login (
 user_id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY,
 username VARCHAR(48) CHARACTER SET ascii NOT NULL UNIQUE,
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_policy_description (
 policy_id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY,
 description VARCHAR(500) NOT NULL,
 FOREIGN KEY (policy_id) REFERENCES scoped_policy(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_role_description (
 role_id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY,
 description VARCHAR(500) NOT NULL,
 FOREIGN KEY (role_id) REFERENCES scoped_role(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_group_description (
 group_id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY,
 description VARCHAR(500) NOT NULL,
 FOREIGN KEY (group_id) REFERENCES scoped_group(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
-- Retained for historical rows; current IAM neither creates nor accepts invitations.
CREATE TABLE IF NOT EXISTS scoped_invitation (
 scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 invited_by VARCHAR(48) CHARACTER SET ascii NOT NULL,
 PRIMARY KEY (scope_id,user_id), KEY invited_user (user_id,scope_id),
 FOREIGN KEY (scope_id) REFERENCES scoped_scope(id) ON DELETE CASCADE,
 FOREIGN KEY (user_id) REFERENCES scoped_user(id),
 FOREIGN KEY (invited_by) REFERENCES scoped_user(id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_account_suspension (
 user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 account_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 PRIMARY KEY (user_id,account_id), KEY suspended_account (account_id,user_id),
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE,
 FOREIGN KEY (account_id) REFERENCES scoped_scope(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS scoped_person_details (
 user_id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY,
 description VARCHAR(500) NOT NULL,
 email VARCHAR(254) NOT NULL,
 phone VARCHAR(40) NOT NULL,
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS scoped_role_grant_audit (
 scope_number VARCHAR(24) CHARACTER SET ascii NOT NULL, revision BIGINT UNSIGNED NOT NULL,
 scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 operation ENUM('grant','revoke') NOT NULL,
 actor VARCHAR(48) CHARACTER SET ascii NOT NULL, actor_username VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 subject_kind ENUM('user','group') NOT NULL, subject_id VARCHAR(200) CHARACTER SET ascii NOT NULL,
 subject_arn VARCHAR(600) CHARACTER SET ascii NOT NULL, subject_name VARCHAR(128) NOT NULL,
 role_id VARCHAR(200) CHARACTER SET ascii NOT NULL, role_arn VARCHAR(600) CHARACTER SET ascii NOT NULL, role_name VARCHAR(128) NOT NULL,
 created_at DATETIME(6) NOT NULL,
 PRIMARY KEY (scope_number,revision,role_id),
 KEY operation_revision (scope_number,operation,revision),
 KEY actor_revision (scope_number,actor_username,revision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS scoped_grant_batch_log (
 revision BIGINT UNSIGNED PRIMARY KEY, details JSON NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scoped_group_code (
 group_id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY,
 owner VARCHAR(140) CHARACTER SET ascii NOT NULL,
 code VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 UNIQUE KEY group_code_in_scope (owner,code),
 FOREIGN KEY (group_id) REFERENCES scoped_group(id) ON DELETE CASCADE,
 FOREIGN KEY (owner) REFERENCES scoped_scope(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_authority (singleton TINYINT PRIMARY KEY, cluster_id VARBINARY(128) NOT NULL, seed_revision BIGINT UNSIGNED NOT NULL, revision BIGINT UNSIGNED NOT NULL, seed_header BLOB NOT NULL) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_seed_chunks (seq BIGINT UNSIGNED PRIMARY KEY, chunk MEDIUMBLOB NOT NULL) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_bindings (binding_id VARBINARY(256) PRIMARY KEY, kind VARBINARY(32) NOT NULL, scope VARBINARY(4096) NOT NULL, policy LONGBLOB NOT NULL, KEY policy_scope (kind,scope(255))) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_identity_records (entity_kind VARBINARY(8) NOT NULL, entity_id VARBINARY(256) NOT NULL, is_deleted TINYINT UNSIGNED NOT NULL, record_doc LONGBLOB NOT NULL, revision BIGINT UNSIGNED NOT NULL, PRIMARY KEY (entity_kind,entity_id)) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_events (revision BIGINT UNSIGNED PRIMARY KEY, operation_id VARBINARY(256) NOT NULL UNIQUE, update_doc LONGBLOB NOT NULL) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_nodes (node_id VARBINARY(128) PRIMARY KEY, revision BIGINT UNSIGNED NOT NULL, observed_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_node_observations (node_id VARBINARY(128) PRIMARY KEY, observed_revision BIGINT UNSIGNED NOT NULL, last_seen_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_publication_times (revision BIGINT UNSIGNED PRIMARY KEY, committed_at DATETIME(6) NOT NULL) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_binding_publications (binding_id VARBINARY(256) PRIMARY KEY, revision BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_release_targets (revision BIGINT UNSIGNED NOT NULL, node_id VARBINARY(128) NOT NULL, PRIMARY KEY (revision,node_id)) ENGINE=InnoDB;

-- Durable product-lifecycle coordination, no FK/lock to IAM business rows.
CREATE TABLE IF NOT EXISTS scoped_workspace_delete_journal (
 scope_owner VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 operation_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 phase ENUM('seal','cancel') NOT NULL,
 scopes_json JSON NOT NULL
) ENGINE=InnoDB;
