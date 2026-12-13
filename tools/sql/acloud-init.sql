-- Complete ACloud bootstrap for one MySQL 8.4 instance. Do not use mysql --force.

-- Generated from tools/sql/acloud-* sources. Use build_fresh_bootstrap.py to supply private session credentials.

-- Existing passwords are never rotated.

SET NAMES utf8mb4;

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
 id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY, name VARCHAR(128) NOT NULL,
 platform_admin BOOLEAN NOT NULL DEFAULT FALSE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scoped_member (
 user_id VARCHAR(48) CHARACTER SET ascii NOT NULL, scope_id VARCHAR(140) CHARACTER SET ascii NOT NULL,
 is_admin BOOLEAN NOT NULL DEFAULT FALSE, PRIMARY KEY (user_id,scope_id), KEY scope_members (scope_id,user_id),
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


-- Human identity credentials and profile; this service cannot read IAM.
CREATE DATABASE IF NOT EXISTS `acloud-account` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE `acloud-account`;

CREATE TABLE IF NOT EXISTS scoped_user (
 id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY,
 name VARCHAR(128) NOT NULL,
 password_hash VARCHAR(256) CHARACTER SET ascii NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS scoped_user_login (
 user_id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY,
 username VARCHAR(48) CHARACTER SET ascii NOT NULL UNIQUE,
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scoped_person_details (
 user_id VARCHAR(48) CHARACTER SET ascii PRIMARY KEY,
 description VARCHAR(500) NOT NULL,
 email VARCHAR(254) NOT NULL,
 phone VARCHAR(40) NOT NULL,
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;


-- DNS business data for a fresh installation.
CREATE DATABASE IF NOT EXISTS `acloud-dns` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE `acloud-dns`;

CREATE TABLE IF NOT EXISTS acloud_dns_catalog_lock (id TINYINT PRIMARY KEY) ENGINE=InnoDB;

INSERT IGNORE INTO acloud_dns_catalog_lock(id) VALUES (1);

-- A workspace uses its persistent numeric owner ID, not just the account slug.
CREATE TABLE IF NOT EXISTS acloud_dns_scope_gate (
    scope VARCHAR(140) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    owner_id VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    sealed_operation VARBINARY(128) NOT NULL DEFAULT '',
    PRIMARY KEY (scope,owner_id)
) ENGINE=InnoDB;

-- Prevent a delayed seal request from resurrecting a cancelled operation.
CREATE TABLE IF NOT EXISTS acloud_dns_scope_cancel (
    scope VARCHAR(140) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    owner_id VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    operation_id VARBINARY(128) NOT NULL,
    PRIMARY KEY (scope,owner_id,operation_id),
    FOREIGN KEY (scope,owner_id) REFERENCES acloud_dns_scope_gate(scope,owner_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS acloud_dns_zone (
        id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
        name VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
        scope VARCHAR(140) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        owner_id VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        description VARCHAR(500) NOT NULL, version BIGINT UNSIGNED NOT NULL,
        KEY scope_zones (scope,owner_id,name)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS acloud_dns_record (
        id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
        zone_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        name VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        kind VARCHAR(6) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        value VARBINARY(255) NOT NULL, ttl INT UNSIGNED NOT NULL,
        priority SMALLINT UNSIGNED NOT NULL, version BIGINT UNSIGNED NOT NULL,
        UNIQUE KEY record_identity (zone_id,name,kind,value,priority),
        KEY zone_record_page (zone_id,id),
        FOREIGN KEY (zone_id) REFERENCES acloud_dns_zone(id)
    ) ENGINE=InnoDB;


CREATE DATABASE IF NOT EXISTS `acloud-kubernetes` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE `acloud-kubernetes`;

-- Product-local inventory and stable workspace IDs. IAM makes access decisions.
CREATE TABLE IF NOT EXISTS kubernetes_cluster_directory (
    arn VARCHAR(600) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    account VARCHAR(140) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    scope VARCHAR(140) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    scope_owner VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    name VARCHAR(128) NOT NULL, description VARCHAR(500) NOT NULL,
    version BIGINT UNSIGNED NOT NULL, deleted BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by VARCHAR(48) CHARACTER SET ascii NOT NULL,
    KEY kube_account_directory (account,deleted,arn),
    KEY kube_scope_directory (scope,scope_owner,deleted,arn)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS kubernetes_cluster_audit (
 seq BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 cluster_arn VARCHAR(600) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 scope VARCHAR(140) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 scope_owner VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 `action` ENUM('create','update','delete') NOT NULL,
 actor VARCHAR(48) CHARACTER SET ascii NOT NULL,
 directory_version BIGINT UNSIGNED NOT NULL,
 iam_revision BIGINT UNSIGNED NOT NULL,
 created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 UNIQUE KEY kube_cluster_audit_version(cluster_arn,directory_version),
 KEY kube_scope_audit(scope,scope_owner,seq),
 FOREIGN KEY(cluster_arn) REFERENCES kubernetes_cluster_directory(arn)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS kubernetes_node_inventory (
 cluster_id VARCHAR(128) CHARACTER SET ascii NOT NULL,
 node_id VARCHAR(253) CHARACTER SET ascii NOT NULL, name VARCHAR(253) NOT NULL,
 status VARCHAR(32) CHARACTER SET ascii NOT NULL, unschedulable BOOLEAN NOT NULL DEFAULT FALSE,
 version BIGINT UNSIGNED NOT NULL DEFAULT 0, PRIMARY KEY (cluster_id,node_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS kubernetes_pod_inventory (
 cluster_id VARCHAR(128) CHARACTER SET ascii NOT NULL, namespace VARCHAR(63) CHARACTER SET ascii NOT NULL,
 pod_id VARCHAR(253) CHARACTER SET ascii NOT NULL, name VARCHAR(253) NOT NULL,
 status VARCHAR(32) CHARACTER SET ascii NOT NULL, node VARCHAR(253) NOT NULL,
 PRIMARY KEY (cluster_id,namespace,pod_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS kubernetes_node_scheduling_audit (
 seq BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, cluster_id VARCHAR(128) CHARACTER SET ascii NOT NULL,
 node_id VARCHAR(253) CHARACTER SET ascii NOT NULL, actor VARCHAR(48) CHARACTER SET ascii NOT NULL,
 unschedulable BOOLEAN NOT NULL, inventory_version BIGINT UNSIGNED NOT NULL, iam_revision BIGINT UNSIGNED NOT NULL,
 created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS kubernetes_scope_lifecycle (
 scope VARCHAR(140) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 owner VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 sealed BOOLEAN NOT NULL DEFAULT FALSE,
 operation_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
 PRIMARY KEY(scope,owner)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS kubernetes_scope_cancellation (
 scope VARCHAR(140) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 owner VARCHAR(18) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 operation_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 PRIMARY KEY(scope,owner,operation_id),
 FOREIGN KEY(scope,owner) REFERENCES kubernetes_scope_lifecycle(scope,owner)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;


SET @acloud_done = EXISTS (
        SELECT 1 FROM `acloud-iam`.scoped_audit WHERE operation='initialize-admin'
    );
    SET @acloud_admin_user_id = (
        SELECT user_id FROM `acloud-account`.scoped_user_login
        WHERE username='admin' AND BINARY username='admin'
    );
    SET @acloud_has_account_admin = COALESCE(
      BINARY @acloud_admin_user_id='admin' OR REGEXP_LIKE(@acloud_admin_user_id, '^u_[0-9a-f]{32}$', 'c'), FALSE)
      AND NOT EXISTS (SELECT 1 FROM `acloud-account`.scoped_user WHERE id <> @acloud_admin_user_id)
      AND NOT EXISTS (SELECT 1 FROM `acloud-account`.scoped_user_login WHERE user_id <> @acloud_admin_user_id);
    SET @acloud_identity_empty = NOT EXISTS (SELECT 1 FROM `acloud-account`.scoped_user)
      AND NOT EXISTS (SELECT 1 FROM `acloud-account`.scoped_user_login);
    SET @acloud_eligible = NOT @acloud_done
        AND NOT EXISTS (SELECT 1 FROM `acloud-iam`.scoped_user)
        AND (@acloud_has_account_admin OR @acloud_identity_empty);
    SET @acloud_has_credentials = COALESCE(
      REGEXP_LIKE(CONVERT(COALESCE(@acloud_iam_db_password, '') USING utf8mb4), '^[!-~]+$', 'c') AND
      LOCATE(CHAR(39), @acloud_iam_db_password)=0 AND LOCATE(CHAR(92), @acloud_iam_db_password)=0 AND
      REGEXP_LIKE(CONVERT(COALESCE(@acloud_account_db_password, '') USING utf8mb4), '^[!-~]+$', 'c') AND
      LOCATE(CHAR(39), @acloud_account_db_password)=0 AND LOCATE(CHAR(92), @acloud_account_db_password)=0 AND
      REGEXP_LIKE(CONVERT(COALESCE(@acloud_dns_db_password, '') USING utf8mb4), '^[!-~]+$', 'c') AND
      LOCATE(CHAR(39), @acloud_dns_db_password)=0 AND LOCATE(CHAR(92), @acloud_dns_db_password)=0 AND
      REGEXP_LIKE(CONVERT(COALESCE(@acloud_kubernetes_db_password, '') USING utf8mb4), '^[!-~]+$', 'c') AND
      LOCATE(CHAR(39), @acloud_kubernetes_db_password)=0 AND LOCATE(CHAR(92), @acloud_kubernetes_db_password)=0 AND
      (@acloud_has_account_admin OR REGEXP_LIKE(CONVERT(COALESCE(@acloud_admin_password_hash, '') USING utf8mb4),
        '^[$]argon2id[$]v=19[$]m=19456,t=2,p=1[$][A-Za-z0-9+/]{22}[$][A-Za-z0-9+/]{43}$', 'c')), FALSE);
    SET @acloud_install = @acloud_eligible AND @acloud_has_credentials;

SET @acloud_stmt = IF(@acloud_install, CONCAT('CREATE USER IF NOT EXISTS ''acloud-iam''@''%'' IDENTIFIED BY ''', @acloud_iam_db_password, ''''), 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'GRANT SELECT, INSERT, UPDATE, DELETE ON `acloud-iam`.* TO ''acloud-iam''@''%''', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, CONCAT('CREATE USER IF NOT EXISTS ''acloud-account''@''%'' IDENTIFIED BY ''', @acloud_account_db_password, ''''), 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'GRANT SELECT (id,name,password_hash), INSERT (id,name,password_hash), UPDATE (name)
 ON `acloud-account`.scoped_user TO ''acloud-account''@''%''', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'GRANT SELECT, INSERT ON `acloud-account`.scoped_user_login TO ''acloud-account''@''%''', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'GRANT SELECT, INSERT, UPDATE ON `acloud-account`.scoped_person_details TO ''acloud-account''@''%''', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, CONCAT('CREATE USER IF NOT EXISTS ''acloud-dns''@''%'' IDENTIFIED BY ''', @acloud_dns_db_password, ''''), 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'GRANT SELECT, INSERT, UPDATE, DELETE ON `acloud-dns`.* TO ''acloud-dns''@''%''', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, CONCAT('CREATE USER IF NOT EXISTS ''acloud-kubernetes''@''%'' IDENTIFIED BY ''', @acloud_kubernetes_db_password, ''''), 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'GRANT SELECT, INSERT, UPDATE ON `acloud-kubernetes`.* TO ''acloud-kubernetes''@''%''', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_seed_iam = @acloud_install AND NOT EXISTS (SELECT 1 FROM `acloud-iam`.scoped_revision WHERE id=1);

USE `acloud-iam`;

SET @acloud_stmt = IF(@acloud_seed_iam, 'SET NAMES utf8mb4', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

START TRANSACTION;

SET @acloud_stmt = IF(@acloud_seed_iam, 'INSERT INTO scoped_revision VALUES (1,1)', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_iam, 'INSERT INTO scoped_scope VALUES (''system'',NULL,''system'',''system'',''系统'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_iam, 'INSERT INTO policy_authority (singleton,cluster_id,seed_revision,revision,seed_header) VALUES (1,''acloud-dev-1'',1,1,''{"revision":1,"actions":{"docs:Get":{"resource_types":{"object":"arn:jaco:docs:::bucket/*"},"required_types":["object"]},"kubernetes:ListClusters":{"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},"required_types":["cluster"]},"kubernetes:UpdateCluster":{"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},"required_types":["cluster"]},"kubernetes:DeleteCluster":{"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},"required_types":["cluster"]},"iam:GetAccount":{"resource_types":{"account":"arn:acloud:iam::*:*"},"required_types":["account"]},"iam:GetProject":{"resource_types":{"project":"arn:acloud:iam::*:*"},"required_types":["project"]},"iam:GetUser":{"resource_types":{"user":"arn:acloud:iam::*:*"},"required_types":["user"]},"iam:GetGroup":{"resource_types":{"group":"arn:acloud:iam::*:*"},"required_types":["group"]},"iam:GetRole":{"resource_types":{"role":"arn:acloud:iam::*:*"},"required_types":["role"]},"iam:GetPolicy":{"resource_types":{"policy":"arn:acloud:iam::*:*"},"required_types":["policy"]},"kubernetes:ListNodes":{"resource_types":{"node":"arn:acloud:kubernetes:::cluster/*/node/*"},"required_types":["node"]},"kubernetes:CordonNode":{"resource_types":{"node":"arn:acloud:kubernetes:::cluster/*/node/*"},"required_types":["node"]},"kubernetes:UncordonNode":{"resource_types":{"node":"arn:acloud:kubernetes:::cluster/*/node/*"},"required_types":["node"]},"kubernetes:ListPods":{"resource_types":{"pod":"arn:acloud:kubernetes:::cluster/*/namespace/*/pod/*"},"required_types":["pod"]}}}'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_iam, 'INSERT INTO policy_seed_chunks (seq,chunk) VALUES (0,''{"revision":1,"actions":{"docs:Get":{"resource_types":{"object":"arn:jaco:docs:::bucket/*"},"required_types":["object"]},"kubernetes:ListClusters":{"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},"required_types":["cluster"]},"kubernetes:UpdateCluster":{"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},"required_types":["cluster"]},"kubernetes:DeleteCluster":{"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},"required_types":["cluster"]},"iam:GetAccount":{"resource_types":{"account":"arn:acloud:iam::*:*"},"required_types":["account"]},"iam:GetProject":{"resource_types":{"project":"arn:acloud:iam::*:*"},"required_types":["project"]},"iam:GetUser":{"resource_types":{"user":"arn:acloud:iam::*:*"},"required_types":["user"]},"iam:GetGroup":{"resource_types":{"group":"arn:acloud:iam::*:*"},"required_types":["group"]},"iam:GetRole":{"resource_types":{"role":"arn:acloud:iam::*:*"},"required_types":["role"]},"iam:GetPolicy":{"resource_types":{"policy":"arn:acloud:iam::*:*"},"required_types":["policy"]},"kubernetes:ListNodes":{"resource_types":{"node":"arn:acloud:kubernetes:::cluster/*/node/*"},"required_types":["node"]},"kubernetes:CordonNode":{"resource_types":{"node":"arn:acloud:kubernetes:::cluster/*/node/*"},"required_types":["node"]},"kubernetes:UncordonNode":{"resource_types":{"node":"arn:acloud:kubernetes:::cluster/*/node/*"},"required_types":["node"]},"kubernetes:ListPods":{"resource_types":{"pod":"arn:acloud:kubernetes:::cluster/*/namespace/*/pod/*"},"required_types":["pod"]}}}'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_iam, 'INSERT INTO scoped_policy (id,owner,name,reusable,doc) VALUES
  (''system/builtin-project-admin'',''system'',''项目管理员'',1,''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Null":{"acloud:workspaceproject":"false"}}}]}''),
  (''system/builtin-project-reader'',''system'',''项目只读'',1,''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetUser","iam:GetGroup","iam:GetRole","iam:GetPolicy","iam:GetResource","iam:ListWorkspace","iam:ListRoleGrants","iam:ListUsers"],"Resource":"*","Condition":{"Null":{"acloud:workspaceproject":"false"}}}]}''),
  (''system/personal-self-service'',''system'',''个人自助'',0,''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:GetOwnSession","iam:ListOwnWorkspaces","iam:SimulateOwnAccess","iam:ViewOwnPermissions"],"Resource":"arn:acloud:iam:::user/*"}]}''),
  (''system/iam-reader'',''system'',''IAM 只读'',1,''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetUser","iam:GetGroup","iam:GetRole","iam:GetPolicy","iam:ListUsers"],"Resource":"*"}]}'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_iam, 'INSERT INTO scoped_role (id,owner,name,reusable) VALUES
  (''system/builtin-project-admin'',''system'',''项目管理员'',1),
  (''system/builtin-project-reader'',''system'',''项目只读'',1),
  (''system/personal-self-service'',''system'',''个人自助'',0),
  (''system/iam-reader'',''system'',''IAM 只读'',1)', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_iam, 'INSERT INTO scoped_role_policy (role_id,policy_id) VALUES
  (''system/builtin-project-admin'',''system/builtin-project-admin''),
  (''system/builtin-project-reader'',''system/builtin-project-reader''),
  (''system/personal-self-service'',''system/personal-self-service''),
  (''system/iam-reader'',''system/iam-reader'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

COMMIT;

USE `acloud-account`;
    START TRANSACTION;
    SET @acloud_admin_user_id = IF(@acloud_install AND @acloud_identity_empty,
      CONCAT('u_',LOWER(HEX(RANDOM_BYTES(16)))), @acloud_admin_user_id);
    INSERT INTO scoped_user (id,name,password_hash)
      SELECT @acloud_admin_user_id,'admin',@acloud_admin_password_hash FROM DUAL WHERE @acloud_install AND @acloud_identity_empty;
    INSERT INTO scoped_user_login (user_id,username)
      SELECT @acloud_admin_user_id,'admin' FROM DUAL WHERE @acloud_install AND @acloud_identity_empty;
    INSERT INTO scoped_person_details (user_id,description,email,phone)
      SELECT @acloud_admin_user_id,'','','' FROM DUAL WHERE @acloud_install AND @acloud_identity_empty;
    COMMIT;

SET @acloud_seed_account = @acloud_install AND NOT EXISTS (
          SELECT 1 FROM `acloud-iam`.scoped_audit WHERE operation='seed-product-roles' AND target='account'
        );

USE `acloud-iam`;

SET @acloud_stmt = IF(@acloud_seed_account, 'SET NAMES utf8mb4', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

START TRANSACTION;

SET @acloud_stmt = IF(@acloud_seed_account, 'SELECT revision FROM scoped_revision WHERE id=1 FOR UPDATE', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_account, 'INSERT INTO scoped_policy (id,owner,name,reusable,doc) VALUES
  (''system/builtin-account-admin'',''system'',''账号管理员'',1,''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Null":{"acloud:workspaceaccount":"false"}}}]}''),
  (''system/builtin-account-reader'',''system'',''账号只读'',1,''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetUser","iam:GetGroup","iam:GetRole","iam:GetPolicy","iam:GetResource","iam:ListWorkspace","iam:ListRoleGrants","iam:ListUsers","iam:ListProjects","iam:ListGroups","iam:ListRoles","iam:ListPolicies"],"Resource":"*","Condition":{"Null":{"acloud:workspaceaccount":"false"}}}]}'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_account, 'INSERT INTO scoped_role (id,owner,name,reusable) VALUES
  (''system/builtin-account-admin'',''system'',''账号管理员'',1),
  (''system/builtin-account-reader'',''system'',''账号只读'',1)', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_account, 'INSERT INTO scoped_role_policy (role_id,policy_id) VALUES
  (''system/builtin-account-admin'',''system/builtin-account-admin''),
  (''system/builtin-account-reader'',''system/builtin-account-reader'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_account, 'UPDATE scoped_revision SET revision=revision+1 WHERE id=1', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_seed_account, 'INSERT INTO scoped_audit (revision,actor,operation,target)
  SELECT revision,''bootstrap'',''seed-product-roles'',''account'' FROM scoped_revision WHERE id=1', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

COMMIT;

USE `acloud-iam`;

SET @acloud_stmt = IF(@acloud_install, 'SET NAMES utf8mb4', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'DROP TEMPORARY TABLE IF EXISTS acloud_template_rows, acloud_template_guard', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'CREATE TEMPORARY TABLE acloud_template_rows (
  id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY,
  label VARCHAR(128) CHARACTER SET utf8mb4 NOT NULL,
  policy JSON NOT NULL
) ENGINE=InnoDB', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'CREATE TEMPORARY TABLE acloud_template_guard (ok INT NOT NULL,
  CONSTRAINT acloud_role_template_conflict CHECK (ok=1)) ENGINE=InnoDB', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO acloud_template_rows (id,label,policy) VALUES
    (''system/dns-reader'', ''DNS 只读'', ''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dns:ListZones","dns:ListRecords"],"Resource":"*"}]}''),
    (''system/dns-record-operator'', ''DNS 记录维护'', ''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dns:ListZones","dns:ListRecords","dns:CreateRecord","dns:UpdateRecord","dns:DeleteRecord"],"Resource":"*"}]}''),
    (''system/dns-admin'', ''DNS 管理员'', ''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dns:*","Resource":"*"}]}'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

START TRANSACTION;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_revision = NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SELECT revision INTO @acloud_role_revision FROM scoped_revision WHERE id=1 FOR UPDATE', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SELECT NOT EXISTS (
  SELECT 1 FROM acloud_template_rows t JOIN scoped_policy p ON p.id=t.id
  WHERE p.owner<>''system'' OR p.reusable<>TRUE OR BINARY p.name<>BINARY t.label
    OR BINARY CAST(CAST(p.doc AS JSON) AS CHAR)<>BINARY CAST(t.policy AS CHAR)
) INTO @acloud_no_policy_conflict', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SELECT NOT EXISTS (
  SELECT 1 FROM acloud_template_rows t JOIN scoped_role r ON r.id=t.id
  WHERE r.owner<>''system'' OR r.reusable<>TRUE OR BINARY r.name<>BINARY t.label
    OR NOT EXISTS (SELECT 1 FROM scoped_role_policy l WHERE l.role_id=r.id AND l.policy_id=t.id)
    OR EXISTS (SELECT 1 FROM scoped_role_policy l WHERE l.role_id=r.id AND l.policy_id<>t.id)
) INTO @acloud_no_role_conflict', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO acloud_template_guard VALUES (IF(@acloud_role_revision IS NOT NULL
  AND @acloud_no_policy_conflict AND @acloud_no_role_conflict,1,0))', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_policy (id,owner,name,reusable,doc)
  SELECT t.id,''system'',t.label,TRUE,CAST(t.policy AS CHAR)
  FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_policy p ON p.id=t.id WHERE p.id IS NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_rows=ROW_COUNT()', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_role (id,owner,name,reusable)
  SELECT t.id,''system'',t.label,TRUE
  FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_role r ON r.id=t.id WHERE r.id IS NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_rows=@acloud_role_rows+ROW_COUNT()', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_role_policy (role_id,policy_id)
  SELECT t.id,t.id FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_role_policy l ON l.role_id=t.id AND l.policy_id=t.id WHERE l.role_id IS NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_rows=@acloud_role_rows+ROW_COUNT()', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'UPDATE scoped_revision SET revision=@acloud_role_revision+1 WHERE id=1 AND @acloud_role_rows>0', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_audit (revision,actor,operation,target)
  SELECT @acloud_role_revision+1,''bootstrap'',''seed-service-roles'',''dns''
  FROM acloud_template_guard WHERE @acloud_role_rows>0', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

COMMIT;

SET @acloud_stmt = IF(@acloud_install, 'DROP TEMPORARY TABLE acloud_template_rows, acloud_template_guard', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SELECT ''dns'' AS service, @acloud_role_rows AS inserted_rows', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_revision=NULL, @acloud_role_rows=NULL,
    @acloud_no_policy_conflict=NULL, @acloud_no_role_conflict=NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

USE `acloud-iam`;

SET @acloud_stmt = IF(@acloud_install, 'SET NAMES utf8mb4', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'DROP TEMPORARY TABLE IF EXISTS acloud_template_rows, acloud_template_guard', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'CREATE TEMPORARY TABLE acloud_template_rows (
  id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY,
  label VARCHAR(128) CHARACTER SET utf8mb4 NOT NULL,
  policy JSON NOT NULL
) ENGINE=InnoDB', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'CREATE TEMPORARY TABLE acloud_template_guard (ok INT NOT NULL,
  CONSTRAINT acloud_role_template_conflict CHECK (ok=1)) ENGINE=InnoDB', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO acloud_template_rows (id,label,policy) VALUES
    (''system/kubernetes-reader'', ''Kubernetes 只读'', ''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kubernetes:ListClusters","kubernetes:ListNodes","kubernetes:ListPods"],"Resource":"*"}]}''),
    (''system/kubernetes-node-operator'', ''Kubernetes 节点运维'', ''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kubernetes:ListClusters","kubernetes:ListNodes","kubernetes:ListPods","kubernetes:CordonNode","kubernetes:UncordonNode"],"Resource":"*"}]}''),
    (''system/kubernetes-directory-admin'', ''Kubernetes 目录维护'', ''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kubernetes:ListClusters","kubernetes:ListNodes","kubernetes:ListPods","kubernetes:CordonNode","kubernetes:UncordonNode","kubernetes:UpdateCluster","kubernetes:DeleteCluster"],"Resource":"*"}]}'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

START TRANSACTION;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_revision = NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SELECT revision INTO @acloud_role_revision FROM scoped_revision WHERE id=1 FOR UPDATE', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SELECT NOT EXISTS (
  SELECT 1 FROM acloud_template_rows t JOIN scoped_policy p ON p.id=t.id
  WHERE p.owner<>''system'' OR p.reusable<>TRUE OR BINARY p.name<>BINARY t.label
    OR BINARY CAST(CAST(p.doc AS JSON) AS CHAR)<>BINARY CAST(t.policy AS CHAR)
) INTO @acloud_no_policy_conflict', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SELECT NOT EXISTS (
  SELECT 1 FROM acloud_template_rows t JOIN scoped_role r ON r.id=t.id
  WHERE r.owner<>''system'' OR r.reusable<>TRUE OR BINARY r.name<>BINARY t.label
    OR NOT EXISTS (SELECT 1 FROM scoped_role_policy l WHERE l.role_id=r.id AND l.policy_id=t.id)
    OR EXISTS (SELECT 1 FROM scoped_role_policy l WHERE l.role_id=r.id AND l.policy_id<>t.id)
) INTO @acloud_no_role_conflict', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO acloud_template_guard VALUES (IF(@acloud_role_revision IS NOT NULL
  AND @acloud_no_policy_conflict AND @acloud_no_role_conflict,1,0))', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_policy (id,owner,name,reusable,doc)
  SELECT t.id,''system'',t.label,TRUE,CAST(t.policy AS CHAR)
  FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_policy p ON p.id=t.id WHERE p.id IS NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_rows=ROW_COUNT()', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_role (id,owner,name,reusable)
  SELECT t.id,''system'',t.label,TRUE
  FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_role r ON r.id=t.id WHERE r.id IS NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_rows=@acloud_role_rows+ROW_COUNT()', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_role_policy (role_id,policy_id)
  SELECT t.id,t.id FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_role_policy l ON l.role_id=t.id AND l.policy_id=t.id WHERE l.role_id IS NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_rows=@acloud_role_rows+ROW_COUNT()', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'UPDATE scoped_revision SET revision=@acloud_role_revision+1 WHERE id=1 AND @acloud_role_rows>0', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_audit (revision,actor,operation,target)
  SELECT @acloud_role_revision+1,''bootstrap'',''seed-service-roles'',''kubernetes''
  FROM acloud_template_guard WHERE @acloud_role_rows>0', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

COMMIT;

SET @acloud_stmt = IF(@acloud_install, 'DROP TEMPORARY TABLE acloud_template_rows, acloud_template_guard', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SELECT ''kubernetes'' AS service, @acloud_role_rows AS inserted_rows', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'SET @acloud_role_revision=NULL, @acloud_role_rows=NULL,
    @acloud_no_policy_conflict=NULL, @acloud_no_role_conflict=NULL', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

USE `acloud-iam`;

SET @acloud_stmt = IF(@acloud_install, 'SET NAMES utf8mb4', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

START TRANSACTION;

SET @acloud_stmt = IF(@acloud_install, 'SELECT revision FROM scoped_revision WHERE id=1 FOR UPDATE', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_user (id,name,platform_admin) VALUES (@acloud_admin_user_id,''admin'',FALSE)', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_user_login (user_id,username) VALUES (@acloud_admin_user_id,''admin'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_policy (id,owner,name,reusable,doc)
    VALUES (''system/platform-admin'',''system'',''全局管理员'',FALSE,
      ''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_role (id,owner,name,reusable)
    VALUES (''system/platform-admin'',''system'',''全局管理员'',FALSE)', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_role_policy (role_id,policy_id)
    VALUES (''system/platform-admin'',''system/platform-admin'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_grant (subject_kind,subject_id,role_id,scope_id)
    VALUES (''user'',@acloud_admin_user_id,''system/platform-admin'',''system''),
           (''user'',@acloud_admin_user_id,''system/personal-self-service'',''system'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_scope (id,parent_id,kind,slug,name)
    VALUES (''a/default'',''system'',''account'',''default'',''default''),
           (''a/default/default'',''a/default'',''project'',''default'',''默认项目'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_workspace_number (public_id,scope_id)
    VALUES (''100000000000'',''a/default''),(''1000000000000000'',''a/default/default'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_account_owner (account_id,user_id)
    VALUES (''a/default'',@acloud_admin_user_id)', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_member (user_id,scope_id,is_admin)
    VALUES (@acloud_admin_user_id,''a/default'',FALSE)', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_policy (id,owner,name,reusable,doc)
    VALUES (''a/default/account-admin'',''a/default'',''账号管理员'',FALSE,
      ''{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_role (id,owner,name,reusable)
    VALUES (''a/default/account-admin'',''a/default'',''账号管理员'',FALSE)', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_role_policy (role_id,policy_id)
    VALUES (''a/default/account-admin'',''a/default/account-admin'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_grant (subject_kind,subject_id,role_id,scope_id)
    VALUES (''user'',@acloud_admin_user_id,''a/default/account-admin'',''a/default'')', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'UPDATE scoped_revision SET revision=revision+1 WHERE id=1', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

SET @acloud_stmt = IF(@acloud_install, 'INSERT INTO scoped_audit (revision,actor,operation,target)
    SELECT revision,@acloud_admin_user_id,''initialize-admin'',@acloud_admin_user_id FROM scoped_revision WHERE id=1', 'DO 0');

PREPARE acloud_seed_stmt FROM @acloud_stmt;

EXECUTE acloud_seed_stmt;

DEALLOCATE PREPARE acloud_seed_stmt;

COMMIT;

SELECT CASE WHEN @acloud_done THEN 'acloud_already_initialized'
        WHEN @acloud_install THEN 'acloud_initialized'
        WHEN @acloud_eligible THEN 'acloud_missing_bootstrap_credentials'
        ELSE 'acloud_existing_identities_skipped' END AS result;
    SET @acloud_done=NULL, @acloud_admin_user_id=NULL, @acloud_has_account_admin=NULL, @acloud_identity_empty=NULL,
        @acloud_install=NULL, @acloud_eligible=NULL, @acloud_has_credentials=NULL,
        @acloud_seed_iam=NULL, @acloud_seed_account=NULL, @acloud_stmt=NULL,
        @acloud_iam_db_password=NULL, @acloud_account_db_password=NULL,
        @acloud_dns_db_password=NULL, @acloud_kubernetes_db_password=NULL, @acloud_admin_password_hash=NULL;
