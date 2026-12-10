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
