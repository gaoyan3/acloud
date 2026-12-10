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
