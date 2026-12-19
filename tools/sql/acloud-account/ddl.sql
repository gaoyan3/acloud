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

-- Account-only receipts; never duplicate credentials in this table.
CREATE TABLE IF NOT EXISTS scoped_password_reset_receipt (
 receipt_order BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 operation_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 user_id VARCHAR(48) CHARACTER SET ascii NOT NULL,
 committed_at DATETIME(6) NOT NULL,
 KEY password_reset_receipt_user_sequence (user_id,receipt_order),
 FOREIGN KEY (user_id) REFERENCES scoped_user(id) ON DELETE CASCADE
) ENGINE=InnoDB;
