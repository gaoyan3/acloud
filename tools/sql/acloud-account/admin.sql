-- Initialize the empty Account database after acloud-account/ddl.sql.
-- To change only the existing admin password, explicitly SET @acloud_admin_reset = 1.
-- In this same mysql session privately set @acloud_admin_password_hash to
-- the administrator's Argon2id PHC. Pass the returned user_id to the IAM seed.
-- Role and authority initialization is never performed by Account.
USE `acloud-account`;
SET NAMES utf8mb4;
DROP TEMPORARY TABLE IF EXISTS acloud_account_admin_guard;
CREATE TEMPORARY TABLE acloud_account_admin_guard (
  mode TINYINT NOT NULL,
  CONSTRAINT acloud_account_admin_valid_hash_and_target CHECK (mode IN (0,1))
) ENGINE=InnoDB;

START TRANSACTION;
SET @acloud_admin_user_id = NULL;
SELECT user_id INTO @acloud_admin_user_id FROM scoped_user_login
  WHERE username='admin' AND BINARY username='admin' FOR UPDATE;
INSERT INTO acloud_account_admin_guard
  SELECT IF(
    COALESCE(REGEXP_LIKE(@acloud_admin_password_hash,
      '^[$]argon2id[$]v=19[$]m=19456,t=2,p=1[$][A-Za-z0-9+/]{22}[$][A-Za-z0-9+/]{43}$','c'),FALSE),
    CASE
        WHEN COALESCE(@acloud_admin_reset,0)=0
          AND NOT EXISTS (SELECT 1 FROM scoped_user)
          AND NOT EXISTS (SELECT 1 FROM scoped_user_login)
          THEN 0
        WHEN @acloud_admin_reset=1 AND EXISTS (
          SELECT 1 FROM scoped_user AS u
          JOIN scoped_user_login AS l ON l.user_id=u.id
          WHERE u.id=@acloud_admin_user_id AND BINARY l.username='admin'
        ) THEN 1
        ELSE -1
      END,
    -1
  );
SET @acloud_admin_user_id = IF((SELECT mode FROM acloud_account_admin_guard)=0,
  CONCAT('u_',LOWER(HEX(RANDOM_BYTES(16)))), @acloud_admin_user_id);
INSERT INTO scoped_user (id,name,password_hash)
  SELECT @acloud_admin_user_id,'admin',@acloud_admin_password_hash FROM acloud_account_admin_guard WHERE mode=0;
INSERT INTO scoped_user_login (user_id,username)
  SELECT @acloud_admin_user_id,'admin' FROM acloud_account_admin_guard WHERE mode=0;
INSERT INTO scoped_person_details (user_id,description,email,phone)
  SELECT @acloud_admin_user_id,'','','' FROM acloud_account_admin_guard WHERE mode=0;
UPDATE scoped_user AS u
JOIN scoped_user_login AS l ON l.user_id=u.id
JOIN acloud_account_admin_guard AS g ON g.mode=1
SET u.password_hash=@acloud_admin_password_hash
WHERE u.id=@acloud_admin_user_id AND BINARY l.username='admin';
COMMIT;
SELECT IF(mode=0,'initialized','password_reset') AS result, 'admin' AS username, @acloud_admin_user_id AS user_id
FROM acloud_account_admin_guard;
DROP TEMPORARY TABLE acloud_account_admin_guard;
SET @acloud_admin_password_hash=NULL;
SET @acloud_admin_reset=NULL;
