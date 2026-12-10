-- Run once on a fresh IAM database after init.sql. Credentials belong to Account, not IAM.
-- @acloud_admin_user_id must be the identity returned by Account/admin.sql.
USE `acloud-iam`;
SET NAMES utf8mb4;
START TRANSACTION;
SELECT revision FROM scoped_revision WHERE id=1 FOR UPDATE;
INSERT INTO scoped_user (id,name,platform_admin) VALUES (@acloud_admin_user_id,'admin',FALSE);
INSERT INTO scoped_user_login (user_id,username) VALUES (@acloud_admin_user_id,'admin');

  INSERT INTO scoped_policy (id,owner,name,reusable,doc)
    VALUES ('system/platform-admin','system','全局管理员',FALSE,
      '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}');
  INSERT INTO scoped_role (id,owner,name,reusable)
    VALUES ('system/platform-admin','system','全局管理员',FALSE);
  INSERT INTO scoped_role_policy (role_id,policy_id)
    VALUES ('system/platform-admin','system/platform-admin');
  INSERT INTO scoped_grant (subject_kind,subject_id,role_id,scope_id)
    VALUES ('user',@acloud_admin_user_id,'system/platform-admin','system'),
           ('user',@acloud_admin_user_id,'system/personal-self-service','system');
  INSERT INTO scoped_scope (id,parent_id,kind,slug,name)
    VALUES ('a/default','system','account','default','default'),
           ('a/default/default','a/default','project','default','默认项目');
  INSERT INTO scoped_workspace_number (public_id,scope_id)
    VALUES ('100000000000','a/default'),('1000000000000000','a/default/default');
  INSERT INTO scoped_account_owner (account_id,user_id)
    VALUES ('a/default',@acloud_admin_user_id);
  INSERT INTO scoped_member (user_id,scope_id,is_admin)
    VALUES (@acloud_admin_user_id,'a/default',FALSE);
  -- Ordinary objects owned by the default account, not system templates.
  INSERT INTO scoped_policy (id,owner,name,reusable,doc)
    VALUES ('a/default/account-admin','a/default','账号管理员',FALSE,
      '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}');
  INSERT INTO scoped_role (id,owner,name,reusable)
    VALUES ('a/default/account-admin','a/default','账号管理员',FALSE);
  INSERT INTO scoped_role_policy (role_id,policy_id)
    VALUES ('a/default/account-admin','a/default/account-admin');
  INSERT INTO scoped_grant (subject_kind,subject_id,role_id,scope_id)
    VALUES ('user',@acloud_admin_user_id,'a/default/account-admin','a/default');
  UPDATE scoped_revision SET revision=revision+1 WHERE id=1;
  INSERT INTO scoped_audit (revision,actor,operation,target)
    SELECT revision,@acloud_admin_user_id,'initialize-admin',@acloud_admin_user_id FROM scoped_revision WHERE id=1;
COMMIT;
