-- Fresh install only. Import these Account role definitions on the IAM database host.
USE `acloud-iam`;
SET NAMES utf8mb4;
START TRANSACTION;
SELECT revision FROM scoped_revision WHERE id=1 FOR UPDATE;
INSERT INTO scoped_policy (id,owner,name,reusable,doc) VALUES
  ('system/builtin-account-admin','system','账号管理员',1,'{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Null":{"acloud:workspaceaccount":"false"}}}]}'),
  ('system/builtin-account-reader','system','账号只读',1,'{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetUser","iam:GetGroup","iam:GetRole","iam:GetPolicy","iam:GetResource","iam:ListWorkspace","iam:ListRoleGrants","iam:ListUsers","iam:ListProjects","iam:ListGroups","iam:ListRoles","iam:ListPolicies"],"Resource":"*","Condition":{"Null":{"acloud:workspaceaccount":"false"}}}]}');
INSERT INTO scoped_role (id,owner,name,reusable) VALUES
  ('system/builtin-account-admin','system','账号管理员',1),
  ('system/builtin-account-reader','system','账号只读',1);
INSERT INTO scoped_role_policy (role_id,policy_id) VALUES
  ('system/builtin-account-admin','system/builtin-account-admin'),
  ('system/builtin-account-reader','system/builtin-account-reader');
UPDATE scoped_revision SET revision=revision+1 WHERE id=1;
INSERT INTO scoped_audit (revision,actor,operation,target)
  SELECT revision,'bootstrap','seed-product-roles','account' FROM scoped_revision WHERE id=1;
COMMIT;
