-- Initialize reusable Kubernetes templates on the IAM MySQL instance. No user grants.
USE `acloud-iam`;
SET NAMES utf8mb4;
DROP TEMPORARY TABLE IF EXISTS acloud_template_rows, acloud_template_guard;
CREATE TEMPORARY TABLE acloud_template_rows (
  id VARCHAR(200) CHARACTER SET ascii PRIMARY KEY,
  label VARCHAR(128) CHARACTER SET utf8mb4 NOT NULL,
  policy JSON NOT NULL
) ENGINE=InnoDB;
CREATE TEMPORARY TABLE acloud_template_guard (ok INT NOT NULL,
  CONSTRAINT acloud_role_template_conflict CHECK (ok=1)) ENGINE=InnoDB;
INSERT INTO acloud_template_rows (id,label,policy) VALUES
    ('system/kubernetes-reader', 'Kubernetes 只读', '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kubernetes:ListClusters","kubernetes:ListNodes","kubernetes:ListPods"],"Resource":"*"}]}'),
    ('system/kubernetes-node-operator', 'Kubernetes 节点运维', '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kubernetes:ListClusters","kubernetes:ListNodes","kubernetes:ListPods","kubernetes:CordonNode","kubernetes:UncordonNode"],"Resource":"*"}]}'),
    ('system/kubernetes-directory-admin', 'Kubernetes 目录维护', '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kubernetes:ListClusters","kubernetes:ListNodes","kubernetes:ListPods","kubernetes:CordonNode","kubernetes:UncordonNode","kubernetes:UpdateCluster","kubernetes:DeleteCluster"],"Resource":"*"}]}');
START TRANSACTION;
SET @acloud_role_revision = NULL;
SELECT revision INTO @acloud_role_revision FROM scoped_revision WHERE id=1 FOR UPDATE;
SELECT NOT EXISTS (
  SELECT 1 FROM acloud_template_rows t JOIN scoped_policy p ON p.id=t.id
  WHERE p.owner<>'system' OR p.reusable<>TRUE OR BINARY p.name<>BINARY t.label
    OR BINARY CAST(CAST(p.doc AS JSON) AS CHAR)<>BINARY CAST(t.policy AS CHAR)
) INTO @acloud_no_policy_conflict;
SELECT NOT EXISTS (
  SELECT 1 FROM acloud_template_rows t JOIN scoped_role r ON r.id=t.id
  WHERE r.owner<>'system' OR r.reusable<>TRUE OR BINARY r.name<>BINARY t.label
    OR NOT EXISTS (SELECT 1 FROM scoped_role_policy l WHERE l.role_id=r.id AND l.policy_id=t.id)
    OR EXISTS (SELECT 1 FROM scoped_role_policy l WHERE l.role_id=r.id AND l.policy_id<>t.id)
) INTO @acloud_no_role_conflict;
INSERT INTO acloud_template_guard VALUES (IF(@acloud_role_revision IS NOT NULL
  AND @acloud_no_policy_conflict AND @acloud_no_role_conflict,1,0));
INSERT INTO scoped_policy (id,owner,name,reusable,doc)
  SELECT t.id,'system',t.label,TRUE,CAST(t.policy AS CHAR)
  FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_policy p ON p.id=t.id WHERE p.id IS NULL;
SET @acloud_role_rows=ROW_COUNT();
INSERT INTO scoped_role (id,owner,name,reusable)
  SELECT t.id,'system',t.label,TRUE
  FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_role r ON r.id=t.id WHERE r.id IS NULL;
SET @acloud_role_rows=@acloud_role_rows+ROW_COUNT();
INSERT INTO scoped_role_policy (role_id,policy_id)
  SELECT t.id,t.id FROM acloud_template_rows t CROSS JOIN acloud_template_guard g
  LEFT JOIN scoped_role_policy l ON l.role_id=t.id AND l.policy_id=t.id WHERE l.role_id IS NULL;
SET @acloud_role_rows=@acloud_role_rows+ROW_COUNT();
UPDATE scoped_revision SET revision=@acloud_role_revision+1 WHERE id=1 AND @acloud_role_rows>0;
INSERT INTO scoped_audit (revision,actor,operation,target)
  SELECT @acloud_role_revision+1,'bootstrap','seed-service-roles','kubernetes'
  FROM acloud_template_guard WHERE @acloud_role_rows>0;
COMMIT;
DROP TEMPORARY TABLE acloud_template_rows, acloud_template_guard;
SELECT 'kubernetes' AS service, @acloud_role_rows AS inserted_rows;
SET @acloud_role_revision=NULL, @acloud_role_rows=NULL,
    @acloud_no_policy_conflict=NULL, @acloud_no_role_conflict=NULL;
