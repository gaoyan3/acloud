import assert from 'node:assert/strict';
import test from 'node:test';
import {grantAuditScopeLabel} from '../src/grant-audit-scope.mjs';

const account = {id:'a/example',kind:'account',name:'示例账号'};
const project = {id:'a/example/observability',kind:'project',name:'示例账号 / 可观测'};

test('account awards and old project-wide awards remain visibly distinct', () => {
  assert.equal(grantAuditScopeLabel({scope:account.id,all_projects:false},account),'账号：示例账号');
  assert.equal(grantAuditScopeLabel({scope:account.id,all_projects:true},account),'全部项目（*） · 示例账号');
});

test('a project audit row names the parent and project, not just the active filter', () => {
  assert.equal(grantAuditScopeLabel({scope:project.id,all_projects:false},project),'项目：示例账号 / 可观测');
  assert.equal(grantAuditScopeLabel({scope:project.id,all_projects:true},project),'项目：示例账号 / 可观测');
});

test('unknown or mismatched metadata does not borrow the selected account or project name', () => {
  assert.equal(grantAuditScopeLabel({scope:'a/other'},account),'账号：a/other');
  assert.equal(grantAuditScopeLabel({scope:account.id,all_projects:true},project),'全部项目（*） · a/example');
  assert.equal(grantAuditScopeLabel({scope:project.id},{...project,kind:'account'}),'项目：a/example/observability');
  assert.equal(grantAuditScopeLabel({scope:'a/example/retired'},undefined),'项目：a/example/retired');
});

test('system, missing and unknown scope representations stay explicit', () => {
  assert.equal(grantAuditScopeLabel({scope:'system'},project),'系统级');
  assert.equal(grantAuditScopeLabel({},project),'—');
  assert.equal(grantAuditScopeLabel({scope:'future-scope'},account),'future-scope');
});
