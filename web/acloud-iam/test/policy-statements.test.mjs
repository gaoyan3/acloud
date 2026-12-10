import test from 'node:test';
import assert from 'node:assert/strict';
import {readPolicyStatements} from '../src/policy-statements.mjs';

test('each statement keeps effect, scope, wildcard and negated selectors separate',()=>{
  const {rules}=readPolicyStatements('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dns:List*","dns:GetZone"],"Resource":"*"},{"Sid":"NoDelete","Effect":"Deny","NotAction":"dns:List*","NotResource":["arn:acloud:dns:::zone/safe"],"NotPrincipal":{"AWS":"arn:aws:iam::123456789012:root"}}]}');
  assert.deepEqual(rules.map(r=>[r.number,r.effect,r.sid]),[[1,'Allow',''],[2,'Deny','NoDelete']]);
  assert.deepEqual(rules[0].actions,{kind:'include',values:['dns:List*','dns:GetZone']});
  assert.deepEqual(rules[0].resources,{kind:'include',values:['*']});
  assert.deepEqual(rules[1].actions,{kind:'exclude',values:['dns:List*']});
  assert.deepEqual(rules[1].resources,{kind:'exclude',values:['arn:acloud:dns:::zone/safe']});
  assert.equal(rules[1].principal.label,'NotPrincipal');
});
test('single statements, nested conditions and large numeric literals display without rounding',()=>{
  const {rules}=readPolicyStatements('{"Statement":{"Effect":"Allow","Action":"docs:Get","Condition":{"NumericGreaterThan":{"quota":9007199254740993},"ForAllValues:StringLikeIfExists":{"tags":["prod-*","stage-*"]},"Bool":{"secured":true}}}}');
  assert.equal(rules.length,1);
  assert.equal(rules[0].resources.kind,'absent');
  assert.equal(rules[0].conditions[0].entries[0][1],'9007199254740993');
  assert.equal(rules[0].conditions[1].operator,'ForAllValues:StringLikeIfExists');
  assert.equal(rules[0].conditions[1].entries[0][1],'["prod-*", "stage-*"]');
  assert.equal(rules[0].conditions[2].entries[0][1],'true');
});
test('empty, missing and malformed documents are distinct from valid selectors',()=>{
  assert.equal(readPolicyStatements('').state,'missing');
  assert.equal(readPolicyStatements('{').state,'invalid');
  assert.equal(readPolicyStatements('{"Statement":[false]}').state,'invalid');
  assert.equal(readPolicyStatements('{"Statement":[]}').rules.length,0);
  const {rules}=readPolicyStatements('{"Statement":{"Effect":"Nope","Action":42,"Resource":"*","NotResource":"*"}}');
  assert.equal(rules[0].effect,null);
  assert.equal(rules[0].actions.kind,'invalid');
  assert.equal(rules[0].resources.kind,'invalid');
});
