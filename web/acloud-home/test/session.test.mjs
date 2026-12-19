import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isHomeSession, isLauncherSession } from '../src/api.mjs';

test('Home requires the identity-only session response',()=>{
  const session={mode:'scoped-db',authenticated:true,user:{id:'person'}};
  assert.equal(isHomeSession({...session,session_view:'home-v1'}),true);
  assert.equal(isHomeSession({...session,scopes:[]}),false);
  assert.equal(isHomeSession({...session,authenticated:false,session_view:'home-v1'}),false);
  assert.equal(isHomeSession({...session,user:null,session_view:'home-v1'}),false);
  assert.equal(isHomeSession({...session,mode:'other',session_view:'home-v1'}),false);
  assert.equal(isHomeSession({authenticated:true,expires_at:'2026-12-06T14:58:12Z'}),false);
});

test('Launcher context has its own authenticated response type',()=>{
  const context={mode:'scoped-db',authenticated:true,user:{id:'person'},session_view:'workspace-v1',selected:null};
  assert.equal(isLauncherSession(context),true);
  assert.equal(isHomeSession(context),false);
  assert.equal(isLauncherSession({...context,session_view:'home-v1'}),false);
  assert.equal(isLauncherSession({...context,authenticated:false}),false);
  assert.equal(isLauncherSession({...context,user:{id:''}}),false);
});
