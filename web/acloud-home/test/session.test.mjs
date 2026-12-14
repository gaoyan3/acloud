import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isHomeSession } from '../src/api.mjs';

test('Home requires the identity-only session response',()=>{
  const session={mode:'scoped-db',authenticated:true,user:{id:'person'}};
  assert.equal(isHomeSession({...session,session_view:'home-v1'}),true);
  assert.equal(isHomeSession({...session,scopes:[]}),false);
  assert.equal(isHomeSession({...session,authenticated:false,session_view:'home-v1'}),false);
  assert.equal(isHomeSession({...session,user:null,session_view:'home-v1'}),false);
  assert.equal(isHomeSession({...session,mode:'other',session_view:'home-v1'}),false);
  assert.equal(isHomeSession({authenticated:true,expires_at:'2026-12-06T14:58:12Z'}),false);
});
