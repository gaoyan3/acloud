import test from 'node:test';
import assert from 'node:assert/strict';
import {createEscapeStack} from '../../packages/console-shell/escape-stack.mjs';

function key(target,key='Escape',extras={}){
  const event=Object.assign(new Event('keydown',{cancelable:true}),{key,...extras});
  target.dispatchEvent(event);
  return event.defaultPrevented;
}

test('Escape closes only the most recently opened layer, then the parent',()=>{
  const target=new EventTarget(),stack=createEscapeStack(target),closed=[];
  const outer=stack.add(()=>{closed.push('drawer');outer();});
  const middle=stack.add(()=>{closed.push('menu');middle();});
  const inner=stack.add(()=>{closed.push('select');inner();});
  assert.equal(key(target),true);
  assert.deepEqual(closed,['select']);
  assert.equal(key(target,'Escape',{repeat:true}),true);
  assert.deepEqual(closed,['select']);
  assert.equal(key(target),true);
  assert.equal(key(target),true);
  assert.equal(key(target),false);
  assert.deepEqual(closed,['select','menu','drawer']);
});

test('closing a lower layer out of order does not leave stale listeners or affect IME',()=>{
  const target=new EventTarget(),stack=createEscapeStack(target),closed=[];
  const first=stack.add(()=>closed.push('first'));
  const last=stack.add(()=>{closed.push('last');last();});
  first();first();
  assert.equal(key(target,'Enter'),false);
  assert.equal(key(target,'Escape',{isComposing:true}),false);
  assert.equal(key(target,'Escape',{keyCode:229}),false);
  assert.deepEqual(closed,[]);
  assert.equal(key(target),true);
  assert.deepEqual(closed,['last']);
  assert.equal(key(target),false);
});

test('a busy top dialog can consume Escape without letting it cancel the parent',()=>{
  const target=new EventTarget(),stack=createEscapeStack(target),closed=[];
  stack.add(()=>closed.push('parent'));
  const release=stack.add(()=>{});
  assert.equal(key(target),true);
  assert.deepEqual(closed,[]);
  release();
  assert.equal(key(target),true);
  assert.deepEqual(closed,['parent']);
});
