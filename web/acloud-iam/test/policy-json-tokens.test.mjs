import {test} from 'node:test';
import assert from 'node:assert/strict';
import {policyJsonTokens,formatPolicyJson} from '../src/policy-json-tokens.mjs';

test('JSON highlighting distinguishes keys, escaped strings, values and punctuation without rewriting text',()=>{
  const source=String.raw`{
  "key:\"" : "false: \"quoted\" <b>& 世界",
  "numbers": [-1.2e+30, 9223372036854775807],
  "values": [true, false, null]
}`;
  const tokens=policyJsonTokens(source);
  assert.doesNotThrow(()=>JSON.parse(source));
  assert.equal(tokens.map(x=>x.value).join(''),source);
  for(const [kind,expected] of Object.entries({
    key:[String.raw`"key:\""`,'"numbers"','"values"'],
    string:[String.raw`"false: \"quoted\" <b>& 世界"`],
    number:['-1.2e+30','9223372036854775807'],
    boolean:['true','false'],null:['null'],
    punctuation:['{',':',',',':','[',',',']',',',':','[',',',',',']','}'],
  })){
    assert.deepEqual(tokens.filter(x=>x.kind===kind).map(x=>x.value),expected);
  }
});

test('formatting preserves literal numeric precision and whitespace inside JSON strings',()=>{
  const compact='{"threshold":9223372036854775807,"condition":[1e+9," x  y ",[],{}]}';
  const pretty=formatPolicyJson(compact);
  assert.match(pretty,/\n  "threshold": 9223372036854775807,/);
  assert.deepEqual(policyJsonTokens(pretty).filter(x=>x.kind),policyJsonTokens(compact));
  assert.equal(formatPolicyJson('{invalid'),'{invalid');
});
