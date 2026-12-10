// Keep the source text intact: styling must never change the displayed or copied JSON.
// Match quoted tokens first so literals and punctuation inside strings remain strings.
export function policyJsonTokens(source){
  const pattern=/"(?:[^"\\]|\\[\s\S])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b|[{}\[\],:]/g;
  const keyTail=/[\t\n\r ]*:/y;
  const tokens=[];
  let offset=0;
  for(const match of source.matchAll(pattern)){
    const value=match[0];
    if(match.index>offset)tokens.push({value:source.slice(offset,match.index)});
    offset=match.index+value.length;
    keyTail.lastIndex=offset;
    const kind=value[0]==='"'?(keyTail.test(source)?'key':'string'):
      value==='null'?'null':value==='true'||value==='false'?'boolean':
      /^[-0-9]/.test(value)?'number':'punctuation';
    tokens.push({value,kind});
  }
  if(offset<source.length)tokens.push({value:source.slice(offset)});
  return tokens;
}

// Re-indent tokens, not JavaScript values, to avoid rounding numeric conditions.
export function formatPolicyJson(source){
  try{JSON.parse(source);}catch{return source;}
  const tokens=policyJsonTokens(source).filter(token=>token.kind);
  let depth=0;
  const newline=()=> '\n'+'  '.repeat(depth);
  return tokens.map(({value},i)=>{
    const prev=tokens[i-1]?.value,next=tokens[i+1]?.value;
    if(value==='{'||value==='['){
      depth++;
      return value+(next==='}'||next===']'?'':newline());
    }
    if(value==='}'||value===']'){
      depth--;
      return (prev==='{'||prev==='['?'':newline())+value;
    }
    if(value===',')return value+newline();
    if(value===':')return ': ';
    return value;
  }).join('');
}
