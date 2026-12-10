const literal=Symbol('json-number');
const isObject=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const list=value=>Array.isArray(value)?value:typeof value==='string'?[value]:[];
function selector(statement,positive,negative){
  if(Object.hasOwn(statement,positive)&&Object.hasOwn(statement,negative))
    return {kind:'invalid',values:[]};
  for(const [key,kind] of [[positive,'include'],[negative,'exclude']]){
    if(Object.hasOwn(statement,key)){
      const values=list(statement[key]);
      return values.length&&values.every(x=>typeof x==='string')?{kind,values}:{kind:'invalid',values:[]};
    }
  }
  return {kind:'absent',values:[]};
}
function format(value){
  if(isObject(value)&&literal in value)return value[literal]??'（数值请核对原始 JSON）';
  if(Array.isArray(value))return '['+value.map(format).join(', ')+']';
  if(isObject(value))return '{'+Object.entries(value).map(([k,v])=>JSON.stringify(k)+': '+format(v)).join(', ')+'}';
  return JSON.stringify(value);
}
export function readPolicyStatements(document){
  if(typeof document!=='string'||!document.trim())return {state:'missing',rules:[]};
  try{
    const root=JSON.parse(document,(_,v,c)=>typeof v==='number'?{[literal]:c?.source??null}:v);
    if(!isObject(root)||!Object.hasOwn(root,'Statement'))return {state:'invalid',rules:[]};
    const statements=Array.isArray(root.Statement)?root.Statement:[root.Statement];
    if(!statements.every(isObject))return {state:'invalid',rules:[]};
    return {state:'ok',version:typeof root.Version==='string'?root.Version:'',rules:statements.map((s,i)=>({
      number:i+1,sid:typeof s.Sid==='string'?s.Sid:'',
      effect:s.Effect==='Allow'||s.Effect==='Deny'?s.Effect:null,
      actions:selector(s,'Action','NotAction'),resources:selector(s,'Resource','NotResource'),
      principal:Object.hasOwn(s,'Principal')?{label:'Principal',text:format(s.Principal)}:
        Object.hasOwn(s,'NotPrincipal')?{label:'NotPrincipal',text:format(s.NotPrincipal)}:null,
      conditions:isObject(s.Condition)?Object.entries(s.Condition).map(([operator,entries])=>({
        operator,entries:isObject(entries)?Object.entries(entries).map(([key,v])=>[key,format(v)]):[['',format(entries)]],
      })):s.Condition===undefined?[]:[{operator:'无法解析的条件',entries:[['',format(s.Condition)]]}]
    }))};
  }catch{return {state:'invalid',rules:[]};}
}
