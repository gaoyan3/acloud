import React,{useEffect,useRef} from 'react';

const scopeLabels={account:'账号',project:'项目',system:'系统'};

export function ScopeCaption({kind,name,children}){
  if(!name)return null;
  const label=scopeLabels[kind];
  return <p>{label&&label+'：'}{name}{children}</p>;
}

export function OperationPage({title,backLabel,backHref,follow,children,scopeName,scopeKind}){
  const heading=useRef(null);
  useEffect(()=>{heading.current?.focus();},[]);
  return <section className="iam-operation" data-testid="iam-operation">
    <nav className="iam-user-detail-back" aria-label="返回列表">
      <a href={backHref} onClick={follow}><span aria-hidden="true">←</span> {backLabel}</a>
    </nav>
    <header className="iam-user-detail-heading">
      <h1 ref={heading} tabIndex={-1}>{title}</h1>
      <ScopeCaption kind={scopeKind} name={scopeName}/>
    </header>
    {children}
  </section>;
}
