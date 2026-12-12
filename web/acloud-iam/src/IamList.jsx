import React,{useState} from 'react';
import {Alert,Button,Checkbox,Input,Space} from '@arco-design/web-react';
import {EscapeModal as Modal,EscapePopover as Popover,EscapeSelect as Select} from '@acloud/console-shell';
import {IconLeft,IconRefresh,IconRight,IconSettings} from '@arco-design/web-react/icon';
import {ResourceName} from './ResourceName.jsx';
import './IamList.css';

export const IAM_LIST_PAGE_SIZE=30;

// Use a native button for in-page details, a link for navigation.
export function IamTableTextAction({href,children,...props}){
  return href?<a className="iam-table-text-action" href={href} {...props}>{children}</a>:
    <button className="iam-table-text-action" type="button" {...props}>{children}</button>;
}

export function IamListHeading({title,description,children}){
  return <header className="iam-list-heading">
    <div className="iam-list-title-row">
      <h1>{title}</h1>
      {children&&<div className="iam-list-heading-actions">{children}</div>}
    </div>
    {description&&<Alert className="iam-group-notice" type="info" content={description}/>}
  </header>;
}

export function IamColumnSettings({label,options,visible,onChange}){
  return <Popover trigger="click" position="br" title="显示列" content={<div className="iam-group-column-settings">
    {Object.entries(options).map(([key,text])=><Checkbox key={key} checked={visible.includes(key)}
      onChange={checked=>onChange(key,checked)}>{text}</Checkbox>)}
  </div>}><Button type="outline" icon={<IconSettings/>} aria-label={'设置'+label+'表格列'}/></Popover>;
}

export function useIamColumnSettings(label,options,enabled=true){
  const [hidden,setHidden]=useState([]);
  const settings=enabled&&<IamColumnSettings label={label} options={options}
    visible={Object.keys(options).filter(key=>!hidden.includes(key))}
    onChange={(key,checked)=>setHidden(prev=>checked?prev.filter(v=>v!==key):[...prev,key])}/>;
  return {settings,columns:items=>enabled?items.filter(c=>!Object.hasOwn(options,c.dataIndex)||!hidden.includes(c.dataIndex)):items};
}

// Match the group list: search and filters on the left, tools and primary action on the right.
export function IamListToolbar({children,actions,refresh,refreshLabel='刷新列表',settings,className=''}){
  return <div className={'iam-list-toolbar iam-list-toolbar-split '+className}>
    <div className="iam-list-controls">{children}</div>
    {(refresh||settings||actions)&&<div className="iam-list-tools" role="group" aria-label="列表操作">
      {refresh&&<Button type="outline" icon={<IconRefresh/>} title={refreshLabel} aria-label={refreshLabel} onClick={refresh}/>}
      {settings}
      {actions}
    </div>}
  </div>;
}

export function IamListSearch({name,placeholder,value,onChange,onSearch,children,...tools}){
  return <IamListToolbar {...tools}>
    <Input.Search allowClear aria-label={name} placeholder={placeholder} value={value}
      searchButton="搜索" onChange={onChange} onSearch={value=>onSearch(value.trim())}
      onClear={()=>onSearch('')}/>
    {children}
  </IamListToolbar>;
}

export function IamListPager({label,number,count,hasNext,hasPage,onPrevious,onNext,limit,onLimit,limitLabel='每页条数',limits=[15,30,50]}){
  return <nav className="iam-list-pager" aria-label={label}>
    <span aria-live="polite">第 {number} 页{hasPage&&count!=null?' · 本页 '+count+' 条':''}</span>
    <Space size={6}>
      {onLimit&&<Select aria-label={limitLabel} size="small" value={limit} style={{width:106}} onChange={onLimit}
        options={limits.map(v=>({value:v,label:v+' 条 / 页'}))}/>}
      <Button type="outline" size="small" icon={<IconLeft/>} aria-label="上一页"
        disabled={!hasPage||number===1} onClick={onPrevious}/>
      <Button type="outline" size="small" icon={<IconRight/>} aria-label="下一页"
        disabled={!hasNext} onClick={onNext}/>
    </Space>
  </nav>;
}

export function IamListText({value,className=''}) {
  return <span className={'iam-list-text '+className} title={value||undefined}>{value||'—'}</span>;
}

function IamResourceCell({arn,name}){
  const [open,setOpen]=useState(false);
  if(!arn)return <span className="iam-list-muted">—</span>;
  return <>
    <Button type="text" size="mini" className="iam-list-arn" title={arn}
      aria-label={'查看资源名 '+name} onClick={()=>setOpen(true)}>
      <code><span>{arn.slice(0,-14)}</span><span>{arn.slice(-14)}</span></code>
    </Button>
    {open&&<Modal visible focusLock title={'资源名 · '+name} onCancel={()=>setOpen(false)}
      footer={<Button onClick={()=>setOpen(false)}>关闭</Button>}>
      <ResourceName arn={arn} initiallyOpen/>
    </Modal>}
  </>;
}

export function iamResourceColumn(width=240){
  return {title:'资源名',dataIndex:'arn',width,render:(arn,row)=>
    <IamResourceCell arn={arn} name={row.name||row.username||row.slug||row.id}/>};
}
