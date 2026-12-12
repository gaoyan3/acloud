import React,{useEffect,useState} from "react";
import {Alert,Empty,Table,Tag} from "@arco-design/web-react";
import {EscapeSelect as Select} from "@acloud/console-shell";
import {api,errorText} from "./api.mjs";
import {IAM_LIST_PAGE_SIZE,IamListPager,IamListText,IamListToolbar} from "./IamList.jsx";

const operations=[
  {value:"",label:"全部变更"},
  {value:"role",label:"创建角色"},
  {value:"role_policies",label:"更新关联策略"},
];

function references(items){
  return items.length?<ul className="iam-role-history-references">
    {items.map(item=><li key={item.id}><code>{item.arn||item.id}</code></li>)}
  </ul>:<span className="iam-list-muted">—</span>;
}

function eventTime(value){
  const date=new Date(value);
  return Number.isFinite(date.getTime())
    ?<time dateTime={date.toISOString()}>{date.toISOString().slice(0,19).replace("T"," ")}</time>
    :<span className="iam-list-muted">—</span>;
}

export function RolePolicyHistory({scope,role,activeRole,refresh}){
  const [trail,setTrail]=useState([null]);
  const [limit,setLimit]=useState(IAM_LIST_PAGE_SIZE);
  const [operation,setOperation]=useState("");
  const [canFilter,setCanFilter]=useState(false);
  const [reply,setReply]=useState(null);
  const [attempt,setAttempt]=useState(0);
  const request=JSON.stringify({scope,role,active_role:activeRole??null,limit,cursor:trail.at(-1),
    ...(operation?{operation}:{})});
  const key=JSON.stringify([request,attempt,refresh]);
  const current=reply?.key===key?reply:null;
  const page=current?.page;
  const items=page?.items??[];
  useEffect(()=>{
    const ctrl=new AbortController();
    const clearUnsupportedFilter=()=>{
      setCanFilter(false);
      setTrail([null]);
      setOperation("");
    };
    api("/scoped/role-policy-audit-page",{method:"POST",body:request,signal:ctrl.signal})
      .then(page=>{if(!ctrl.signal.aborted){
        const supported=page?.available===true&&page?.operation_filter_supported===true;
        // Never render an unfiltered response under a selected filter.
        if(operation&&page?.available===true&&!supported){
          clearUnsupportedFilter();
          return;
        }
        setCanFilter(supported);
        setReply({key,page});
      }})
      .catch(error=>{
        if(ctrl.signal.aborted)return;
        // Older IAM Servers reject the unknown operation field at JSON parsing.
        // Retry only that read, never an authorization or availability failure.
        if(operation&&error.status===400&&error.message==="无效字段或 JSON"){
          clearUnsupportedFilter();
          return;
        }
        setReply({key,error});
      });
    return()=>ctrl.abort();
  },[key,request,operation]);
  const error=current?.error;
  return <section className="iam-list-panel" aria-label="策略变更记录">
    <IamListToolbar refresh={()=>{setTrail([null]);setAttempt(n=>n+1);}} refreshLabel="刷新策略变更记录">
      {canFilter&&<Select aria-label="筛选策略变更类型" size="small" style={{width:150}}
        options={operations} value={operation} onChange={value=>{setTrail([null]);setOperation(value);}}/>}
    </IamListToolbar>
    {error?<Alert className="iam-list-error" type={error.status===403?"warning":"error"}
      content={error.status===403?"当前角色没有查看此角色策略变更记录的权限。":
        error.status===404?"当前 IAM Server 不支持策略变更记录查询。":errorText(error)}/>:
      page?.available===false?<Alert className="iam-list-error" type="info" content="当前 IAM 数据库未启用策略变更明细。"/>:
      <>
        <Table className="iam-list-table" tableLayoutFixed size="small" border={false}
          data={items} pagination={false} scroll={{x:955}} rowKey="revision" loading={!page}
          noDataElement={<Empty description={operation?"没有匹配的策略变更记录。":"暂无策略变更记录。"}/>} columns={[
            {title:"时间（UTC）",dataIndex:"created_at_ms",width:164,render:eventTime},
            {title:"操作者 ID",dataIndex:"actor",width:168,render:v=><IamListText value={v}/>},
            {title:"变更",dataIndex:"operation",width:153,render:(v,row)=><div className="iam-role-history-operation">
              <Tag color={v==="role"?"arcoblue":"gray"}>{v==="role"?"创建角色":"更新关联策略"}</Tag>
              {row.details_omitted&&<span>部分引用未显示</span>}
            </div>},
            {title:"新增策略",dataIndex:"attached",render:references},
            {title:"移除策略",dataIndex:"detached",render:references},
          ]}/>
        <IamListPager label="策略变更记录分页" number={trail.length} count={items.length} hasPage={Boolean(page)}
          limit={limit} limits={[15,30]} limitLabel="策略变更记录每页条数"
          onLimit={value=>{setTrail([null]);setLimit(value);}}
          hasNext={Boolean(page?.next_cursor)} onPrevious={()=>setTrail(t=>t.slice(0,-1))}
          onNext={()=>{if(page?.next_cursor)setTrail(t=>[...t,page.next_cursor]);}}/>
      </>}
  </section>;
}
