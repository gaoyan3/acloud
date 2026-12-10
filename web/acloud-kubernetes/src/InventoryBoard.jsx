import React,{useState} from 'react';
import {Alert,Button,Input,Spin,Table,Tag} from '@arco-design/web-react';
import {EscapePopconfirm as Popconfirm,EscapeSelect as Select} from '@acloud/console-shell';
import {clusterHref,inventoryHref,mutateNodeScheduling} from './api.mjs';
import {KubeMark,StatusTag,value} from './presentation.jsx';
import {PageFooter,useServerPages} from './serverPages.jsx';

const EMPTY=[];
const inventoryStatus={
  notready:['未就绪','red'],
  not_ready:['未就绪','red'],
  succeeded:['已完成','green'],
  failed:['失败','red'],
  terminating:['终止中','orange'],
  pending:['等待中','arcoblue'],
};

function InventoryStatus({status}){
  const label=inventoryStatus[String(status??'').toLowerCase()];
  return label?<Tag color={label[1]} className="kw-status"><span className="kw-dot"/>{label[0]}</Tag>:<StatusTag status={status}/>;
}

export function InventoryBoard({kind,selected,requested,scopeNames,loginUrl}){
  const isNode=kind==='nodes';
  const title=isNode?'节点':'Pod';
  const [cluster,setCluster]=useState('');
  const [namespaceDraft,setNamespaceDraft]=useState('');
  const [namespace,setNamespace]=useState('');
  const [clusterInput,setClusterInput]=useState('');
  const [pickerOpen,setPickerOpen]=useState(false);
  const [pickerQuery,setPickerQuery]=useState('');
  const [searchDraft,setSearchDraft]=useState('');
  const [search,setSearch]=useState('');
  const [reload,setReload]=useState(0);
  const [busy,setBusy]=useState(false);
  const [notice,setNotice]=useState('');
  const [mutationError,setMutationError]=useState('');
  const {scope,role}=requested;
  const criteria=JSON.stringify([kind,scope,role,cluster,namespace,search,reload]);
  const inventory=useServerPages(criteria,after=>scope
    ?inventoryHref(kind,scope,role,{cluster,namespace,q:search,after}):null);
  const items=Array.isArray(inventory.data?.items)?inventory.data.items:EMPTY;
  const pickerKey=JSON.stringify([scope,role,pickerQuery]);
  const picker=useServerPages(pickerKey,after=>scope&&pickerOpen
    ?clusterHref(scope,role,{q:pickerQuery,after,limit:10}):null);
  const labels=new Map();
  for(const row of picker.data?.items??EMPTY)labels.set(row.id,row.name||row.id);
  for(const row of items)if(row.cluster&&!labels.has(row.cluster))labels.set(row.cluster,row.cluster_name||row.cluster);
  if(cluster&&!labels.has(cluster))labels.set(cluster,cluster);
  const clusterOptions=[{value:'',label:'全部集群'},...[...labels].map(([value,label])=>({value,label}))];

  const refresh=()=>setReload(v=>v+1);
  function resetMessages(){setNotice('');setMutationError('');}
  function selectCluster(next){resetMessages();setCluster(next??'');}
  function applyNamespace(next){
    const exact=String(next??'').trim();
    setNamespaceDraft(exact);
    if(exact!==namespace){resetMessages();setNamespace(exact);}
  }

  async function scheduleNode(node,unschedulable){
    if(busy)return;
    setBusy(true);
    resetMessages();
    try{
      await mutateNodeScheduling(scope,role,node,unschedulable);
      setNotice(node.name+(unschedulable?' 已标记为禁止调度':' 已标记为可调度'));
      refresh();
    }catch(error){setMutationError(error?.message||'无法保存节点调度标记，请重试。');}
    finally{setBusy(false);}
  }

  const describeCluster=row=><div className="kw-provider">
    <span>{value(row.cluster_name||row.cluster)}</span>
    {row.scope&&<small>{scopeNames.get(row.scope)||row.scope}</small>}
  </div>;
  const actionColumn={title:'操作',width:104,render:(_,node)=>{
    const action=node.unschedulable?'恢复调度':'禁止调度';
    return <Popconfirm title={action+'？仅修改目录标记，不会操作真实集群。'}
      onOk={()=>scheduleNode(node,!node.unschedulable)}>
      <Button type="text" size="small" aria-label={action+' '+node.name} disabled={busy}>{action}</Button>
    </Popconfirm>;
  }};
  const columns=isNode?[
    {title:'节点名称',dataIndex:'name',width:200,render:name=><strong>{value(name)}</strong>},
    {title:'所属集群',width:200,render:(_,row)=>describeCluster(row)},
    {title:'节点状态',dataIndex:'status',width:115,render:status=><InventoryStatus status={status}/>},
    {title:'调度标记',dataIndex:'unschedulable',width:142,render:flag=><Tag color={flag?'orange':'green'}>{flag?'已禁止调度':'可调度'}</Tag>},
    actionColumn,
  ]:[
    {title:'Pod 名称',dataIndex:'name',width:220,render:name=><strong>{value(name)}</strong>},
    {title:'命名空间',dataIndex:'namespace',width:140,render:ns=><code>{value(ns)}</code>},
    {title:'所属集群',width:180,render:(_,row)=>describeCluster(row)},
    {title:'状态',dataIndex:'status',width:105,render:status=><InventoryStatus status={status}/>},
    {title:'节点',dataIndex:'node',width:160,render:node=><code>{value(node)}</code>},
  ];
  const filtered=!!(cluster||namespace||search);
  const error=inventory.error;

  return <>
    <section className="kw-page-heading">
      <div><div className="kw-eyebrow"><KubeMark size={18}/> Kubernetes</div><h1>{title}</h1>
        <p>{isNode?'查看当前工作区中有权访问的节点，按集群筛选。':'查看当前工作区中有权访问的 Pod，按集群或命名空间筛选。'}</p></div>
      <Button type="secondary" disabled={!scope||inventory.pending} onClick={refresh}>刷新</Button>
    </section>
    <div className="kw-fixture" data-testid="inventory-label">
      {isNode?'仅修改目录的调度标记，不调用 Kubernetes API，不会驱逐 Pod。':'仅展示目录记录，不调用 Kubernetes API。'}
    </div>
    {notice&&<Alert className="kw-inventory-alert" type="success" content={notice}/>}
    {mutationError&&<Alert className="kw-inventory-alert" type="error" content={mutationError}/>}
    {!scope?<div className="kw-empty" role="status">
      <strong>还没有选定工作区</strong>
      <p>请从账号和项目筛选器选择范围。</p>
    </div>:<section className="kw-board" data-testid={isNode?'node-board':'pod-board'}>
      <header className="kw-board-top">
        <div><h2>{title}列表</h2><p>{selected?.name??'工作区'}</p></div>
        <div className="kw-tools kw-inventory-tools">
          <Select aria-label="筛选集群" value={cluster} options={clusterOptions} onChange={selectCluster}
            showSearch filterOption={false} onSearch={q=>setPickerQuery(q.trim())}
            onVisibleChange={open=>{if(open)setPickerOpen(true);}} loading={picker.pending}/>
          {(picker.next||picker.previous)&&<div className="kw-tools" aria-label="集群选项分页">
            <Button size="mini" disabled={!picker.previous} onClick={picker.previous??undefined}>上一批集群</Button>
            <Button size="mini" disabled={!picker.next} onClick={picker.next??undefined}>下一批集群</Button>
          </div>}
          <Input.Search aria-label="输入集群 ID" value={clusterInput} onChange={setClusterInput}
            onSearch={v=>selectCluster(v.trim())} placeholder="或输入集群 ID" searchButton="定位"/>
          <Input.Search aria-label={'搜索'+title} value={searchDraft} allowClear placeholder={'搜索'+title+'名称或 ID'}
            searchButton="搜索" onChange={setSearchDraft} onClear={()=>setSearch('')}
            onSearch={q=>setSearch(String(q??'').trim())}/>
          {!isNode&&<Input.Search aria-label="命名空间" value={namespaceDraft} allowClear
            placeholder="输入命名空间" searchButton="筛选"
            onChange={setNamespaceDraft} onClear={()=>applyNamespace('')} onSearch={applyNamespace}/>}
        </div>
      </header>
      {inventory.pending?<div className="kw-busy" role="status"><Spin tip={'正在加载'+title+'…'}/></div>:
        error?<div className="kw-empty" role="status"><strong>{error.status===403?'没有查看'+title+'的权限':
          error.status===401?'登录已失效':'暂时无法加载'+title}</strong>
          <p>{error.message}</p>
          {error.status===401?<a className="kw-login" href={loginUrl}>重新登录</a>:
            error.status!==403&&<Button onClick={refresh}>重试</Button>}
        </div>:!items.length?<div className="kw-empty" role="status">
          <strong>{filtered?'没有匹配的'+title:'此工作区暂无可见'+title}</strong>
          {filtered&&<Button type="text" onClick={()=>{selectCluster('');setClusterInput('');applyNamespace('');setSearch('');setSearchDraft('');}}>清除筛选</Button>}
        </div>:<Table rowKey={row=>JSON.stringify([row.cluster,row.namespace,row.id])} columns={columns} data={items}
          border={false} scroll={{x:isNode?797:805}} pagination={false}/>}
      {!inventory.pending&&!error&&<PageFooter page={inventory} count={items.length} label={title}/>}
    </section>}
  </>;
}
