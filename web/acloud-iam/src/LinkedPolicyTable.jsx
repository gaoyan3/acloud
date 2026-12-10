import React from 'react';
import {Empty,Table} from '@arco-design/web-react';
import {IamListText,IamTableTextAction,iamResourceColumn} from './IamList.jsx';

export function LinkedPolicyTable({items,loading,showOwner,actions,policyHref,onPolicyClick}){
  const columns=[
    {title:'策略名称',dataIndex:'name',render:(name,item)=>policyHref?
      <IamTableTextAction title={name} aria-label={'查看策略 '+name} href={policyHref(item)} onClick={onPolicyClick}>{name}</IamTableTextAction>:<IamListText value={name}/>},
    iamResourceColumn(265),
    {title:'实际归属',dataIndex:'owner',render:(_,item)=>showOwner?.(item)??<IamListText value={item.owner?.label}/>},
    ...(actions?[{title:'操作',width:96,align:'right',render:(_,item)=><div className="iam-list-row-actions">{actions(item)}</div>}]:[]),
  ];
  return <div className="iam-linked-policy-table" role="region" aria-label="已关联策略表格">
    <Table className="iam-list-table" tableLayoutFixed columns={columns} data={items} rowKey="id"
      scroll={{x:600}} loading={loading} pagination={false} size="small" border={false}
      noDataElement={<Empty description="当前没有可查看的关联策略。"/>}/>
  </div>;
}
