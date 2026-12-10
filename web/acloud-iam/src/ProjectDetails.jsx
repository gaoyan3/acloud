import React from 'react';
import {Tabs} from '@arco-design/web-react';
import '@arco-design/web-react/es/Tabs/style/css.js';
import {GroupDirectory} from './GroupDirectory.jsx';
import {IamCatalogue} from './IamCatalogue.jsx';
import {IamTableTextAction} from './IamList.jsx';
import {OperationPage} from './OperationPage.jsx';
import {projectDetailTabs} from './workspace.mjs';

const labels={groups:'用户组',roles:'角色',policies:'策略'};

export function ProjectDetails({project,account,tab,onTab,backHref,follow,workspace,
  refresh,showOwner,groupHref,roleHref,policyHref,onRoleAction,onGroupEdit,onGroupDelete,onPolicyDelete,onMetadata}){
  return <OperationPage title={project.name} scopeKind="project" scopeName={account?.name?[account.name,project.name].join(" / "):project.name}
    backHref={backHref} backLabel="返回项目列表" follow={follow}>
    <p>仅显示归属当前项目的对象，不包含账号或系统级对象。</p>
    <Tabs className="iam-catalogue-detail-tabs" activeTab={tab} onChange={onTab} lazyload destroyOnHide>
      {projectDetailTabs.map(key=><Tabs.TabPane key={key} title={labels[key]}>
        {tab!==key?null:key==='groups'?
          <GroupDirectory key={refresh} scope={project.id} allProjects={false} activeRole={workspace.active_role}
            projectOnly refresh={refresh} showOwner={showOwner} onEdit={onGroupEdit} onDelete={onGroupDelete}
            nameLink={group=><IamTableTextAction href={groupHref(group)} onClick={follow}
              title={group.code??group.name}>{group.code??group.name}</IamTableTextAction>}/>:
          <IamCatalogue key={refresh} workspace={workspace} kind={key==='roles'?'role':'policy'}
            projectOnly refresh={refresh} showOwner={showOwner} roleHref={roleHref}
            policyHref={policyHref} follow={follow} onRoleAction={onRoleAction} onDelete={onPolicyDelete}
            onMetadata={item=>onMetadata(key,item)}/>}
      </Tabs.TabPane>)}
    </Tabs>
  </OperationPage>;
}
