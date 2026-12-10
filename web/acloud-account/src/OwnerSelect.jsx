import React,{useState} from 'react';
import {EscapeSelect as Select} from '@acloud/console-shell';
import {ServerPager,useServerPage} from './ServerPage.jsx';

export function OwnerSelect({value,onChange,...props}){
  const paging=useServerPage('/account/owner-options-page');
  const [selection,setSelection]=useState(null);
  const options=paging.data?.users.map(user=>({value:user.id,label:user.name+' · '+user.username}))??[];
  return <Select {...props} value={value} aria-label="账号负责人" showSearch placeholder="搜索已有用户"
    filterOption={false} onSearch={paging.changeQuery} loading={paging.loading} options={options}
    notFoundContent={paging.error??(paging.loading?'搜索中…':'没有可查看的用户')}
    status={paging.error?'error':undefined}
    renderFormat={(option,selected)=>option?.children??(selection?.value===selected?selection.label:selected)}
    onChange={id=>{setSelection(options.find(option=>option.value===id)??null);onChange?.(id);}}
    dropdownRender={menu=><>{menu}<div onMouseDown={e=>e.preventDefault()}>
      <ServerPager state={paging} label="负责人候选分页" count={options.length} noun="人" sizePicker={false}/>
    </div></>}/>;
}
