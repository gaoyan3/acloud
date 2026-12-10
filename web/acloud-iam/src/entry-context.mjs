import {syncWorkspaceLocation} from '@acloud/console-shell/workspace-url';
import {editingAction,readWorkspace} from './workspace.mjs';
import {api} from './api.mjs';
export const entryKey=({scope,role,error,projectMode,operation})=>JSON.stringify([scope??null,role??null,error??null,projectMode??null,editingAction(operation)?operation:null]);
// Pin only the selection returned by IAM. A denied or revoked explicit
// selection must remain visible as unavailable, never widen to another role.
export function pinWorkspace(entry,loc){
  if(!entry.scope_unavailable&&!entry.role_unavailable&&entry.selected?.id&&
      entryKey(loc)===entryKey(readWorkspace())){
    syncWorkspaceLocation({scope:entry.selected.id,role:loc.role});
    return {...entry,entryKey:entryKey(readWorkspace())};
  }
  return entry;
}
export async function loadEntry(loc,signal){
  if(loc.error)throw new Error(loc.error);
  const data=await api('/scoped/workspace-context',{method:'POST',signal,
    body:JSON.stringify({product:'iam',scope:loc.scope??null,role:loc.role??null})});
  if(data?.session_view!=='workspace-v1'||!data.user)throw new Error('IAM 服务未切换到当前版本。');
  return {...data,entryKey:entryKey(loc)};
}
