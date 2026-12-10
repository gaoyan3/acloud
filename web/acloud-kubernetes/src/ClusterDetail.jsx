import React, { useRef } from 'react';
import {Button} from '@arco-design/web-react';
import {EscapeDrawer as Drawer} from '@acloud/console-shell';
import '@arco-design/web-react/es/Drawer/style/css.js';
import { KubeMark, StatusTag, nodeCount, value } from './presentation.jsx';

export default function ClusterDetail({ cluster, scopeName, onClose }) {
  const closeButton=useRef(null);
  return <Drawer visible={!!cluster} width="min(480px,100vw)" title="集群详情" focusLock autoFocus
    footer={<Button ref={closeButton} onClick={onClose}>关闭详情</Button>}
    afterOpen={()=>closeButton.current?.focus?.()} onCancel={onClose}
    getPopupContainer={() => document.body} unmountOnExit>
    {cluster && <div className="kw-detail">
      <div className="kw-detail-head">
        <KubeMark size={34} />
        <div><h2>{value(cluster.name)}</h2><code>{value(cluster.id)}</code></div>
        <StatusTag status={cluster.status} />
      </div>
      <dl>
        <div><dt>工作区</dt><dd>{value(scopeName)}</dd></div>
        <div><dt>提供商</dt><dd>{value(cluster.provider)}</dd></div>
        <div><dt>地域</dt><dd>{value(cluster.region)}</dd></div>
        <div><dt>Kubernetes 版本</dt><dd>{value(cluster.version)}</dd></div>
        <div><dt>节点数</dt><dd>{nodeCount(cluster.nodes)}</dd></div>
      </dl>
    </div>}
  </Drawer>;
}

