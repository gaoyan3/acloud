import React from 'react';
import { Tag } from '@arco-design/web-react';

export function KubeMark({ size = 28 }) {
  return <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
    <path d="M16 2.7 27.1 8l2.7 12.2-7.8 9H10l-7.8-9L4.9 8 16 2.7Z" fill="currentColor" />
    <circle cx="16" cy="16" r="5.5" stroke="white" strokeWidth="1.4" />
    <path d="M16 7.5v17 M7.7 14.1l16.6 3.8 M9.4 21.3l13.2-10.6 M9.4 10.7l13.2 10.6" stroke="white" strokeWidth="1.25" strokeLinecap="round" />
    <circle cx="16" cy="16" r="1.4" fill="white" />
  </svg>;
}

const statusMap = {
  ready: ['就绪', 'green'], healthy: ['就绪', 'green'], active: ['运行中', 'green'],
  running: ['运行中', 'green'], pending: ['准备中', 'arcoblue'],
  upgrading: ['升级中', 'arcoblue'], maintenance: ['维护中', 'orange'], degraded: ['需关注', 'orange'],
  unavailable: ['不可用', 'red'], offline: ['离线', 'gray'], stopped: ['已停止', 'gray'],
};
export const statusMeta = status => statusMap[String(status).toLowerCase()] ?? ['未知', 'gray'];
export const value = field => (field == null || field === '') ? '—' : String(field);
export function nodeCount(nodes) {
  if (Number.isInteger(nodes) && nodes >= 0) return String(nodes);
  if (Array.isArray(nodes)) return String(nodes.length);
  if (nodes && typeof nodes === 'object') {
    const total = nodes.total ?? nodes.capacity, ready = nodes.ready ?? nodes.available;
    if (Number.isInteger(total) && total >= 0) return Number.isInteger(ready) && ready >= 0 ? ready + ' / ' + total : String(total);
  }
  return '—';
}
export function StatusTag({ status }) {
  const [label, color] = statusMeta(status);
  return <Tag color={color} className="kw-status"><span className="kw-dot" />{label}</Tag>;
}
