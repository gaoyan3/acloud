import {api} from './api.mjs';

function waitForPublication(signal) {
  signal?.throwIfAborted();
  return new Promise((resolve, reject) => {
    const stop = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', stop);
      resolve();
    }, 40);
    signal?.addEventListener('abort', stop, {once: true});
  });
}

// This endpoint is a read. Its 409 means IAM changed revisions during the
// query; the server reauthorizes the exact same scope and role on the retry.
async function readAuditPage(endpoint, body, signal) {
  const read = () => api(endpoint, {method: 'POST', body, signal});
  try {
    return await read();
  } catch (error) {
    if (error?.status !== 409 || signal?.aborted) throw error;
    await waitForPublication(signal);
    signal?.throwIfAborted();
    return read();
  }
}

export function readGrantAuditPage(body, signal) {
  return readAuditPage('/scoped/grant-audit-page', body, signal);
}

export function readRestrictedGrantAuditPage(body, signal) {
  return readAuditPage('/scoped/restricted-grant-audit-page', body, signal);
}
