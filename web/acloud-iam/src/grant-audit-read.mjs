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
export async function readGrantAuditPage(body, signal) {
  const read = () => api('/scoped/grant-audit-page', {method: 'POST', body, signal});
  try {
    return await read();
  } catch (error) {
    if (error?.status !== 409 || signal?.aborted) throw error;
    await waitForPublication(signal);
    signal?.throwIfAborted();
    return read();
  }
}
