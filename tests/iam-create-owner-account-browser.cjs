// Real loopback IAM, Policy and MySQL fixture. Do not point at a live console.
const assert = require('node:assert/strict');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const origin = process.env.ACLOUD_SCOPE_UI;
const password = process.env.ACLOUD_CONSOLE_BROWSER_PASSWORD;
const account = 'a/default';
const peer = 'a/peer-owner-demo';

(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_EXECUTABLE,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(12000);
    const post = (path, data) => page.request.post(origin + '/api' + path, {data, headers: {Origin: origin}});
    assert.equal((await post('/login', {username: 'admin', password})).status(), 200);
    let revision = (await (await page.request.get(origin + '/api/session')).json()).revision;
    for (const change of [
      {kind: 'account', code: 'peer-owner-demo', name: 'Peer owner fixture', owner_user: 'admin'},
      {kind: 'project', account, code: 'scope-lab', name: 'Local owner project'},
      {kind: 'project', account: peer, code: 'scope-lab', name: 'Foreign owner project'},
    ]) {
      const response = await post('/scoped/changes', {expected_revision: revision, change});
      assert.equal(response.status(), 201, await response.text());
      revision = (await response.json()).revision;
    }
    const checkChoices = (within, query) => page.waitForResponse(r => {
      if (new URL(r.url()).pathname !== '/api/scoped/workspace-choices-page') return false;
      const request = r.request().postDataJSON();
      return request.within === within && request.query === query;
    });
    async function open(kind, tab, selectedScope, within) {
      await page.goto(origin + '/iam/' + tab + '?' + new URLSearchParams({scope: selectedScope}));
      const openForm = page.getByTestId('open-' + kind);
      const form = page.getByTestId('form-' + kind);
      const owner = form.getByTestId('owner-scope');
      const requests = [];
      const observe = r => {
        if (new URL(r.url()).pathname === '/api/scoped/workspace-choices-page'
            && r.postDataJSON()?.within === within) requests.push(r);
      };
      page.on('request', observe);
      await openForm.click();
      await owner.waitFor();
      await form.getByRole('button', {name:'取消',exact:true}).click();
      await form.waitFor({state:'hidden'});
      assert.equal(requests.length, 0, 'unused ownership selector must not request choices');
      await openForm.click();
      const loaded = checkChoices(within, '');
      await owner.click();
      const response = await loaded;
      assert.equal(response.status(), 200, await response.text());
      assert.equal(requests.length, 1, 'opening ownership selector loads its first page once');
      page.off('request', observe);
      return [owner, (await response.json()).items.map(x => x.id)];
    }
    for (const [kind, tab] of [['role', 'roles'], ['group', 'groups'], ['policy', 'policies']]) {
      const [owner, ids] = await open(kind, tab, account+'/default', account);
      assert.deepEqual(new Set(ids), new Set([account, account + '/default', account + '/scope-lab']));
      await page.getByRole('option', {name: /Local owner project/}).waitFor();
      assert.equal(await page.getByRole('option', {name: /Peer owner fixture|Foreign owner project/}).count(), 0);
      const searched = checkChoices(account, 'Foreign owner project');
      await owner.locator('input').fill('Foreign owner project');
      const response = await searched;
      assert.equal(response.status(), 200, await response.text());
      assert.deepEqual((await response.json()).items, []);
      if(kind==="policy"){
        const editor=page.locator("textarea[name=document_json]");
        await editor.fill(JSON.stringify({Version:"2012-10-17",Statement:[{Effect:"Allow",Action:"docs:Get",Resource:"*"}]}));
        assert.match(await editor.inputValue(),/docs:Get/);
        assert.equal(await page.locator("body > textarea").count(),0,"no detached measurement input on policy creation");
      }
    }
    const [, peerIds] = await open('role', 'roles', peer+'/default', peer);
    assert.deepEqual(new Set(peerIds), new Set([peer, peer+'/default', peer+'/scope-lab']));
    console.log('All three create forms restrict picker result and search to the current account; switching accounts replaces choices.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
