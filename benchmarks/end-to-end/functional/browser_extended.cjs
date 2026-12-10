/* Optional actual Chromium test; requires playwright-core and a browser. */
const { chromium } = require(process.env.PLAYWRIGHT_MODULE ?? 'playwright-core');
const assert = require('node:assert/strict');

const url = process.env.PORTAL_TEST_URL;
const password = process.env.PORTAL_TEST_PASSWORD;
assert(url && password);
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_EXECUTABLE || undefined,
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const faults = [];
    page.on('pageerror', error => faults.push(String(error)));
    const t = name => page.getByTestId(name);
    const fill = (name, value) => t(name).fill(value);
    const verify = (condition, message) => assert(condition, message);
    await page.goto(url);
    await fill('login-password', password);
    await t('login-submit').click();
    await t('nav-policies').waitFor();


    const save = async (button = 'record-save') => {
      const response = page.waitForResponse(r => r.url().endsWith('/api/changes') && r.request().method() === 'POST');
      await t(button).click();
      const r = await response;
      verify(r.status() === 200, await r.text());
      const publication = await r.json();
      await page.getByRole('dialog').waitFor({state:'hidden'});
      await t('publish-notice').getByText(new RegExp(`已提交 #${publication.revision}\\b`)).waitFor();
      return publication.revision;
    };
    const confirmRelease = async (revision) => {
      await t('nav-releases').click();
      await fill('release-revision', String(revision));
      await t('release-query').click();
      const card = t('release-summary');
      await card.getByRole('heading',{name:`发布 #${revision}`,exact:true}).waitFor();
      await card.getByText('目标节点均已确认', { exact: true }).waitFor({ timeout: 15000 });
      await card.getByText('edge-console', {exact:true}).waitFor();
    };
    const afterEdge = async (revision, expect) => {
      await confirmRelease(revision);
      const r = await fetch(process.env.PORTAL_TEST_EDGE_URL + '/v1/iam/check-user', {
        method:'POST', headers:{Authorization:'Bearer '+process.env.PORTAL_TEST_CHECK_TOKEN,
                               'Content-Type':'application/json'},
        body: JSON.stringify({action:'docs:Get',
          caller:{kind:'user',account:'111111111111',id:'arn:aws:iam::111111111111:user/browser'},
          checks:[{action:'docs:Get',resource:'arn:jaco:docs:::bucket/browser',
                   resource_type:'object',resource_account:'111111111111'}]})
      });
      const data = await r.json();
      assert.equal(r.status,200,JSON.stringify(data));
      assert.equal(data.revision,revision);
      assert.equal(data.decision,expect);
      console.log(JSON.stringify({case:'actual_edge_after_browser_publish',revision,decision:expect}));
    };
    const create = async (type, id, filler) => {
      await t('nav-' + type).click();
      await t('new-record').click();
      await fill('record-id', id);
      await filler();
      return save();
    };

    const document = '{"Version":"2012-10-17","Statement":[' +
      '{"Effect":"Allow","Action":"docs:Get","Resource":"arn:jaco:docs:::bucket/browser"},' +
      '{"Effect":"Allow","Action":"docs:Get","Resource":"arn:jaco:docs:::bucket/browser-precision","Condition":{"NumericEquals":{"example:counter":9007199254740993}}}]}';
    await create('policies', 'browser-policy', async () => {
      await t('policy-kind').selectOption('identity');
      await fill('policy-scope', 'browser-scope');
      await fill('policy-raw', document);
    });
    await create('roles', 'browser-role', () => fill('role-scopes', 'browser-scope'));
    await create('groups', 'browser-group', () => fill('group-roles', 'browser-role'));
    const revision = await create('users', 'arn:aws:iam::111111111111:user/browser', async () => {
      await fill('user-account', '111111111111');
      await fill('user-groups', 'browser-group');
    });
    await afterEdge(revision, 'allow');
    // Inspect editable content after a real round-trip; the stored integer must
    // not have been rounded by any JS parser, transport, or detail response.
    await t('nav-policies').click();
    await page.getByText('browser-policy', { exact: true }).waitFor();
    await page.getByRole('row').filter({ hasText: 'browser-policy' }).getByTestId('row-edit').click();
    verify((await t('policy-raw').inputValue()).includes('9007199254740993'), 'stored number must stay exact');
    const denied = document.replace('"Allow","Action":"docs:Get","Resource":"arn:jaco:docs:::bucket/browser"}',
      '"Deny","Action":"docs:Get","Resource":"arn:jaco:docs:::bucket/browser"}');
    verify(denied !== document, 'main statement must have changed');
    await fill('policy-raw', denied);
    const denyRev = await save();
    assert.equal(denyRev,revision+1);
    await afterEdge(denyRev,'explicit_deny');
    await t('nav-roles').click();
    await page.getByRole('row').filter({ hasText:'browser-role' }).getByTestId('row-delete').click();
    await page.getByRole('dialog').getByText('删除后该身份标识不能重新使用。边缘节点在接收更新后生效。').waitFor();
    const revokeRev = await save('record-delete-confirm');
    assert.equal(revokeRev,denyRev+1);
    await afterEdge(revokeRev,'implicit_deny');
    await t('nav-policies').click();
    await page.getByRole('row').filter({ hasText:'browser-policy' }).getByTestId('row-delete').click();
    const deleteRev = await save('record-delete-confirm');
    assert.equal(deleteRev,revokeRev+1);
    await afterEdge(deleteRev,'implicit_deny');
    await t('nav-policies').click();
    await page.getByText('seed-1',{exact:true}).waitFor();
    assert.equal(await page.getByText('browser-policy',{exact:true}).count(),0);
    await t('nav-nodes').click();
    await page.getByText('edge-console', { exact: true }).waitFor();
    if (process.env.PORTAL_TEST_SCREENSHOT) await page.screenshot({path:process.env.PORTAL_TEST_SCREENSHOT, fullPage:true});
    await page.setViewportSize({width:390,height:844});
    await page.getByText('edge-console', { exact: true }).waitFor();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1);
    verify(!overflow, 'mobile viewport should not have page-level horizontal overflow');
    assert.deepEqual(faults, []);
    console.log(JSON.stringify({case:'chromium_login_publish_and_release',revision,denyRev,revokeRev,deleteRev,precise_numeric_json:true,mobile_viewport:390}));
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
