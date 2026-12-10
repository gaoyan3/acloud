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

    const create = async (type, id, filler) => {
      await t('nav-' + type).click();
      await t('new-record').click();
      await fill('record-id', id);
      await filler();
      const response = page.waitForResponse(r => r.url().endsWith('/api/changes') && r.request().method() === 'POST');
      await t('record-save').click();
      const r = await response;
      verify(r.status() === 200, await r.text());
      const publication = await r.json();
      await t('publish-notice').waitFor();
      return publication.revision;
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
    const rowFor = id => page.getByTestId('record-row').filter({ has: page.getByText(id,{exact:true}) });
    const saveRelation = async (button, target, key, expected) => {
      const row = rowFor('arn:aws:iam::111111111111:user/browser');
      await row.getByTestId(button).click();
      await t('relation-target').selectOption(target);
      await page.getByRole('dialog').getByRole('button', {name:'检查并预览'}).click();
      await page.getByRole('dialog').getByText(target, {exact:true}).waitFor();
      const response = page.waitForResponse(r => r.url().endsWith('/api/changes') && r.request().method()==='POST');
      await t('record-save').click();
      const r=await response;
      verify(r.ok(),await r.text());
      const changes=r.request().postDataJSON().identity_changes;
      assert.equal(changes.length,1);
      assert.equal(changes[0].id,'arn:aws:iam::111111111111:user/browser');
      assert.deepEqual(changes[0].value[key],expected);
      await row.waitFor();
    };
    await create('groups','browser-extra-group',()=>fill('group-roles','browser-role'));
    await t('nav-users').click();
    await saveRelation('row-add-to-group','browser-extra-group','groups',['browser-group','browser-extra-group']);
    await saveRelation('row-grant','browser-role','roles',['browser-role']);

    const deleted='arn:aws:iam::111111111111:user/browser-delete';
    await create('users',deleted,()=>fill('user-account','111111111111'));
    await rowFor(deleted).getByTestId('row-delete').click();
    await page.getByRole('dialog').getByText(deleted,{exact:true}).waitFor();
    await page.getByRole('dialog').getByRole('button',{name:'取消',exact:true}).click();
    await rowFor(deleted).getByTestId('row-delete').click();
    const deletion = page.waitForResponse(r=>r.url().endsWith('/api/changes') && r.request().method()==='POST');
    await t('record-delete-confirm').click();
    const removed=await deletion;
    verify(removed.ok(),await removed.text());
    assert.deepEqual(removed.request().postDataJSON().identity_changes,[{op:'delete',kind:'user',id:deleted}]);
    await rowFor(deleted).waitFor({state:'detached'});
    await t('nav-releases').click();
    await fill('release-revision', String(revision));
    await t('release-query').click();
    await t('release-summary').getByText('目标节点均已确认', { exact: true }).waitFor({ timeout: 15000 });
    // Inspect editable content after a real round-trip; the stored integer must
    // not have been rounded by any JS parser, transport, or detail response.
    await t('nav-policies').click();
    await page.getByText('browser-policy', { exact: true }).waitFor();
    await page.getByRole('row').filter({ hasText: 'browser-policy' }).getByTestId('row-edit').click();
    verify((await t('policy-raw').inputValue()).includes('9007199254740993'), 'stored number must stay exact');
    await page.getByRole('dialog').getByRole('button', { name: '取消', exact: true }).click();
    await t('nav-nodes').click();
    await page.getByText('edge-console', { exact: true }).waitFor();
    if (process.env.PORTAL_TEST_SCREENSHOT) await page.screenshot({path:process.env.PORTAL_TEST_SCREENSHOT, fullPage:true});
    await page.setViewportSize({width:390,height:844});
    await page.getByText('edge-console', { exact: true }).waitFor();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1);
    verify(!overflow, 'mobile viewport should not have page-level horizontal overflow');
    assert.deepEqual(faults, []);
    console.log(JSON.stringify({case:'chromium_login_publish_and_release',revision,precise_numeric_json:true,user_row_actions:true,mobile_viewport:390}));
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
