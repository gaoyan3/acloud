/* Optional Chromium acceptance test, launched by account-switch-e2e.py. */
const assert = require('node:assert/strict');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.PORTAL_ACCOUNT_TEST_URL;
const code = process.env.PORTAL_ACCOUNT_TEST_KEY;
assert(base && code);
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_EXECUTABLE || undefined,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  try {
    const context = await browser.newContext({ignoreHTTPSErrors:base.startsWith('https://')});
    const left = await context.newPage();
    const errors=[];
    left.on('pageerror',e=>errors.push(e.message));
    await left.goto(base+'/#users?account=lab-west');
    if (base.startsWith('https://')) {
      assert.equal(await left.getByRole('link',{name:'使用组织账号登录'}).count(),0);
      await left.getByLabel('密码',{exact:true}).waitFor();
    }
    await left.getByTestId('login-username').fill('gaoyan');
    await left.getByTestId('login-password').fill(code);
    await left.getByTestId('login-submit').click();
    await left.getByText('高岩',{exact:true}).waitFor();
    await left.getByText('authority-0',{exact:true}).waitFor();
    assert.equal(await left.getByTestId('new-record').count(),1);
    const right=await context.newPage();
    right.on('pageerror',e=>errors.push(e.message));
    await right.goto(base+'/#users?account=payment-ledger');
    await right.getByText('authority-1',{exact:true}).waitFor();
    assert.equal(await right.getByTestId('login-submit').count(),0);
    assert.equal(await right.getByTestId('new-record').count(),0);
    assert.equal(await left.getByText('authority-0',{exact:true}).count(),1);
    await right.getByTestId('account-switch').selectOption('lab-west');
    await right.getByTestId('nav-users').click();
    await right.getByText('authority-0',{exact:true}).waitFor();
    await left.getByTestId('project-switch').selectOption('network');
    await left.getByRole('heading',{name:'网络服务',exact:true}).waitFor();
    await left.getByRole('heading',{name:'项目信息'}).waitFor();
    assert.equal(await left.getByTestId('nav-users').count(),0);
    await right.getByTestId('account-switch').selectOption('payment-ledger');
    await right.getByTestId('project-switch').selectOption('monitoring');
    await right.getByRole('heading',{name:'账务监控',exact:true}).waitFor();
    assert.equal(await right.getByTestId('project-switch').locator('option[value="private"]').count(),0);
    const leftScope=new URLSearchParams(new URL(left.url()).hash.split('?')[1]);
    assert.equal(leftScope.get('account'),'lab-west');
    assert.equal(leftScope.get('project'),'network');
    await right.goto(base+'/#users?account=payment-ledger&project=private');
    await right.getByText('没有可访问的项目',{exact:true}).waitFor();
    assert.equal(await right.getByTestId('nav-users').count(),0);
    await left.getByTestId('project-switch').selectOption('');
    await left.getByTestId('nav-users').click();
    await left.getByText('authority-0',{exact:true}).waitFor();
    await right.goto(base+'/#users?account=archive');
    await right.getByText('没有可访问的账号',{exact:true}).waitFor();
    assert(!await right.getByTestId('account-switch').locator('option[value="archive"]').count());
    assert.deepEqual(errors,[]);
    console.log('Chromium: one login, custom account names, two tabs, account switch, no admin controls for the reader, denied invalid account link.');
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
