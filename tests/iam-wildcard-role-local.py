"""Run all-project role authorization against disposable MySQL and IAM Policy."""
import argparse
from importlib.util import spec_from_file_location,module_from_spec
import json,secrets,shutil
from pathlib import Path
from urllib.parse import urlencode
root=Path(__file__).resolve().parent.parent
s=spec_from_file_location("console",root/"tests/four-service-console-local.py"); m=module_from_spec(s); s.loader.exec_module(m)
f=m.fixture
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--bin-dir",required=True,type=Path)
parser.add_argument("--out",required=True,type=Path)
parser.add_argument("--mysql-image",help="Use a disposable MySQL container")
args=parser.parse_args()
out=args.out.resolve()
out.mkdir(parents=True,exist_ok=True)
pwd=secrets.token_urlsafe(24)
database=f.docker_servers(args.mysql_image) if args.mysql_image else f.servers(
    mysqld=shutil.which("mysqld"),mysql=shutil.which("mysql"))
with database as nodes:
    cfg=f.bootstrap(nodes,admin_hash=f.fixture_argon2id(pwd))
    with m.serve(args.bin_dir.resolve(),nodes,cfg,out,fixture_password=pwd) as (ports,restart):
        iam,acct,dns=(ports[k] for k in ('iam','account','dns'))
        def login(user):
            _,h=m.expect(m.request(iam,'/api/login',method='POST',payload={'username':user,'password':pwd}),{200},'login')
            return h['set-cookie'].split(';')[0]
        admin=login('admin')
        def request(port,path,*,who=None,data=None,intent=None,status=200):
            return m.expect(m.request(port,path,method='POST' if data is not None else 'GET',
                payload=data,cookie=admin if who is None else who,intent=intent),{status},path)[0]
        def api(path,data=None,**kw): return request(iam,'/api/scoped/'+path,data=data,**kw)
        def revision(): return request(iam,'/api/session')['revision']
        def change(kind,*,via_account=False,who=None,status=201,active=None,**fields):
            res=request(acct if via_account else iam,'/api/account/changes' if via_account else '/api/scoped/changes',who=who,
                data={'change':dict(kind=kind,**fields),'expected_revision':revision(),**({'active_role':active} if active else {})},
                intent='account-admin' if via_account else None,status=status)
            if status==201: m.wait_policy_revision(ports['policy'],res['revision'])
            return res
        home='a/default'
        project=home+'/default'
        sam=change('user',via_account=True,username='wildcard-test-user',name='Wildcard test user',password=pwd)['id']
        change('add_member',scope=home,username='wildcard-test-user')
        # Give the fixture explicit login access, independently of its project grants.
        change('grant',scope='system',role='system/personal-self-service',subject_kind='user',subject=sam)
        sam_cookie=login('wildcard-test-user')
        change('account',code='other-for-wildcard',name='Other for wildcard',owner_user='admin')
        other='a/other-for-wildcard/default'
        p=change('policy',scope=home,name='Wildcard test rules',reusable=True,document_json=json.dumps({
            'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':['dns:ListZones','iam:GetProject','iam:GetRole','iam:GetAccount','iam:CreateProject','iam:GrantRole'],'Resource':'*'}]}))['id']
        role=change('role',scope=home,name='Wildcard test role',reusable=True,policies=[p])['id']
        group=change('group',scope=home,name='Wildcard test group',code='wildcard-test-group')['id']
        change('group_member',group=group,user=sam)
        spec=dict(account=home,target={'kind':'all_projects'},role=role,subject=sam,subject_kind='user')
        options=api('grant-options-page',dict(account=home,target={'kind':'all_projects'},limit=30,kind='role',user=sam))
        assert any(r['id']==role and r['owner_kind']=='account' for r in options['items']),options
        assert any(r['id']=='system/dns-reader' and r['owner_kind']=='system' for r in options['items']),options
        change('grant_targets',**spec)
        change('grant_targets',status=409,**spec)
        change('grant_targets',status=403,who=sam_cookie,**spec)
        change('grant_targets',status=403,**dict(spec,account='a/other-for-wildcard'))
        wrong_role=change('role',scope=project,name='Project cannot be granted globally',policies=[])['id']
        change('grant_targets',status=403,**dict(spec,role=wrong_role))
        params={'user':sam,'collection':'roles','scope':home,'all_projects':True,'limit':1}
        items=api('user-permissions-page',params)['items']
        assert len(items)==1 and items[0]['all_projects'] and items[0]['grant']['all_projects'],items
        row=api('grants-page',{'scope':home,'user':sam,'limit':1})['items']
        assert len(row)==1 and row[0]['all_projects'],row
        overview=api('entitlements-page',{'scope':home,'tab':'grants','query':'全部项目','limit':1})
        assert len(overview['items'])==1 and overview['items'][0]['all_projects'],overview
        related=api('catalog-relations-page',{'workspace':{'scope':home},'kind':'role',
            'id':role,'relation':'users','limit':1})
        assert len(related['items'])==1 and related['items'][0]['all_projects'],related
        person=request(acct,'/api/account/user-relations-page',data={'user':sam,'tab':'roles','page':{'limit':15}},intent='account-admin')
        assert any(r['id']==role and r['all_projects'] for r in person['items']),person
        aud=api('grant-audit-page',{'scope':home,'limit':10})['items']
        assert any(r['subject']==sam and r['all_projects'] and r['operation']=='grant' for r in aud)
        assert not nodes['iam'].root(f"SELECT role_id FROM `acloud-iam`.scoped_grant WHERE subject_id='{sam}' AND role_id='{role}';")
        assert len(nodes['iam'].root(f"SELECT role_id FROM `acloud-iam`.scoped_project_wildcard_grant WHERE subject_id='{sam}';"))==1

        def zone(at,name):
            return request(dns,'/api/dns/zones?'+urlencode({'scope':at}),data={'name':name},intent='dns-mutation',status=201)['id']
        def listed(at,*,chosen=True,status=200):
            return request(dns,'/api/dns/zones?'+urlencode({'scope':at,**({'role':role} if chosen else {})}),who=sam_cookie,status=status)
        first=zone(project,'wildcard-first.test')
        zone(other,'wildcard-foreign.test')
        assert [r['id'] for r in listed(project)['items']]==[first]
        listed(home,chosen=False,status=403)
        listed(other,chosen=False,status=403)
        listed(other,status=403)
        change('project',who=sam_cookie,status=403,account=home,code='denied-account-write',name='denied')
        future=change('project',account=home,code='wildcard-future',name='New project after wildcard')['id']
        later=zone(future,'wildcard-future.test')
        assert [r['id'] for r in listed(future)['items']]==[later]
        picker=api('workspace-roles-page',{'account':home,'scope':future,'limit':10,'selected_role':role},who=sam_cookie)
        assert picker['selected_role']['id']==role,picker
        accounts=api('workspace-accounts-page',{'limit':10},who=sam_cookie)['items']
        assert [(a['id'],a['access']) for a in accounts]==[(home,False)],accounts
        projects=api('projects-page',{'account':home,'active_role':{'account':home,'role':role},'limit':10},who=sam_cookie)
        assert {r['id'] for r in projects['items']}=={project,future},projects
        change('grant_targets',**dict(spec,subject_kind='group',subject=group))
        rev={k:v for k,v in spec.items() if k!='target'}
        change('revoke_all_projects',**rev)
        assert [item['id'] for item in listed(project)['items']]==[first]
        change('set_account_access',account=home,user=sam,disabled=True)
        listed(project,chosen=False,status=403)
        change('set_account_access',account=home,user=sam,disabled=False)
        assert [item['id'] for item in listed(project)['items']]==[first]
        change('revoke_all_projects',**dict(rev,subject_kind='group',subject=group))
        listed(project,chosen=False,status=403)
        assert not nodes['iam'].root("SELECT role_id FROM `acloud-iam`.scoped_project_wildcard_grant;")
        direct=dict(subject=sam,subject_kind='user',role=role,scope=project)
        change('grant',**direct)
        change('grant_targets',**spec)
        first_page=api('grants-page',{'scope':home,'user':sam,'all_projects':True,'limit':1})
        assert len(first_page['items'])==1 and first_page['items'][0]['all_projects'],first_page
        second_page=api('grants-page',{'scope':home,'user':sam,'all_projects':True,'limit':1,'cursor':first_page['next_cursor']})
        assert len(second_page['items'])==1 and not second_page['items'][0]['all_projects'],second_page
        change('revoke_all_projects',**rev)
        assert [item['id'] for item in listed(project)['items']]==[first]
        listed(future,chosen=False,status=403)
        change('revoke',**direct)
        listed(project,chosen=False,status=403)
        # Membership in the foreign account makes cross-account denial a binding
        # assertion, not merely a missing-membership assertion.
        change('add_member',scope='a/other-for-wildcard',username='wildcard-test-user')
        sys_policy=change('policy',scope='system',name='Shared project access rules',reusable=True,document_json=json.dumps({
            'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':['dns:ListZones','iam:GetProject','iam:GetRole','iam:CreateProject'],'Resource':'*'}]}))['id']
        shared=change('role',scope='system',name='Shared project role',reusable=True,policies=[sys_policy])['id']
        # Equal display names do not convey reuse. Both roles carry the same policy.
        private=change('role',scope='system',name='Shared project role',reusable=False,policies=[sys_policy])['id']
        choices=api('grant-options-page',dict(account=home,target={'kind':'all_projects'},limit=100,kind='role',user=sam))['items']
        assert any(r['id']==shared and r['owner_kind']=='system' for r in choices),choices
        visible={r['id'] for r in choices}
        assert not visible.intersection({private,'system/platform-admin','system/personal-self-service'})
        assert {'system/builtin-project-admin','system/builtin-account-admin'} <= visible
        for excluded in (private,'system/platform-admin','system/personal-self-service'):
            change('grant_targets',status=403,**dict(spec,role=excluded))
        seed='system/builtin-project-admin'
        change('grant_targets',**dict(spec,role=seed))
        def seeded_list(at,status=200):
            return request(dns,'/api/dns/zones?'+urlencode({'scope':at}),
                           who=sam_cookie,status=status)
        assert [row['id'] for row in seeded_list(project)['items']]==[first]
        seeded_list(home,status=403)
        seeded_list(other,status=403)
        change('revoke_all_projects',**dict(rev,role=seed))
        seeded_list(project,status=403)
        def shared_list(at,status=200,choose=False):
            return request(dns,'/api/dns/zones?'+urlencode({'scope':at,**({'role':shared} if choose else {})}),who=sam_cookie,status=status)
        change('grant_targets',**dict(spec,role=shared))
        assert [row['id'] for row in shared_list(project,choose=True)['items']]==[first]
        assert [row['id'] for row in shared_list(future,choose=True)['items']]==[later]
        fresh_project=change('project',account=home,code='created-after-shared',name='Created after shared grant')['id']
        fresh_zone=zone(fresh_project,'created-after-shared.test')
        assert [row['id'] for row in shared_list(fresh_project,choose=True)['items']]==[fresh_zone]
        with restart('iam'): pass
        with restart('policy'): pass
        admin=login('admin')
        sam_cookie=login('wildcard-test-user')
        assert [row['id'] for row in shared_list(project,choose=True)['items']]==[first]
        shared_list(other,status=403)
        shared_list(other,status=403,choose=True)
        shared_list(home,status=403)
        change('project',who=sam_cookie,status=403,account=home,code='scope-guard',name='scope guard')
        ownership=api('grants-page',{'scope':home,'user':sam,'limit':30})['items']
        assert any(r['role']==shared and r['role_owner_kind']=='system' and r['scope']==home and r['all_projects'] for r in ownership),ownership
        change('grant_targets',**dict(spec,role=shared,subject_kind='group',subject=group))
        change('revoke_all_projects',**dict(rev,role=shared))
        assert [row['id'] for row in shared_list(project,choose=True)['items']]==[first]
        deny_doc=change('policy',scope=home,name='Project explicit deny',reusable=True,document_json=json.dumps({
            'Version':'2012-10-17','Statement':[{'Effect':'Deny','Action':'dns:ListZones','Resource':'*'}]}))['id']
        deny_role=change('role',scope=home,name='Deny test role',reusable=True,policies=[deny_doc])['id']
        change('grant',subject=sam,subject_kind='user',role=deny_role,scope=project)
        shared_list(project,status=403,choose=True)
        assert [row['id'] for row in shared_list(future,choose=True)['items']]==[later]
        change('revoke',subject=sam,subject_kind='user',role=deny_role,scope=project)
        change('revoke_all_projects',**dict(rev,role=shared,subject_kind='group',subject=group))
        shared_list(project,status=403)
        shared_list(future,status=403)
        # The same definition can then be granted to a single project.
        change('grant_targets',**dict(spec,role=shared,target={'kind':'projects','ids':[project]}))
        assert [row['id'] for row in shared_list(project,choose=True)['items']]==[first]
        shared_list(future,status=403)
        shared_list(other,status=403)
        change('revoke',subject=sam,subject_kind='user',role=shared,scope=project)
        shared_list(project,status=403)
        print('verified shared and local roles, true ownership, project-only binding, duplicate/revoke, explicit deny and tenant isolation')
