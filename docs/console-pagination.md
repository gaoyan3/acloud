# Console list pagination

Browse the actual scope in the backend. A page is the first bounded batch of
visible matches in stable order, not a slice of the rows fetched by React.
Search uses the complete eligible collection. A visible lookahead determines
whether the next button is available; the service does not disclose how many
records were hidden or compute an exact authorized total for ordinary browsing.

- IAM bindings, project and member directories, group and group-member
  directories, role/policy catalogue and associated policies, authorization
  overview, and user role/group details use dedicated scoped endpoints. The role popup fetches one policy document when selected.
  Mutations still enforce the expected revision and the existing IAM checks.
- In IAM Users, **Manage roles** reads direct role bindings by exact user
  and selected account/project. Binding search and role choices are paginated;
  the option cursor cannot be reused for a different user. On grant/revoke
  the backend checks the displayed revision and the normal IAM write rules.
  The editor never replaces other bindings or edits inherited access.
- Adding an existing personal user grants only the selected workspace’s reader
  role after an `iam:SetMember` check. Retired invitations are not converted.
- Kubernetes pages query the local cluster/inventory database with keyset
  windows and authorize the candidates through Policy. This is not an upstream
  Kubernetes API continuation token. Switching search/workspace/role resets
  the list.
- DNS uses paged zone and record requests. Before enabling record paging on an
  the DNS schema, see `tools/sql/acloud-dns/ddl.sql`, which will
  add `(zone_id,id)`. Fresh databases get the index in `40-dns.sql`. No startup
  schema writes have been added.
- Account administration fetches compact metadata separately from the account,
  person, ownership candidate and per-user access pages. Personal Users uses a
  login cursor; a stale revision resets this table to page one.
- Home's negotiated session contains identity and product links only. IAM
  overview and production IAM/Kubernetes account menus read the account
  directory by backend page. A menu's page never determines the authorization
  context of a selected workspace.
- Old endpoints remain available while consumers migrate. A scoped login
  directory, edit option list, or embedded detail is not considered migrated
  merely because its main table has a new endpoint.

Run `tests/default-console-local.py` against the IAM release binary with Policy
and MySQL (see `docs/local.md`). Test at least: enough authorized rows for two
pages, deep search, sparse authorization, a denied role or tenant, a cursor
from another query, concurrent rules changes, unavailable Policy, no
unexpected old aggregate request, and stale writes. Record first page, deep
page and full traversal separately; a faster first page does not imply a
faster full export.

### Bounded product entry

IAM and deployed Kubernetes call `POST /api/scoped/workspace-context` with
`product`, the optional exact URL `scope`, and the optional selected `role`.
It returns the signed-in identity, revision, and at most the current workspace,
its visible parent and exact selected role. Kubernetes may also receive the
account's one visible default project for registration. A project-only parent
is a navigation context with `access: false`. No workspace or role arrays are
returned. Explicit unavailable scopes do not choose a different workspace;
an unavailable role remains on subsequent requests until the user changes it.
The existing Policy checks still authorize actions.

Account/project/role menus, form ownership, and entitlement scope filters use
bounded backend pages independently of product entry. On navigation, clients
cancel obsolete context requests and do not render a different workspace using
the previous result. Deploy the IAM backend before these Web images. The
standalone review Kubernetes bridge retains its legacy compatibility session.

### Bookmarkable workspace links

Product workspace links use the account and project English codes plus the
optional exact role ID, for example
`/roles?account=research&project=obsi&role=system%2Fbuiltin-project-reader`.
Omit `project` for the account view, or `role` to use all assigned roles.
Known legacy `scope=a/research/obsi` links still open the same view. Conflicting
or duplicate parameters show an error rather than changing the requested scope.
On deployed product domains, login returns to an allowlisted product page with
the same selection. Copying the URL does not share access or change authorization.
