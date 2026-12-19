//! IAM talks to Account through typed identity operations, never through
//! a shared SQL connection. Only Account sees persistent password hashes.
use super::*;

pub(super) struct IdentityClient {
    origin: reqwest::Url,
    http: reqwest::Client,
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    id: String,
}

#[derive(Serialize)]
struct Credentials<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
struct IdentityWrite<'a> {
    id: &'a str,
    #[serde(flatten)]
    credentials: Option<Credentials<'a>>,
    display_name: &'a str,
    description: &'a str,
    email: &'a str,
    phone: &'a str,
}

fn unavailable() -> Fault {
    Fault(StatusCode::SERVICE_UNAVAILABLE, "账号身份服务暂不可用")
}

impl IdentityClient {
    #[cfg(test)]
    pub(super) fn inactive_fixture()->Self{
        Self{origin:reqwest::Url::parse("http://127.0.0.1:1").unwrap(),
            http:reqwest::Client::builder().no_proxy().build().unwrap(),
            token:"fixture-only-no-identity-writes".into()}
    }

    pub(super) fn from_env() -> Result<Self, String> {
        let origin=reqwest::Url::parse(&std::env::var("ACLOUD_ACCOUNT_ORIGIN")
            .map_err(|_|"ACLOUD_ACCOUNT_ORIGIN is required")?)
            .map_err(|_|"invalid ACLOUD_ACCOUNT_ORIGIN")?;
        if origin.scheme()!="http"||origin.host_str().is_none()
            ||origin.path()!="/"||!origin.username().is_empty()||origin.password().is_some()
            ||origin.query().is_some()||origin.fragment().is_some(){
            return Err("ACLOUD_ACCOUNT_ORIGIN must be a bare HTTP origin".into());
        }
        let token=crate::scoped_policy::service_token("ACLOUD_ACCOUNT_IAM_TOKEN")?;
        let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2)).timeout(Duration::from_secs(5))
            .build().map_err(|e|e.to_string())?;
        Ok(Self{origin,http,token})
    }

    async fn call(
        &self, path: &str, data: &impl Serialize,
        accepted: &[StatusCode], auth: bool,
    ) -> R<Option<String>> {
        let mut r=self.http.post(self.origin.join(path).map_err(|_|unavailable())?)
            .bearer_auth(&self.token).json(data).send().await.map_err(|e|{
                if auth {
                    let reason=if e.is_timeout(){"timeout"}else if e.is_connect(){"connect"}else{"transport"};
                    eprintln!("{}", json!({"event":"dependency_request_failed","service":"acloud-iam-server",
                                          "dependency":"acloud-account-server","operation":"verify_password","reason":reason}));
                }
                unavailable()
            })?;
        let status=r.status();
        if auth&&status==StatusCode::UNAUTHORIZED{return Ok(None);}
        if !auth&&status==StatusCode::CONFLICT{return Err(conflict());}
        if !accepted.contains(&status){
            if auth {
                eprintln!("{}", json!({"event":"dependency_request_failed","service":"acloud-iam-server",
                                      "dependency":"acloud-account-server","operation":"verify_password",
                                      "reason":"http_status","status":status.as_u16()}));
            }
            return Err(unavailable());
        }
        let mut body=Vec::new();
        while let Some(chunk)=r.chunk().await.map_err(|_|unavailable())?{
            if body.len()+chunk.len()>512{return Err(unavailable());}
            body.extend_from_slice(&chunk);
        }
        let subject:Subject=serde_json::from_slice(&body).map_err(|_|unavailable())?;
        if !slug(&subject.id){return Err(unavailable());}
        Ok(Some(subject.id))
    }

    pub(super) async fn verify(&self, username:&str, password:&str)->R<Option<String>> {
        self.call("internal/account/verify-password",&Credentials{username,password},&[StatusCode::OK],true).await
    }

    pub(super) fn create(
        &self, id:&str, username:&str, password:&str, display_name:&str, details:&PersonDetails
    )->R<String>{
        let req=IdentityWrite{id,credentials:Some(Credentials{username,password}),display_name,
            description:details.description.trim(),email:details.email.trim(),phone:details.phone.trim()};
        tokio::runtime::Handle::try_current().map_err(|_|unavailable())?.block_on(self.call(
            "internal/account/create-identity",&req,&[StatusCode::OK,StatusCode::CREATED],false
        ))?.ok_or_else(unavailable)
    }

    pub(super) fn update(&self,id:&str,display_name:&str,details:&PersonDetails)->R<()>{
        let req=IdentityWrite{id,credentials:None,display_name,description:details.description.trim(),
            email:details.email.trim(),phone:details.phone.trim()};
        let given=tokio::runtime::Handle::try_current().map_err(|_|unavailable())?.block_on(self.call(
            "internal/account/update-identity",&req,&[StatusCode::OK],false
        ))?;
        if given.as_deref()==Some(id){Ok(())}else{Err(unavailable())}
    }
}
