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
struct PasswordReset<'a> {
    id: &'a str,
    operation_id: &'a str,
    password: &'a str,
}

// Only the authenticated Account client constructs a runtime receipt. The
// password is in the request only, never in this value or in the IAM ledger.
pub(super) struct ResetReceipt(ResetReceiptWire);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetReceiptWire {
    id: String,
    operation_id: String,
}

impl ResetReceipt {
    pub(super) fn subject(&self)->&str { &self.0.id }
    pub(super) fn operation(&self)->&str { &self.0.operation_id }

    fn confirm(status:StatusCode,body:&[u8],id:&str,operation:&str)->R<Self>{
        if !matches!(status,StatusCode::OK|StatusCode::CREATED)||body.len()>512{return Err(unavailable());}
        let proof:ResetReceiptWire=serde_json::from_slice(body).map_err(|_|unavailable())?;
        if proof.id!=id||proof.operation_id!=operation{return Err(unavailable());}
        Ok(Self(proof))
    }

    #[cfg(test)]
    pub(super) fn fixture(id:&str,operation:&str)->Self {
        Self::confirm(StatusCode::CREATED,&serde_json::to_vec(&json!({"id":id,"operation_id":operation})).unwrap(),
            id,operation).unwrap()
    }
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

    pub(super) fn require_service(&self,headers:&HeaderMap)->R<()>{
        kube_product::require_service(headers,&self.token)
    }

    pub(super) async fn reset_password(&self,id:&str,operation_id:&str,password:&str)->R<ResetReceipt>{
        let req=PasswordReset{id,operation_id,password};
        let route=self.origin.join("internal/account/reset-password").map_err(|_|unavailable())?;
        let mut response=self.http.post(route).bearer_auth(&self.token).json(&req)
            .send().await.map_err(|_|unavailable())?;
        let status=response.status();
        if status==StatusCode::CONFLICT{return Err(conflict());}
        if !matches!(status,StatusCode::OK|StatusCode::CREATED){return Err(unavailable());}
        let mut body=Vec::new();
        while let Some(chunk)=response.chunk().await.map_err(|_|unavailable())?{
            if body.len()+chunk.len()>512{return Err(unavailable());}
            body.extend_from_slice(&chunk);
        }
        ResetReceipt::confirm(status,&body,id,operation_id)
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


#[cfg(test)]
mod reset_client_tests {
    use super::*;
    use axum::routing::post;

    const SUBJECT:&str="test-user";
    const OPERATION:&str="1234567890abcdef1234567890abcdef";

    #[tokio::test]
    async fn reset_client_requires_an_exact_authenticated_receipt(){
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin=format!("http://{}",listener.local_addr().unwrap());
        let server=tokio::spawn(async move{
            let route=post(|h:HeaderMap,Json(body):Json<Value>|async move{
                assert_eq!(h["authorization"],"Bearer fixture-account-token");
                assert_eq!(body["id"],SUBJECT);
                assert_eq!(body["operation_id"],OPERATION);
                let matching=json!({"id":SUBJECT,"operation_id":OPERATION});
                match body["password"].as_str().unwrap() {
                    "fixture-first-candidate" => (StatusCode::CREATED,Json(matching)).into_response(),
                    "fixture-exact-retry" => (StatusCode::OK,Json(matching)).into_response(),
                    "fixture-wrong-operation" => (StatusCode::OK,Json(json!({"id":SUBJECT,"operation_id":"wrong"}))).into_response(),
                    "fixture-wrong-subject" => (StatusCode::CREATED,Json(json!({"id":"other","operation_id":OPERATION}))).into_response(),
                    "fixture-extra-field" => (StatusCode::CREATED,Json(json!({"id":SUBJECT,"operation_id":OPERATION,"extra":true}))).into_response(),
                    "fixture-oversized-receipt" => (StatusCode::OK,"x".repeat(513)).into_response(),
                    "fixture-empty-receipt" => StatusCode::NO_CONTENT.into_response(),
                    "fixture-conflict" => StatusCode::CONFLICT.into_response(),
                    _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                }
            });
            axum::serve(listener,Router::new().route("/internal/account/reset-password",route)).await
        });
        let client=IdentityClient{origin:reqwest::Url::parse(&origin).unwrap(),
            http:reqwest::Client::builder().no_proxy().build().unwrap(),token:"fixture-account-token".into()};
        for candidate in ["fixture-first-candidate","fixture-exact-retry"]{
            let receipt=client.reset_password(SUBJECT,OPERATION,candidate).await.unwrap();
            assert_eq!((receipt.subject(),receipt.operation()),(SUBJECT,OPERATION));
        }
        for candidate in ["fixture-wrong-operation","fixture-wrong-subject","fixture-extra-field",
            "fixture-oversized-receipt","fixture-empty-receipt","fixture-unavailable"]{
            assert_eq!(client.reset_password(SUBJECT,OPERATION,candidate).await.err().unwrap().0,StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_eq!(client.reset_password(SUBJECT,OPERATION,"fixture-conflict").await.err().unwrap().0,StatusCode::CONFLICT);
        server.abort();
    }
}
