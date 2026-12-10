//! The IAM revision lock serializes workspace removal attempts. Products seal
//! their local workspace generation under the very same locks as ordinary
//! writes. This is resumable coordination, not a distributed SQL transaction.
use super::{bin, random, utf8, Config, Db, Fault, Graph, R};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const DNS_PATH: &str = "/internal/dns/workspace-lifecycle";
const KUBE_PATH: &str = "/internal/kubernetes/workspace-lifecycle";

fn unavailable() -> Fault {
    Fault(
        StatusCode::SERVICE_UNAVAILABLE,
        "工作区关闭状态尚未确认，请重试删除",
    )
}
fn occupied() -> Fault {
    Fault(
        StatusCode::CONFLICT,
        "仍有 DNS 域名或 Kubernetes 集群，不能删除工作区",
    )
}

pub(super) struct Lifecycle {
    client: reqwest::Client,
    dns: Product,
    kube: Product,
}
struct Product {
    url: reqwest::Url,
    token: String,
}
impl Product {
    fn load(origin: &str, token: &str, path: &str) -> Result<Self, String> {
        let raw = std::env::var(origin).map_err(|_| format!("{origin} is required"))?;
        let url = crate::scoped_policy::origin(&raw)?
            .join(path)
            .map_err(|_| format!("invalid lifecycle URL for {origin}"))?;
        Ok(Self {
            url,
            token: crate::scoped_policy::service_token(token)?,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    scope: String,
    owner: String,
}
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Seal,
    Reopen,
}
#[derive(Serialize)]
struct Command<'a> {
    operation: Operation,
    operation_id: &'a str,
    scopes: &'a [Generation],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    status: String,
}
#[derive(Debug, PartialEq, Eq)]
enum Ack {
    Sealed,
    Occupied,
    Cancelled,
    Unknown,
}

fn acknowledgement(operation: Operation, status: u16, outcome: &str) -> Ack {
    match (operation, status, outcome) {
        (Operation::Seal, 200, "sealed") => Ack::Sealed,
        (Operation::Seal, 409, "occupied") => Ack::Occupied,
        (Operation::Reopen, 200, "open") => Ack::Cancelled,
        // A different attempt may own the gate. Conflict is acknowledged only
        // because the product durably canceled the requested attempt anyway.
        (Operation::Reopen, 409, "conflict") => Ack::Cancelled,
        _ => Ack::Unknown,
    }
}

#[derive(PartialEq, Eq)]
enum Phase {
    Seal,
    Cancel,
}
struct Attempt {
    id: String,
    phase: Phase,
    scopes: Vec<Generation>,
}
impl Attempt {
    fn load(db: &Db, owner: &str) -> Result<Option<Self>, String> {
        let query = format!(
            "SELECT operation_id, phase, scopes_json FROM scoped_workspace_delete_journal WHERE scope_owner={}",
            bin(owner)
        );
        db.one(&query)?
            .map(|row| {
                let [id, phase, scopes]: [Vec<u8>; 3] =
                    row.try_into().map_err(|_| "invalid workspace deletion journal")?;
                let phase = match phase.as_slice() {
                    b"seal" => Phase::Seal,
                    b"cancel" => Phase::Cancel,
                    _ => return Err("invalid workspace deletion journal phase".into()),
                };
                let id = utf8(&id)?.to_owned();
                if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("invalid workspace deletion journal operation ID".into());
                }
                let scopes: Vec<Generation> = serde_json::from_slice(&scopes)
                    .map_err(|_| "invalid workspace deletion journal scopes")?;
                Ok(Self { id, phase, scopes })
            })
            .transpose()
    }

    fn start(db: &Db, scopes: &[Generation]) -> Result<Self, String> {
        let id = format!("{:032x}", u128::from_be_bytes(random::<16>()?));
        let data = serde_json::to_string(scopes).map_err(|_| "invalid workspace scopes")?;
        db.exec(&format!(
            "INSERT INTO scoped_workspace_delete_journal(scope_owner, operation_id, phase, scopes_json)
             VALUES ({}, {}, 'seal', CAST(CONVERT({} USING utf8mb4) AS JSON))",
            bin(&scopes[0].owner),
            bin(&id),
            bin(data)
        ))?;
        Ok(Self {
            id,
            phase: Phase::Seal,
            scopes: scopes.to_vec(),
        })
    }

    fn generation_matches(&self, scopes: &[Generation]) -> R<()> {
        if scopes == self.scopes {
            Ok(())
        } else {
            Err(unavailable())
        }
    }
}

fn generations(g: &Graph, scope: &str, child: Option<&str>) -> R<Vec<Generation>> {
    let mut scopes = Vec::with_capacity(2);
    for id in std::iter::once(scope).chain(child) {
        let owner = g
            .scopes
            .get(id)
            .and_then(|scope| scope.public_id.as_deref())
            .ok_or_else(unavailable)?;
        if id.len() > 140
            || !matches!(owner.len(), 12 | 16 | 18)
            || owner.as_bytes()[0] == b'0'
            || !owner.bytes().all(|b| b.is_ascii_digit())
            || scopes.iter().any(|entry: &Generation| entry.owner == owner)
        {
            return Err(unavailable());
        }
        scopes.push(Generation {
            scope: id.into(),
            owner: owner.into(),
        });
    }
    Ok(scopes)
}

impl Lifecycle {
    pub(super) fn from_env() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(4))
            .build()
            .map_err(|_| "cannot initialize workspace lifecycle client")?;
        let dns = Product::load("ACLOUD_DNS_ORIGIN", "ACLOUD_DNS_LIFECYCLE_TOKEN", DNS_PATH)?;
        let kube = Product::load(
            "ACLOUD_KUBE_ORIGIN",
            "ACLOUD_KUBE_LIFECYCLE_TOKEN",
            KUBE_PATH,
        )?;
        if dns.token == kube.token {
            return Err("DNS and Kubernetes lifecycle credentials must differ".into());
        }
        Ok(Self { client, dns, kube })
    }

    async fn call(&self, product: &Product, request: &Command<'_>) -> Ack {
        let response = self
            .client
            .post(product.url.clone())
            .bearer_auth(&product.token)
            .json(request)
            .send()
            .await;
        let Ok(mut response) = response else {
            return Ack::Unknown;
        };
        let code = response.status().as_u16();
        let mut body = Vec::with_capacity(64);
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if body.len().saturating_add(chunk.len()) <= 512 => {
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                _ => return Ack::Unknown,
            }
        }
        match serde_json::from_slice::<Reply>(&body) {
            Ok(reply) => acknowledgement(request.operation, code, &reply.status),
            Err(_) => Ack::Unknown,
        }
    }

    // Call only from IAM spawn_blocking while holding the business connection's
    // revision row lock. Product lifecycle APIs never call IAM back.
    fn both(&self, operation: Operation, attempt: &Attempt) -> R<(Ack, Ack)> {
        let request = Command {
            operation,
            operation_id: &attempt.id,
            scopes: &attempt.scopes,
        };
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| unavailable())?;
        Ok(runtime.block_on(async {
            tokio::join!(
                self.call(&self.dns, &request),
                self.call(&self.kube, &request)
            )
        }))
    }

    fn cancel(&self, db: &Db, attempt: &Attempt) -> R<()> {
        let owner = bin(&attempt.scopes[0].owner);
        let op = bin(&attempt.id);
        // Persist before issuing even one reopen. A crash can never retry an
        // old seal attempt after any product has durably canceled it.
        db.exec(&format!(
            "UPDATE scoped_workspace_delete_journal SET phase='cancel'
             WHERE scope_owner={owner} AND operation_id={op}"
        ))?;
        if self.both(Operation::Reopen, attempt)? != (Ack::Cancelled, Ack::Cancelled) {
            return Err(unavailable());
        }
        db.exec(&format!(
            "DELETE FROM scoped_workspace_delete_journal
             WHERE scope_owner={owner} AND operation_id={op} AND phase='cancel'"
        ))?;
        Ok(())
    }

    pub(super) fn cancel_if_pending(
        &self,
        config: &Config,
        g: &Graph,
        scope: &str,
        child: Option<&str>,
    ) -> R<()> {
        let scopes = generations(g, scope, child)?;
        let db = Db::open(config)?;
        if let Some(attempt) = Attempt::load(&db, &scopes[0].owner)? {
            attempt.generation_matches(&scopes)?;
            self.cancel(&db, &attempt)?;
        }
        Ok(())
    }

    pub(super) fn seal_for_delete(
        &self,
        config: &Config,
        g: &Graph,
        scope: &str,
        child: Option<&str>,
    ) -> R<()> {
        let scopes = generations(g, scope, child)?;
        // Independent IAM autocommit connection; the journal has no foreign
        // keys and never locks tables in the serialized business transaction.
        let db = Db::open(config)?;
        let attempt = match Attempt::load(&db, &scopes[0].owner)? {
            Some(previous) => {
                previous.generation_matches(&scopes)?;
                if previous.phase == Phase::Cancel {
                    self.cancel(&db, &previous)?;
                    Attempt::start(&db, &scopes)?
                } else {
                    previous
                }
            }
            None => Attempt::start(&db, &scopes)?,
        };
        match self.both(Operation::Seal, &attempt)? {
            (Ack::Sealed, Ack::Sealed) => {
                // If IAM COMMIT is uncertain, retry under the same generation
                // and attempt. A recreated workspace has a different owner.
                Ok(())
            }
            (Ack::Occupied, _) | (_, Ack::Occupied) => {
                self.cancel(&db, &attempt)?;
                Err(occupied())
            }
            _ => Err(unavailable()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_product_acks_change_the_protocol_state() {
        assert_eq!(acknowledgement(Operation::Seal, 200, "sealed"), Ack::Sealed);
        assert_eq!(acknowledgement(Operation::Seal, 409, "occupied"), Ack::Occupied);
        assert_eq!(acknowledgement(Operation::Seal, 409, "conflict"), Ack::Unknown);
        assert_eq!(acknowledgement(Operation::Seal, 200, "open"), Ack::Unknown);
        assert_eq!(acknowledgement(Operation::Reopen, 503, "open"), Ack::Unknown);
        assert_eq!(acknowledgement(Operation::Reopen, 409, "conflict"), Ack::Cancelled);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peers_receive_the_same_scope_generation_and_operation() {
        use axum::{http::HeaderMap, routing::post, Json, Router};
        use serde_json::{json, Value};
        async fn fake(
            path: &'static str,
            token: &'static str,
            outcome: &'static str,
        ) -> (Product, tokio::task::JoinHandle<Result<(), std::io::Error>>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = reqwest::Url::parse(
                &format!("http://{}{}", listener.local_addr().unwrap(), path),
            )
            .unwrap();
            let app = Router::new().route(
                path,
                post(move |headers: HeaderMap, Json(command): Json<Value>| async move {
                    let auth = format!("Bearer {token}");
                    assert_eq!(headers["authorization"].to_str().unwrap(), auth);
                    assert_eq!(
                        command,
                        json!({
                            "operation": "seal",
                            "operation_id": "0123456789abcdef0123456789abcdef",
                            "scopes": [
                                {"scope": "a/test", "owner": "123456789012"},
                                {"scope": "a/test/default", "owner": "1234567890123456"}
                            ]
                        })
                    );
                    let status = if outcome == "sealed" {
                        StatusCode::OK
                    } else {
                        StatusCode::CONFLICT
                    };
                    (status, Json(json!({"status": outcome})))
                }),
            );
            (
                Product {
                    url,
                    token: token.into(),
                },
                tokio::spawn(async { axum::serve(listener, app).await }),
            )
        }

        let (dns, dns_server) = fake(DNS_PATH, "dns-test-only-credential", "occupied").await;
        let (kube, kube_server) = fake(KUBE_PATH, "kube-test-only-credential", "sealed").await;
        let lifecycle = Lifecycle {
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap(),
            dns,
            kube,
        };
        let attempt = Attempt {
            id: "0123456789abcdef0123456789abcdef".into(),
            phase: Phase::Seal,
            scopes: vec![
                Generation { scope: "a/test".into(), owner: "123456789012".into() },
                Generation { scope: "a/test/default".into(), owner: "1234567890123456".into() },
            ],
        };
        let result = tokio::task::spawn_blocking(move || {
            lifecycle.both(Operation::Seal, &attempt)
        })
        .await
        .unwrap()
        .unwrap();
        dns_server.abort();
        kube_server.abort();
        assert_eq!(result, (Ack::Occupied, Ack::Sealed));
    }

    #[test]
    fn journal_does_not_adopt_a_changed_workspace_generation() {
        let scopes = vec![Generation {
            scope: "a/test/default".into(),
            owner: "1234567890123456".into(),
        }];
        let attempt = Attempt {
            id: "0123456789abcdef0123456789abcdef".into(),
            phase: Phase::Seal,
            scopes: scopes.clone(),
        };
        assert!(attempt.generation_matches(&scopes).is_ok());
        let reused_slug = vec![Generation {
            owner: "2234567890123456".into(),
            ..scopes[0].clone()
        }];
        assert!(attempt.generation_matches(&reused_slug).is_err());
    }
}
