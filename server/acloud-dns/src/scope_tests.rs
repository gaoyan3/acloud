use super::*;
const PROJECT: &str = "a/demo/prod";
const OWNER: &str = "1234567890123456";
fn plan(ids: Vec<String>) -> Value {
    json!({"revision":7,"owner":OWNER,"root":format!("arn:acloud:dns::123456789012:scope/project/{OWNER}"),
        "protocol":COLLECTION_PROTOCOL,"zone_name_allowed":false,"denied":{"kind":"disjoint"},
        "allowed":{"kind":"only","ids":ids}})
}
fn parse(value: Value, collection: &Collection) -> R<CollectionPlan> {
    let p: CollectionPlan = serde_json::from_value(value).map_err(|e| e.to_string())?;
    p.check(
        &Workspace {
            scope: PROJECT.into(),
            role: None,
        },
        collection,
    )?;
    Ok(p)
}
fn id(n: usize) -> String {
    format!("{n:032x}")
}
#[test]
fn rejects_unknown_truncated_or_malformed_scope_plans() {
    for ids in [
        vec![],
        vec![id(1), id(1)],
        vec![id(4), id(3)],
        vec!["bad".to_string()],
        (0..1025).map(id).collect(),
    ] {
        assert!(parse(plan(ids), &Collection::Zones).is_err());
    }
    let mut value = plan(vec![id(1)]);
    value["protocol"] = json!("dns-target-v1");
    assert!(parse(value, &Collection::Zones).is_err());
    let mut value = plan(vec![id(1)]);
    value.as_object_mut().unwrap().remove("allowed");
    assert!(parse(value, &Collection::Zones).is_err());
    let mut value = plan(vec![id(1)]);
    value["root"] = json!(format!(
        "{}/zone/{}",
        value["root"].as_str().unwrap(),
        id(1)
    ));
    assert!(parse(value.clone(), &Collection::Records(id(1))).is_err());
    value["allowed"] = json!({"kind":"all"});
    assert!(parse(value.clone(), &Collection::Records(id(1))).is_ok());
    value["allowed"] = json!({"kind":"all","ids":[id(1)]});
    assert!(parse(value, &Collection::Records(id(1))).is_err());
}
#[test]
#[ignore = "requires an isolated MySQL 8.4 with the DNS DDL"]
fn sparse_zone_pages_use_only_authorized_primary_keys() -> Result<(), String> {
    let db = Db::open(&Config::load()?)?;
    db.exec("CREATE TEMPORARY TABLE zone_template LIKE acloud_dns_zone")?;
    db.exec("CREATE TEMPORARY TABLE acloud_dns_zone LIKE zone_template")?;
    for start in (0..10000).step_by(500) {
        let rows = (start..start + 500)
            .map(|n| {
                let owner = if n == 45 { "1234567890123457" } else { OWNER };
                let scope = if n == 46 { "a/demo/other" } else { PROJECT };
                format!("('{}','z{n:05}.test','{scope}','{owner}','',1)", id(n))
            })
            .collect::<Vec<_>>();
        db.exec(&format!(
            "INSERT INTO acloud_dns_zone VALUES {}",
            rows.join(",")
        ))?;
    }
    let mut value = plan([1, 45, 46, 5000, 6000, 9999].map(id).to_vec());
    value["denied"] = json!({"kind":"finite","ids":[id(6000)]});
    let p = parse(value, &Collection::Zones).unwrap();
    let query = |cursor, q, limit| {
        batch_query(
            &Collection::Zones,
            PROJECT,
            OWNER,
            cursor,
            q,
            None,
            limit,
            false,
            &p,
        )
    };
    let read = |sql: &str| {
        row_iter(&db, sql, zone_view)
            .unwrap()
            .into_iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let sql = query(None, "", 3);
    let explain = db.one(&format!("EXPLAIN FORMAT=JSON {sql}"))?.unwrap();
    let explain: Value = serde_json::from_slice(&explain[0]).unwrap();
    let table = &explain["query_block"]["ordering_operation"]["table"];
    assert_eq!(table["key"], "PRIMARY", "{explain}");
    assert_eq!(table["access_type"], "range");
    assert!(table["rows_examined_per_scan"].as_u64().unwrap() <= 6);
    let expected=read(&format!("SELECT id,name,scope,description,version FROM acloud_dns_zone WHERE scope='a/demo/prod' AND owner_id='{OWNER}' ORDER BY name"))
        .into_iter().filter(|s|[id(1),id(45),id(46),id(5000),id(9999)].contains(s)).collect::<Vec<_>>();
    assert_eq!(read(&sql), expected);
    assert_eq!(read(&sql), [id(1), id(5000), id(9999)]);
    assert_eq!(read(&query(Some("z05000.test"), "", 3)), [id(9999)]);
    assert_eq!(read(&query(None, "5000", 3)), [id(5000)]);
    Ok(())
}
