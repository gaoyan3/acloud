//! IAM-001 reference semantics, deliberately independent of the production engine.
//! Input is a complete set of resolved facts for one operation and one target.
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

const FIXTURE: &str = include_str!("../../../../docs/iam-rfcs/decision-cases.json");

#[derive(Clone, Copy, PartialEq, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Fact {
    True,
    False,
    Unknown,
}

impl Fact {
    fn and(self, rhs: Self) -> Self {
        use Fact::*;
        match (self, rhs) {
            (False, _) | (_, False) => False,
            (True, True) => True,
            _ => Unknown,
        }
    }

    fn or(self, rhs: Self) -> Self {
        use Fact::*;
        match (self, rhs) {
            (True, _) | (_, True) => True,
            (False, False) => False,
            _ => Unknown,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Effect {
    Allow,
    Deny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    effect: Effect,
    scope: Fact,
    action: Fact,
    resource: Fact,
    condition: Fact,
    selected: Fact,
    role_boundary: Fact,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Allow,
    ExplicitDeny,
    ImplicitDeny,
    Indeterminate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    scenario: String,
    current: Fact,
    guard: Fact,
    trusted: Fact,
    sources: Vec<String>,
    expected: Outcome,
    execute: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suite {
    version: u32,
    sources: BTreeMap<String, Source>,
    cases: Vec<Case>,
}

fn decide<'a>(case: &Case, sources: impl Iterator<Item = &'a Source>) -> Outcome {
    use Fact::*;
    use Outcome::*;
    if case.current != True {
        return Indeterminate;
    }
    let mut allow = False;
    let mut deny = False;
    for s in sources {
        // Do not mix actions from one binding with scope from another.
        let applies = s.scope.and(s.action).and(s.resource).and(s.condition);
        match s.effect {
            Effect::Allow => {
                allow = allow.or(applies.and(s.selected).and(s.role_boundary));
            }
            Effect::Deny => deny = deny.or(applies),
        }
    }
    match (deny, allow.and(case.guard).and(case.trusted)) {
        (True, _) => ExplicitDeny,
        (_, False) => ImplicitDeny,
        (False, True) => Allow,
        _ => Indeterminate,
    }
}

#[test]
fn decision_table_matches_in_both_orders_and_with_duplicates() {
    let suite: Suite = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(suite.version, 1);
    assert!(suite.cases.len() >= 24);
    let mut ids = BTreeSet::new();
    let mut used = BTreeSet::new();
    for case in &suite.cases {
        assert!(ids.insert(&case.id), "duplicate case {}", case.id);
        assert!(!case.scenario.trim().is_empty());
        let inputs: Vec<_> = case
            .sources
            .iter()
            .map(|key| {
                used.insert(key);
                &suite.sources[key]
            })
            .collect();
        let expected = &case.expected;
        let result = decide(case, inputs.iter().copied());
        assert_eq!(&result, expected, "{} {}", case.id, case.scenario);
        assert_eq!(result == Outcome::Allow, case.execute, "{}", case.id);
        assert_eq!(decide(case, inputs.iter().rev().copied()), result, "{}", case.id);
        assert_eq!(
            decide(case, inputs.iter().chain(&inputs).copied()),
            result,
            "{}",
            case.id
        );
    }
    assert_eq!(used.len(), suite.sources.len());
}

#[test]
fn missing_or_unrecognized_facts_are_invalid() {
    let mut input: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    input["sources"]["direct"]["condition"] = "invalid".into();
    assert!(serde_json::from_value::<Suite>(input.clone()).is_err());
    input["sources"]["direct"]
        .as_object_mut()
        .unwrap()
        .remove("condition");
    assert!(serde_json::from_value::<Suite>(input).is_err());
}
