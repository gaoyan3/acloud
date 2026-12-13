fn main() {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_none_or(|s| !matches!(s.as_str(),"hash-password"|"policy-control"|"scoped-console"|"scoped-review"|"scoped-edge-review"|"kubernetes-console"|"account-console")) {
        args.insert(0, "policy-control".into());
    }
    if let Err(e) = acloud_iam_core::run_cli(args) {
        eprintln!("acloud-iam-api: {e}");
        std::process::exit(1);
    }
}
