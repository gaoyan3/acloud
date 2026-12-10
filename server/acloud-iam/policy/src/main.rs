mod sync;
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, path, bind] if cmd == "sync" => sync::run(path, bind),
        _ => acloud_iam_core::run_cli(args),
    };
    if let Err(e) = result {
        eprintln!("acloud-iam-policy: {e}");
        std::process::exit(1);
    }
}
