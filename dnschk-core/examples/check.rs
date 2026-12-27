//! Usage: cargo run -p dnschk-core --example check -- example.com A [expected value]

use dnschk_core::{Options, check};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), dnschk_core::Error> {
    let mut args = std::env::args().skip(1);
    let name = args.next().unwrap_or_else(|| "example.com".into());
    let record_type = args.next().unwrap_or_else(|| "A".into());
    let expect = args.next();

    let report = check(&name, &record_type, &Options::default()).await?;
    for server in &report.servers {
        match server.data() {
            Some(data) => println!("{}: {}", server.server, data.join(", ")),
            None => println!("{}: no answer ({})", server.server, server.errors.join("; ")),
        }
    }
    let problems = report.problems(expect.as_deref());
    if problems.is_empty() {
        println!("consistent");
    }
    for problem in &problems {
        println!("problem: {problem}");
    }
    Ok(())
}
