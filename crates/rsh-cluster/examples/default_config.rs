//! Prints the default configuration as JSON: a starting point for a deployment's own file.
//!
//! `cargo run --example default_config > cluster.json`

fn main() -> Result<(), serde_json::Error> {
    let cfg = rsh_cluster::ClusterConfig::default();
    println!("{}", serde_json::to_string_pretty(&cfg)?);
    Ok(())
}
