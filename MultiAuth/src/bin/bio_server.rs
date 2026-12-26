use MultiAuth::{biometric::server, tools::communication::Params};
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    if let Err(err) = server::run(Params::from_args(true)?).await {
        eprintln!("ABORT: {err}");
        return Err(err);
    }
    Ok(())
}
