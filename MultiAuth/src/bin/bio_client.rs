use MultiAuth::{biometric::client, tools::communication::Params};
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    if let Err(err) = client::run(Params::from_args(false)?).await {
        eprintln!("ABORT: {err}");
        return Err(err);
    }
    Ok(())
}
