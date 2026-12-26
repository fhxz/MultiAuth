// The local worker owns one party only. All inter-party messages use NetIOMP.
use serde_json::{Value, json};
use std::{
    env,
    io::{self, BufRead, BufReader, Write},
    process::{Child, ChildStdout, Command, Stdio},
};

pub struct Worker {
    child: Child,
    output: BufReader<ChildStdout>,
    job: String,
}
fn setting(key: &str) -> io::Result<String> {
    env::var(key).map_err(io::Error::other)
}
impl Worker {
    pub fn start(id: usize) -> io::Result<Self> {
        let dir = setting("MULTIAUTH_CERT_DIR")?;
        let mut config: Value = serde_json::from_str(&setting("MPC_JOB")?)?;
        let job = config["job_id"]
            .as_str()
            .ok_or_else(|| io::Error::other("missing job id"))?
            .to_string();
        config["party"] = json!(id);
        config["ca_file"] = json!(format!("{dir}/ca.pem"));
        config["cert_file"] = json!(format!("{dir}/server-{id:03}.pem"));
        config["key_file"] = json!(format!("{dir}/server-{id:03}.key"));
        let mut child = Command::new(setting("MPC_BINARY")?)
            .arg("--benchmark")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut worker = Self { child, output, job };
        let ready = worker.call(&config.to_string())?;
        if !ready.starts_with("READY ") {
            return Err(io::Error::other("MPC setup failed"));
        }
        Ok(worker)
    }
    fn call(&mut self, message: &str) -> io::Result<String> {
        let input = self.child.stdin.as_mut().unwrap();
        writeln!(input, "{message}")?;
        input.flush()?;
        let mut line = String::new();
        if self.output.read_line(&mut line)? == 0 {
            return Err(io::Error::other("MPC worker closed channel"));
        }
        Ok(line.trim().to_string())
    }
    pub fn prepare(&mut self, index: u64) -> io::Result<()> {
        if self.call(&format!("PREPARE {index}"))? != format!("PREPARED {index}") {
            return Err(io::Error::other("MPC preparation failed"));
        }
        Ok(())
    }
    pub fn online(
        &mut self,
        index: u64,
        stored: &[u8],
        candidate: &[u8],
    ) -> io::Result<(bool, Value)> {
        let shares: Vec<String> = stored
            .chunks_exact(32)
            .chain(candidate.chunks_exact(32))
            .map(|v| v.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        let result = self.call(&json!({"index":index,"shares":shares}).to_string())?;
        let response: Value = serde_json::from_str(
            result
                .strip_prefix("PAPER_AUTH_RESULT ")
                .ok_or_else(|| io::Error::other("missing MPC result"))?,
        )?;
        if response["index"] != index || response["job_id"] != self.job {
            return Err(io::Error::other("MPC job mismatch"));
        }
        Ok((
            response["accepted"]
                .as_bool()
                .ok_or_else(|| io::Error::other("missing decision"))?,
            response["metrics"].clone(),
        ))
    }
    pub fn finish(mut self) -> io::Result<()> {
        drop(self.child.stdin.take());
        if !self.child.wait()?.success() {
            return Err(io::Error::other("MPC exit failed"));
        }
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
