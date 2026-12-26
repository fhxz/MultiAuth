#[path = "paired/client.rs"]
mod paired;
use MultiAuth::tools::authentication::Dealer;
use MultiAuth::tools::communication::{Link, Links, Params, broadcast, report};
use MultiAuth::tools::crypto::hash_to_field;
use MultiAuth::tools::messages::{AUX_BYTES, PREP_BATCH, REG_BYTES};
use MultiAuth::tools::metrics::{Phase, delta, report_latency, traffic};
use MultiAuth::tools::shamir::Lagrange;
use futures_util::future::try_join_all;
use std::io;
use std::time::Instant;

// 每批发送连续的固定长度帧，服务器按顺序返回每帧的 8 字节编号。
async fn distribute(servers: &mut Links, frames: &[Vec<u8>], width: usize) -> io::Result<()> {
    try_join_all(servers.iter_mut().map(|(&id, link)| async move {
        let data = &frames[id - 1];
        link.send(data).await?;
        let mut buffer = [0; PREP_BATCH * 8];
        let acks = &mut buffer[..data.len() / width * 8];
        link.receive(acks).await?;
        for (frame, ack) in data.chunks_exact(width).zip(acks.chunks_exact(8)) {
            if ack != &frame[..8] {
                return Err(io::Error::other(format!("unexpected ACK from server {id}")));
            }
        }
        Ok(())
    }))
    .await?;
    Ok(())
}

// 可通过 MULTIAUTH_PARTICIPANTS=1,3,5 选择非连续编号。
fn participants(params: &Params) -> io::Result<Vec<u8>> {
    let ids = match std::env::var("MULTIAUTH_PARTICIPANTS") {
        Ok(list) => list
            .split(',')
            .map(|s| s.trim().parse::<usize>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?,
        Err(std::env::VarError::NotPresent) => (1..=params.t).collect(),
        Err(e) => return Err(io::Error::other(e)),
    };
    let mut selected = vec![0; params.n];
    if ids.len() != params.t {
        return Err(io::Error::other("expected t participant IDs"));
    }
    for id in ids {
        if id == 0 || id > params.n || selected[id - 1] != 0 {
            return Err(io::Error::other("invalid or duplicate participant ID"));
        }
        selected[id - 1] = 1;
    }
    Ok(selected)
}

const USER_ID: u64 = 1;

fn setting(name: &str, default: &str) -> io::Result<String> {
    match std::env::var(name) {
        Ok(value) => Ok(value),
        Err(std::env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(e) => Err(io::Error::other(e)),
    }
}

async fn authenticate_once(
    phase: &mut Phase,
    active: &mut [&mut Link],
    interpolation: &Lagrange,
    index: u64,
    question: &str,
    answer: &str,
) -> io::Result<bool> {
    let mut request = [0; 16];
    request[..8].copy_from_slice(&USER_ID.to_be_bytes());
    request[8..].copy_from_slice(&index.to_be_bytes());
    let shares = phase
        .exchange(try_join_all(active.iter_mut().map(|link| async move {
            link.send(&request).await?;
            link.receive_scalar().await
        })))
        .await?;
    let mask = interpolation.recover(&shares).map_err(io::Error::other)?;
    let epsilon = hash_to_field(question, answer) - mask;
    let results = phase
        .exchange(try_join_all(active.iter_mut().map(|link| async move {
            link.send_scalar(epsilon).await?;
            let mut result = [0];
            link.receive(&mut result).await?;
            Ok::<_, io::Error>(result[0])
        })))
        .await?;
    match results[0] {
        1 if results.iter().all(|&value| value == 1) => Ok(true),
        0 if results.iter().all(|&value| value == 0) => Ok(false),
        _ => Err(io::Error::other(
            "invalid or inconsistent authentication results",
        )),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let params = Params::from_args(false)?;
    if let Ok(mode) = std::env::var("MULTIAUTH_COMPARE") {
        return paired::run(params, mode == "mpcauth").await;
    }
    let selected = participants(&params)?;
    let question = setting("MULTIAUTH_QUESTION", "What is your favorite city?")?;
    let registered = setting("MULTIAUTH_REGISTERED_ANSWER", "Beijing")?;
    let submitted = setting("MULTIAUTH_ANSWER", &registered)?;
    let start = Instant::now();
    let mut servers = params.connect_all().await?;
    // 所有服务器完成彼此间的握手后才确认实验次数，隔离建连等待。
    let count = params.iterations.to_be_bytes();
    broadcast(&mut servers, &count).await?;
    try_join_all(servers.values_mut().map(|link| async move {
        let mut ready = [0; 8];
        link.receive(&mut ready).await?;
        if ready != count {
            return Err(io::Error::other("inconsistent experiment count"));
        }
        Ok(())
    }))
    .await?;
    let connection = start.elapsed();

    let mut registration = Phase::default();
    let mut preparation = Phase::default();
    let mut online = Phase::default();
    let before_reg = traffic(&servers);
    let start = Instant::now();
    let (mut dealer, registrations) =
        Dealer::register(USER_ID, &question, &registered, params.t, params.n)?;
    let mut frames: Vec<_> = registrations
        .iter()
        .map(|reg| reg.encode().to_vec())
        .collect();
    registration
        .exchange(distribute(&mut servers, &frames, REG_BYTES))
        .await?;
    registration.elapsed = start.elapsed();
    let before_prep = traffic(&servers);
    let start = Instant::now();
    let mut remaining = params.iterations;
    while remaining > 0 {
        let batch = remaining.min(PREP_BATCH as u64) as usize;
        for frame in &mut frames {
            frame.clear();
            frame.reserve(batch * AUX_BYTES);
        }
        for _ in 0..batch {
            for (frame, material) in frames.iter_mut().zip(dealer.prepare()?) {
                frame.extend_from_slice(&material.encode());
            }
        }
        preparation
            .exchange(distribute(&mut servers, &frames, AUX_BYTES))
            .await?;
        remaining -= batch as u64;
    }
    preparation.elapsed = start.elapsed();
    let after_prep = traffic(&servers);
    drop(frames);
    drop(registrations);
    let before_selection = Instant::now();
    broadcast(&mut servers, &selected).await?;

    let before_online = traffic(&servers);
    // BTreeMap 按服务器编号排序，份额顺序与插值系数保持一致。
    let (ids, mut active): (Vec<usize>, Vec<&mut Link>) = servers
        .iter_mut()
        .filter(|(id, _)| selected[**id - 1] == 1)
        .map(|(&id, link)| (id, link))
        .unzip();
    let interpolation = Lagrange::new(&ids, params.t, params.n).map_err(io::Error::other)?;
    let selection = before_selection.elapsed();
    let mut latencies = Vec::new();
    let mut accepted = 0;
    let start = Instant::now();
    for index in 1..=params.iterations {
        let sample = Instant::now();
        let result = authenticate_once(
            &mut online,
            &mut active,
            &interpolation,
            index,
            &question,
            &submitted,
        )
        .await
        .map_err(|e| io::Error::other(format!("ABORT at iteration {index}: {e}")))?;
        latencies.push(sample.elapsed());
        accepted += u64::from(result);
    }
    online.elapsed = start.elapsed();
    println!(
        "Setup: connect_ms={:.3} selection_us={:.3}",
        connection.as_secs_f64() * 1e3,
        selection.as_secs_f64() * 1e6
    );
    registration.report("Registration", 1, delta(before_prep, before_reg));
    preparation.report(
        "Preparation",
        params.iterations,
        delta(after_prep, before_prep),
    );
    online.report(
        "Online",
        params.iterations,
        delta(traffic(&servers), before_online),
    );
    report_latency(&mut latencies);
    println!(
        "Authentication: participants={ids:?} ACCEPT={accepted} REJECT={}",
        params.iterations - accepted
    );
    report("client", &servers);
    Ok(())
}
