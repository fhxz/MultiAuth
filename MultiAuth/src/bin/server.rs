#[path = "paired/server.rs"]
mod paired;
use MultiAuth::tools::auth_open::AuthOpen;
use MultiAuth::tools::authentication::{ServerState, authenticate};
use MultiAuth::tools::communication::{Params, report};
use MultiAuth::tools::messages::{AUX_BYTES, Auxiliary, PREP_BATCH, REG_BYTES, Registration};
use MultiAuth::tools::metrics::{Phase, delta};
use std::io;
use std::time::Instant;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let params = Params::from_args(true)?;
    if let Ok(mode) = std::env::var("MULTIAUTH_COMPARE") {
        return paired::run(params, mode == "mpcauth").await;
    }
    let mut peers = params.connect_all().await?;
    let mut client = peers
        .remove(&0)
        .ok_or_else(|| io::Error::other("missing client"))?;
    let mut count = [0; 8];
    client.receive(&mut count).await?;

    let count = u64::from_be_bytes(count);
    if count == 0 {
        return Err(io::Error::other("empty experiment"));
    }
    client.send(&count.to_be_bytes()).await?;
    let mut registration = Phase::default();
    let mut preparation = Phase::default();
    let before_reg = client.traffic();
    let start = Instant::now();
    let mut frame = [0; REG_BYTES];
    registration.receive(client.receive(&mut frame)).await?;
    let mut state = ServerState::new(Registration::decode(&frame)?);
    registration
        .exchange(client.send(&state.registration.user_id.to_be_bytes()))
        .await?;
    registration.elapsed = start.elapsed();

    let before_prep = client.traffic();
    let start = Instant::now();
    let mut data = vec![0; AUX_BYTES * PREP_BATCH];
    let mut acks = [0; PREP_BATCH * 8];
    let mut remaining = count;
    while remaining > 0 {
        let batch = remaining.min(PREP_BATCH as u64) as usize;
        let frames = &mut data[..batch * AUX_BYTES];
        preparation.receive(client.receive(frames)).await?;
        for (frame, ack) in frames.chunks_exact(AUX_BYTES).zip(acks.chunks_exact_mut(8)) {
            let material = Auxiliary::decode(frame.try_into().unwrap())?;
            ack.copy_from_slice(&material.index.to_be_bytes());
            state.store(material)?;
        }
        preparation
            .exchange(client.send(&acks[..batch * 8]))
            .await?;
        remaining -= batch as u64;
    }
    preparation.elapsed = start.elapsed();
    let after_prep = client.traffic();
    let mut selected = vec![0; params.n];
    client.receive(&mut selected).await?;
    let ids: Vec<_> = (1..=params.n).filter(|&id| selected[id - 1] == 1).collect();
    if ids.len() != params.t || selected.iter().any(|&flag| flag > 1) {
        return Err(io::Error::other("invalid participant set"));
    }
    if ids.contains(&params.id) {
        let alpha = state.registration.alpha;
        let mut opener = AuthOpen::new(&params, &mut peers, &ids, alpha)?;
        let mut accepted = 0u64;
        let before_online = client.traffic();
        let mut online = Phase::default();
        for index in 1..=count {
            // 同一连接按序执行，用户编号和材料编号共同标识本轮请求。
            let mut request = [0; 16];
            client.receive(&mut request).await?;
            // 从收到完整请求开始计时，排除等待下一次请求的空闲时间。
            let start = Instant::now();
            if request[..8] != state.registration.user_id.to_be_bytes()
                || request[8..] != index.to_be_bytes()
            {
                return Err(io::Error::other("unexpected user or material index"));
            }
            let material = state.take(index)?;
            let epsilon = online
                .exchange(async {
                    client.send_scalar(material.u.value).await?;
                    client.receive_scalar().await
                })
                .await?;
            let result = authenticate(&mut opener, &state.registration, material, epsilon).await?;
            online.exchange(client.send(&[u8::from(result)])).await?;
            online.elapsed += start.elapsed();
            accepted += u64::from(result);
        }
        online.io += opener.batch.io + opener.single.io;
        online.rounds += opener.batch.rounds + opener.single.rounds;
        let (sent, received) = delta(client.traffic(), before_online);
        let peer_bytes = opener.batch_bytes + opener.single_bytes;
        online.report(
            "Server online",
            count,
            (sent + peer_bytes, received + peer_bytes),
        );
        opener.batch.report(
            "AuthOpen(d,e)",
            count,
            (opener.batch_bytes, opener.batch_bytes),
        );
        opener.single.report(
            "AuthOpen(s)",
            count,
            (opener.single_bytes, opener.single_bytes),
        );
        println!(
            "Authentication: accepted={accepted} rejected={} remaining={}",
            count - accepted,
            state.remaining()
        );
    }
    registration.report("Server registration", 1, delta(before_prep, before_reg));
    preparation.report("Server preparation", count, delta(after_prep, before_prep));
    report("server peers", &peers);
    let (sent, received) = client.traffic();
    println!("client link: sent={sent} B, received={received} B, handshake=24 B each direction");
    Ok(())
}
