use super::*;
use serde_json::json;
#[path = "native.rs"]
mod native;

pub(super) async fn run(p: Params, mpc: bool) -> io::Result<()> {
    let mut client = p.connect_mesh(0).await?.remove(&0).unwrap();
    let mut original = [0; 72];
    let mut state = if mpc {
        client.receive(&mut original).await?;
        None
    } else {
        let mut frame = [0; REG_BYTES];
        client.receive(&mut frame).await?;
        Some(ServerState::new(Registration::decode(&frame)?))
    };
    let uid = state.as_ref().map_or_else(
        || u64::from_be_bytes(original[..8].try_into().unwrap()),
        |s| s.registration.user_id,
    );
    client.send(&uid.to_be_bytes()).await?;
    let mut count = [0; 8];
    client.receive(&mut count).await?;
    drop(client);
    let mut peers = p.connect_mesh(if mpc { 0 } else { p.t }).await?;
    let mut client = peers.remove(&0).unwrap();
    let mut worker = if mpc {
        Some(native::Worker::start(p.id)?)
    } else {
        None
    };
    let ids: Vec<_> = (1..=p.t).collect();
    let mut opener = match &state {
        Some(s) if p.id <= p.t => Some(AuthOpen::new(&p, &mut peers, &ids, s.registration.alpha)?),
        _ => None,
    };
    client.send(&[1]).await?;
    let mut rows = Vec::new();
    for index in 1..=u64::from_be_bytes(count) {
        let token = index.to_be_bytes();
        let (decision, metrics) = if let Some(worker) = worker.as_mut() {
            let mut request = [0; 8];
            client.receive(&mut request).await?;
            if request != token {
                return Err(io::Error::other("invalid preparation index"));
            }
            worker.prepare(index)?;
            client.send(&token).await?;
            let mut frame = [0; 72];
            client.receive(&mut frame).await?;
            if frame[..8] != token {
                return Err(io::Error::other("invalid candidate index"));
            }
            worker.online(index, &original[8..], &frame[8..])?
        } else {
            let state = state.as_mut().unwrap();
            let mut frame = [0; AUX_BYTES];
            client.receive(&mut frame).await?;
            let aux = Auxiliary::decode(&frame)?;
            if aux.index != index {
                return Err(io::Error::other("invalid material index"));
            }
            state.store(aux)?;
            client.send(&token).await?;
            let material = state.take(index)?;
            let Some(opener) = opener.as_mut() else {
                continue;
            };
            let mut req = [0; 16];
            client.receive(&mut req).await?;
            if req[..8] != uid.to_be_bytes() || req[8..] != token {
                return Err(io::Error::other("invalid request"));
            }
            client.send_scalar(material.u.value).await?;
            let epsilon = client.receive_scalar().await?;
            let before = opener.batch_bytes + opener.single_bytes;
            let start = Instant::now();
            let decision = authenticate(opener, &state.registration, material, epsilon).await?;
            let ns = start.elapsed().as_nanos() as u64;
            (
                decision,
                json!({"init_ns":0,"offline_ns":0,"online_ns":ns,"init_bytes":0,"offline_bytes":0,
                "online_bytes":opener.batch_bytes+opener.single_bytes-before}),
            )
        };
        client.send(&[decision as u8]).await?;
        rows.push(json!({"index":index,"metrics":metrics}));
    }
    for row in rows {
        println!("NODE {row}");
    }
    if let Some(worker) = worker {
        worker.finish()?;
    }
    Ok(())
}
