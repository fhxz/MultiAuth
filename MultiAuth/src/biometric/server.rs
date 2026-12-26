use super::{
    authentication::authenticate,
    encoding::{DIM, LIMIT},
    messages::{Enrollment, HEADER, PREP_BYTES, REG_BYTES, Store},
    ms, participants,
};
use crate::{
    arithmetic::{GATES, LAYERS},
    tools::{
        auth_open::AuthOpen,
        communication::{Params, decode_scalar},
    },
};
use serde_json::json;
use std::{io, time::Instant};

pub async fn run(p: Params) -> io::Result<()> {
    let active = participants(&p)?;
    let mut client = p.connect_mesh(0).await?.remove(&0).unwrap();
    let mut frame = vec![0; REG_BYTES];
    client.receive(&mut frame).await?;
    let mut store = Store::new(Enrollment::decode(&frame)?);
    client.send(&store.enrollment.header).await?;
    let mut start = [0; 16];
    client.receive(&mut start).await?;
    let count = u64::from_be_bytes(start[..8].try_into().unwrap());
    if count == 0 || start[8..] != (active as u64).to_be_bytes() {
        return Err(io::Error::other("inconsistent biometric run"));
    }
    drop(client);
    let mut peers = p.connect_mesh(active).await?;
    let mut client = peers.remove(&0).unwrap();
    let ids: Vec<_> = (1..=active).collect();
    let mut opener = if p.id <= active {
        Some(AuthOpen::new(&p, &mut peers, &ids, store.enrollment.alpha)?)
    } else {
        None
    };
    client.send(&store.enrollment.header).await?;
    let mut frame = vec![0; PREP_BYTES];
    let mut rows = Vec::new();
    for index in 1..=count {
        client.receive(&mut frame).await?;
        let header = store.store(&frame)?;
        client.send(&header).await?;
        let Some(opener) = opener.as_mut() else {
            // The inactive server consumes the same slot, even if it never opens a share.
            drop(store.reserve(header)?);
            continue;
        };
        let mut request = [0; HEADER];
        client.receive(&mut request).await?;
        let material = store.reserve(request)?;
        let base_sent = opener.peer_sent();
        let base_bytes = opener.batch_bytes + opener.single_bytes;
        let base_control = opener.control_bytes;
        let base_time = opener.batch.elapsed + opener.single.elapsed;
        let base_batches = opener.batches;
        let session = Instant::now();
        let mut context = request.to_vec();
        for value in [p.t as u64, p.n as u64, active as u64, LIMIT] {
            context.extend_from_slice(&value.to_be_bytes());
        }
        opener.begin_session(&context).await?;
        let session_ms = ms(session);
        let mut mask = Vec::with_capacity(DIM * 32);
        for v in &material.mask {
            mask.extend_from_slice(&v.value.to_bytes());
        }
        client.send(&mask).await?;
        let mut data = vec![0; DIM * 32];
        client.receive(&mut data).await?;
        let start = Instant::now();
        let epsilon = data
            .chunks_exact(32)
            .map(|v| decode_scalar(v.try_into().unwrap()))
            .collect::<io::Result<Vec<_>>>()?;
        let decision = authenticate(opener, &store.enrollment, material, &epsilon).await?;
        let online = ms(start);
        let sent = opener.peer_sent() - base_sent;
        if sent
            != opener.batch_bytes + opener.single_bytes - base_bytes + opener.control_bytes
                - base_control
        {
            return Err(io::Error::other("peer traffic counter mismatch"));
        }
        client.send(&[decision.accepted as u8]).await?;
        let batches = opener.batches - base_batches;
        rows.push(json!({"index":index,"accepted":decision.accepted,"session_ms":session_ms,
            "distance_ms":decision.distance_ms,"comparison_ms":decision.comparison_ms,"server_online_ms":online,
            "authopen_ms":(opener.batch.elapsed+opener.single.elapsed-base_time).as_secs_f64()*1000.,
            "peer_bytes":sent,"open_bytes":opener.batch_bytes+opener.single_bytes-base_bytes,
            "agreement_bytes":opener.control_bytes-base_control,"open_batches":batches,
            "peer_rounds":1+5*batches,"gates":GATES,"layers":LAYERS}));
    }
    for row in rows {
        println!("NODE {row}");
    }
    Ok(())
}
