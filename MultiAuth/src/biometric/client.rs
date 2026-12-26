use super::{
    encoding::{DIM, Template, encode, field},
    messages::{HEADER, Tag, serialize},
    ms, participants,
    preparation::{Columns, Dealer},
};
use crate::tools::{
    communication::{Links, Params, broadcast, decode_scalar},
    metrics::traffic,
    shamir::Lagrange,
};
use futures_util::future::try_join_all;
use serde_json::json;
use std::{fs, io, time::Instant};

fn load(key: &str) -> io::Result<Template> {
    let path = std::env::var_os(key).ok_or_else(|| io::Error::other(format!("missing {key}")))?;
    encode(&fs::read(path)?)
}

async fn distribute(links: &mut Links, header: Tag, columns: Columns) -> io::Result<()> {
    if columns.len() != links.len() {
        return Err(io::Error::other("missing server frame"));
    }
    try_join_all(
        links
            .values_mut()
            .zip(columns)
            .map(|(link, column)| async move {
                let frame = serialize(header, column);
                link.send(&frame).await?;
                let mut ack = [0; HEADER];
                link.receive(&mut ack).await?;
                if ack != header {
                    return Err(io::Error::other("biometric ACK mismatch"));
                }
                Ok(())
            }),
    )
    .await?;
    Ok(())
}

async fn online(
    links: &mut Links,
    active: usize,
    lagrange: &Lagrange,
    request: Tag,
    probe: &Template,
) -> io::Result<bool> {
    let shares = try_join_all(links.values_mut().take(active).map(|link| async move {
        link.send(&request).await?;
        let mut bytes = vec![0; 32 * DIM];
        link.receive(&mut bytes).await?;
        bytes
            .chunks_exact(32)
            .map(|v| decode_scalar(v.try_into().unwrap()))
            .collect::<io::Result<Vec<_>>>()
    }))
    .await?;
    let mut epsilon = Vec::with_capacity(32 * DIM);
    let mut column = Vec::with_capacity(active);
    for (j, &coordinate) in probe.iter().enumerate() {
        column.clear();
        column.extend(shares.iter().map(|v| v[j]));
        let mask = lagrange.recover(&column).map_err(io::Error::other)?;
        epsilon.extend_from_slice(&(field(coordinate) - mask).to_bytes());
    }
    let bytes = epsilon.as_slice();
    let verdicts = try_join_all(links.values_mut().take(active).map(|link| async move {
        link.send(bytes).await?;
        let mut result = [0; 1];
        link.receive(&mut result).await?;
        Ok::<_, io::Error>(result[0])
    }))
    .await?;
    if verdicts[0] > 1 || verdicts.iter().any(|v| *v != verdicts[0]) {
        return Err(io::Error::other(
            "inconsistent or invalid biometric verdict",
        ));
    }
    Ok(verdicts[0] == 1)
}

pub async fn run(p: Params) -> io::Result<()> {
    let active = participants(&p)?;
    let encoding = Instant::now();
    let template = load("MULTIAUTH_BIO_REGISTERED")?;
    let probe = load("MULTIAUTH_BIO_CANDIDATE")?;
    let input_ms = ms(encoding);
    let cold = Instant::now();
    let mut links = p.connect_mesh(0).await?;
    let connect = ms(cold);
    let warm = Instant::now();
    let mut dealer = Dealer::new(p.t, p.n, 1)?;
    let (header, frames) = dealer.register(&template)?;
    let compute = ms(warm);
    distribute(&mut links, header, frames).await?;
    let warm_ms = ms(warm);
    let registration = ms(cold);
    let (tx, rx) = traffic(&links);
    // Release all servers together. No server mesh is part of registration.
    let mut start = p.iterations.to_be_bytes().to_vec();
    start.extend_from_slice(&(active as u64).to_be_bytes());
    broadcast(&mut links, &start).await?;
    drop(links);

    let auth = Instant::now();
    let mut links = p.connect_mesh(0).await?;
    let auth_connect = ms(auth);
    try_join_all(links.values_mut().map(|link| async move {
        let mut ack = [0; HEADER];
        link.receive(&mut ack).await?;
        if ack != header {
            return Err(io::Error::other("wrong enrollment after reconnect"));
        }
        Ok(())
    }))
    .await?;
    let ids: Vec<_> = (1..=active).collect();
    let lagrange = Lagrange::new(&ids, p.t, p.n).map_err(io::Error::other)?;
    let setup = ms(auth);
    let mut rows = Vec::new();
    for index in 1..=p.iterations {
        let before = traffic(&links);
        let start = Instant::now();
        let (id, columns) = dealer.prepare()?;
        let prepare = ms(start);
        let distribution = Instant::now();
        distribute(&mut links, id, columns).await?;
        let distribution_ms = ms(distribution);
        let offline = ms(start);
        let after = traffic(&links);
        let online_start = Instant::now();
        let accepted = online(&mut links, active, &lagrange, id, &probe).await?;
        let wait = ms(online_start);
        let total = ms(start);
        let first = ms(auth);
        let end = traffic(&links);
        if index == 1 {
            println!(
                "RUN {}",
                json!({"input_ms":input_ms,"registration_connect_ms":connect,
                "registration_compute_ms":compute,"registration_warm_ms":warm_ms,"registration_cold_ms":registration,
                "registration_bytes":tx+rx,"auth_connect_ms":auth_connect,"auth_setup_ms":setup,"auth_cold_ms":first})
            );
        }
        rows.push(
            json!({"index":index,"accepted":accepted,"prepare_compute_ms":prepare,
            "distribution_ms":distribution_ms,"offline_ms":offline,"user_wait_ms":wait,
            "unprepared_ms":total,"client_offline_bytes":after.0+after.1-before.0-before.1,
            "client_online_bytes":end.0+end.1-after.0-after.1}),
        );
    }
    for row in rows {
        println!("SAMPLE {row}");
    }
    Ok(())
}
