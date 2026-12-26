use super::*;
use rand_core::{OsRng, RngCore};
use serde_json::json;
use sha2::{Digest, Sha256};

fn xor_frames(q: &str, a: &str, n: usize, index: u64) -> Vec<Vec<u8>> {
    let mut last = [0u8; 64];
    last[..32].copy_from_slice(&Sha256::digest(q));
    last[32..].copy_from_slice(&Sha256::digest(a));
    let mut frames = vec![vec![0; 72]; n];
    for frame in &mut frames {
        frame[..8].copy_from_slice(&index.to_be_bytes());
    }
    for frame in &mut frames[..n - 1] {
        OsRng.fill_bytes(&mut frame[8..]);
        for (x, y) in last.iter_mut().zip(&frame[8..]) {
            *x ^= y;
        }
    }
    frames[n - 1][8..].copy_from_slice(&last);
    frames
}

fn elapsed(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.
}

pub(super) async fn run(p: Params, mpc: bool) -> io::Result<()> {
    let q = setting("MULTIAUTH_QUESTION", "What is your favorite city?")?;
    let a = setting("MULTIAUTH_REGISTERED_ANSWER", "Beijing")?;
    let submitted = setting("MULTIAUTH_ANSWER", &a)?;
    let cold = Instant::now();
    let mut links = p.connect_mesh(0).await?;
    let connect = elapsed(cold);
    let tcp = links.values().map(|l| l.tcp).max().unwrap().as_secs_f64() * 1000.;
    let tls = links.values().map(|l| l.tls).max().unwrap().as_secs_f64() * 1000.;
    let reg = Instant::now();
    let (mut dealer, frames) = if mpc {
        (None, xor_frames(&q, &a, p.n, USER_ID))
    } else {
        let (d, shares) = Dealer::register(USER_ID, &q, &a, p.t, p.n)?;
        (
            Some(d),
            shares.iter().map(|s| s.encode().to_vec()).collect(),
        )
    };
    let compute = elapsed(reg);
    distribute(&mut links, &frames, frames[0].len()).await?;
    let warm = elapsed(reg);
    let cold_reg = elapsed(cold);
    // Release all nodes only after the last registration ACK.
    broadcast(&mut links, &p.iterations.to_be_bytes()).await?;
    drop(links);
    let auth = Instant::now();
    let mut links = p.connect_mesh(0).await?;
    let connected = elapsed(auth);
    try_join_all(links.values_mut().map(|link| async move {
        let mut ready = [0];
        link.receive(&mut ready).await?;
        if ready != [1] {
            return Err(io::Error::other("backend unavailable"));
        }
        Ok(())
    }))
    .await?;
    let ids: Vec<_> = (1..=p.t).collect();
    let interpolation = Lagrange::new(&ids, p.t, p.n).map_err(io::Error::other)?;
    let setup = elapsed(auth);
    let mut samples = Vec::new();
    for index in 1..=p.iterations {
        let start = Instant::now();
        let (frames, prepare) = if let Some(d) = dealer.as_mut() {
            let shares = d.prepare()?;
            let prepare = elapsed(start);
            (
                shares.iter().map(|s| s.encode().to_vec()).collect(),
                Some(prepare),
            )
        } else {
            (vec![index.to_be_bytes().to_vec(); p.n], None)
        };
        distribute(&mut links, &frames, frames[0].len()).await?;
        let offline = elapsed(start);
        let online = Instant::now();
        let accepted = if mpc {
            let frames = xor_frames(&q, &submitted, p.n, index);
            let results = try_join_all(links.values_mut().zip(frames).map(
                |(link, frame)| async move {
                    link.send(&frame).await?;
                    let mut reply = [0];
                    link.receive(&mut reply).await?;
                    Ok::<_, io::Error>(reply[0])
                },
            ))
            .await?;
            if results[0] > 1 || results.iter().any(|v| *v != results[0]) {
                return Err(io::Error::other("inconsistent MPC result"));
            }
            results[0] == 1
        } else {
            let mut active: Vec<_> = links.values_mut().take(p.t).collect();
            authenticate_once(
                &mut Phase::default(),
                &mut active,
                &interpolation,
                index,
                &q,
                &submitted,
            )
            .await?
        };
        let wait = elapsed(online);
        let total = elapsed(start);
        let first = elapsed(auth);
        if accepted != (a == submitted) {
            return Err(io::Error::other("unexpected authentication decision"));
        }
        samples.push(
            json!({"index":index,"accepted":accepted,"prepare_compute_ms":prepare,
            "offline_ms":offline,"user_wait_ms":wait,"unprepared_ms":total}),
        );
        if index == 1 {
            println!(
                "RUN {}",
                json!({"registration_tcp_max_ms":tcp,"registration_tls_max_ms":tls,
            "registration_connect_ms":connect,"registration_compute_ms":compute,"registration_warm_ms":warm,
            "registration_cold_ms":cold_reg,"auth_connect_ms":connected,"auth_setup_ms":setup,"auth_cold_ms":first})
            );
        }
    }
    for sample in samples {
        println!("SAMPLE {sample}");
    }
    Ok(())
}
