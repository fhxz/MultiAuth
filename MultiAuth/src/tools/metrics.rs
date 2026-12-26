//! 统计进程本地墙钟时间。并发收发按整组等待时间计一次。
use super::communication::Links;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Phase {
    pub elapsed: Duration,
    pub io: Duration,
    pub rounds: u64,
}

impl Phase {
    // 服务端接收请求与发送应答合计为一轮，接收部分只累计等待时间。
    pub async fn receive<F: Future>(&mut self, operation: F) -> F::Output {
        let start = Instant::now();
        let output = operation.await;
        self.io += start.elapsed();
        output
    }

    pub async fn exchange<F: Future>(&mut self, operation: F) -> F::Output {
        self.rounds += 1;
        self.receive(operation).await
    }

    pub fn report(&self, label: &str, count: u64, traffic: (u64, u64)) {
        let per_item = |d: Duration| d.as_secs_f64() * 1e6 / count as f64;
        let (sent, received) = traffic;
        println!(
            "{label}: count={count} total_ms={:.3} mean_us={:.3} local_us={:.3} io_us={:.3} rounds={} sent_B={sent} received_B={received}",
            self.elapsed.as_secs_f64() * 1000.0,
            per_item(self.elapsed),
            per_item(self.elapsed - self.io),
            per_item(self.io),
            self.rounds
        );
    }
}

pub fn traffic(links: &Links) -> (u64, u64) {
    links
        .values()
        .map(|link| link.traffic())
        .fold((0, 0), |(tx, rx), (a, b)| (tx + a, rx + b))
}

pub fn delta(after: (u64, u64), before: (u64, u64)) -> (u64, u64) {
    (after.0 - before.0, after.1 - before.1)
}

pub fn report_latency(samples: &mut [Duration]) {
    samples.sort_unstable();
    let percentile = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1].as_secs_f64() * 1e6;
    println!(
        "Online latency: p50_us={:.3} p95_us={:.3}",
        percentile(50),
        percentile(95)
    );
}
