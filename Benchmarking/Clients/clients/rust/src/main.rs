//! reqwest under the client benchmark's contract:
//! `client <warm|concurrent|download|cold> <url> <h1|h2|h3> <ca.pem|-> <n> <c>`, one JSON line out.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Instant;

fn cpu_micros() -> i64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    (usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) as i64 * 1_000_000
        + (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) as i64
}

fn client(proto: &str, ca: &str) -> reqwest::Client {
    let mut builder = reqwest::Client::builder().pool_max_idle_per_host(1024);
    builder = match proto {
        "h1" => builder.http1_only(),
        "h2" => builder.http2_prior_knowledge(),
        _ => std::process::exit(3),
    };
    if ca != "-" {
        let pem = std::fs::read(ca).expect("ca");
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem).expect("pem"));
    }
    builder.build().expect("client")
}

async fn fetch(client: &reqwest::Client, url: &str) -> Result<i64, ()> {
    let response = client.get(url).send().await.map_err(|_| ())?;
    if !response.status().is_success() {
        return Err(());
    }
    let mut response = response;
    let mut bytes = 0i64;
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        bytes += chunk.len() as i64;
    }
    Ok(bytes)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 7 {
        eprintln!("usage: client <scenario> <url> <proto> <ca.pem> <n> <c>");
        std::process::exit(2);
    }
    let (scenario, url, proto, ca) = (args[1].as_str(), args[2].clone(), args[3].as_str(), args[4].as_str());
    let n: i64 = args[5].parse().unwrap();
    let c: i64 = args[6].parse().unwrap();
    let (mut samples, mut bytes, mut errors) = (Vec::new(), 0i64, 0i64);
    let (elapsed, cpu);
    match scenario {
        "warm" | "download" => {
            let client = client(proto, ca);
            for _ in 0..(if scenario == "download" { 1 } else { 100 }) {
                let _ = fetch(&client, &url).await;
            }
            let (cpu0, start) = (cpu_micros(), Instant::now());
            for _ in 0..n {
                let began = Instant::now();
                match fetch(&client, &url).await {
                    Ok(b) => bytes += b,
                    Err(()) => errors += 1,
                }
                samples.push(began.elapsed().as_micros() as i64);
            }
            (elapsed, cpu) = (start.elapsed().as_micros() as i64, cpu_micros() - cpu0);
        }
        "concurrent" => {
            let client = client(proto, ca);
            let warm: Vec<_> = (0..c)
                .map(|_| {
                    let (cl, u) = (client.clone(), url.clone());
                    tokio::spawn(async move {
                        for _ in 0..4 {
                            let _ = fetch(&cl, &u).await;
                        }
                    })
                })
                .collect();
            for task in warm { let _ = task.await; }
            let next = Arc::new(AtomicI64::new(0));
            let (cpu0, start) = (cpu_micros(), Instant::now());
            let tasks: Vec<_> = (0..c)
                .map(|_| {
                    let (client, url, next) = (client.clone(), url.clone(), next.clone());
                    tokio::spawn(async move {
                        let (mut b, mut e) = (0i64, 0i64);
                        while next.fetch_add(1, Ordering::Relaxed) < n {
                            match fetch(&client, &url).await { Ok(x) => b += x, Err(()) => e += 1 }
                        }
                        (b, e)
                    })
                })
                .collect();
            for task in tasks {
                let (b, e) = task.await.unwrap();
                bytes += b;
                errors += e;
            }
            (elapsed, cpu) = (start.elapsed().as_micros() as i64, cpu_micros() - cpu0);
        }
        "cold" => {
            for _ in 0..3 {
                let _ = fetch(&client(proto, ca), &url).await;
            }
            let (cpu0, start) = (cpu_micros(), Instant::now());
            for _ in 0..n {
                let began = Instant::now();
                let client = client(proto, ca);
                match fetch(&client, &url).await {
                    Ok(b) => bytes += b,
                    Err(()) => errors += 1,
                }
                drop(client);
                samples.push(began.elapsed().as_micros() as i64);
            }
            (elapsed, cpu) = (start.elapsed().as_micros() as i64, cpu_micros() - cpu0);
        }
        _ => std::process::exit(2),
    }
    let list: Vec<String> = samples.iter().map(|s| s.to_string()).collect();
    println!(
        "{{\"samples_us\":[{}],\"elapsed_us\":{},\"cpu_us\":{},\"requests\":{},\"bytes\":{},\"errors\":{}}}",
        list.join(","), elapsed, cpu, n, bytes, errors
    );
}
