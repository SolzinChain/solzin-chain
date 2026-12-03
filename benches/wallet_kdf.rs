use criterion::{Criterion, criterion_group, criterion_main};
use solzin_chain::wallet::encryption::{decrypt, encrypt};
use std::hint::black_box;

fn wallet_kdf_benchmark(c: &mut Criterion) {
    let password = "BenchmarkPassword123!";
    let plaintext = b"SOLZIN wallet benchmark data";

    let encrypted = encrypt(plaintext, password).expect("Encryption failed");

    let mut group = c.benchmark_group("wallet_kdf");
    group.sample_size(10);
    group.warm_up_time(std::time::Duration::from_secs(2));
    group.measurement_time(std::time::Duration::from_secs(5));

    group.bench_function("encrypt_argon2id", |b| {
        b.iter(|| {
            black_box(
                encrypt(black_box(plaintext), black_box(password)).expect("Encryption failed"),
            );
        });
    });

    group.bench_function("decrypt_argon2id", |b| {
        b.iter(|| {
            black_box(
                decrypt(black_box(&encrypted), black_box(password)).expect("Decryption failed"),
            );
        });
    });

    group.finish();
}

criterion_group!(benches, wallet_kdf_benchmark);
criterion_main!(benches);
