// Copyright (c) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Compare steady-state AEAD cost across rekey generations and measure the
//! one-time installation/derivation cost separately.
//!
//! Run with: `cargo bench --bench key_epoch_rekey`

use criterion::{
    BatchSize, BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main,
};
use xenia_wire::{Frame, Session, open_frame, seal_frame};

const GENERATIONS: [u32; 4] = [0, 1, 8, 64];
const PAYLOAD_SIZES: [usize; 4] = [64, 1_024, 4_096, 65_536];

fn frame(size: usize) -> Frame {
    Frame {
        frame_id: 1,
        timestamp_ms: 1_700_000_000_000,
        payload: (0..size).map(|i| (i & 0xFF) as u8).collect(),
    }
}

fn key_for_generation(generation: u32) -> [u8; 32] {
    let mut key = [0x31; 32];
    key[0] = key[0].wrapping_add(generation as u8);
    key[1] = (generation >> 8) as u8;
    key
}

fn paired_sessions(generation: u32) -> (Session, Session) {
    let mut sender = Session::new();
    let mut receiver = Session::new();
    for epoch in 0..=generation {
        let key = key_for_generation(epoch);
        sender.install_key(key).expect("sender key installation");
        receiver.install_key(key).expect("receiver key installation");
    }
    (sender, receiver)
}

fn bench_steady_state(c: &mut Criterion) {
    let mut group = c.benchmark_group("key_epoch_steady_state");
    for generation in GENERATIONS {
        for size in PAYLOAD_SIZES {
            let payload = frame(size);
            let (mut sender, _) = paired_sessions(generation);
            group.throughput(Throughput::Bytes(size as u64));
            group.bench_function(
                BenchmarkId::new("seal", format!("gen{generation}_{size}B")),
                |b| {
                    b.iter(|| {
                        let sealed =
                            seal_frame(black_box(&payload), &mut sender).expect("seal");
                        black_box(sealed);
                    });
                },
            );

            let (mut sender, mut receiver) = paired_sessions(generation);
            group.bench_function(
                BenchmarkId::new("roundtrip", format!("gen{generation}_{size}B")),
                |b| {
                    b.iter(|| {
                        let sealed =
                            seal_frame(black_box(&payload), &mut sender).expect("seal");
                        let opened = open_frame(&sealed, &mut receiver).expect("open");
                        black_box(opened);
                    });
                },
            );
        }
    }
    group.finish();
}

fn bench_generation_install(c: &mut Criterion) {
    c.bench_function("key_epoch_install/rekey_generation_1", |b| {
        b.iter_batched(
            || {
                let mut session = Session::new();
                session
                    .install_key([0x31; 32])
                    .expect("initial key install");
                session
            },
            |mut session| {
                session
                    .install_key([0x32; 32])
                    .expect("rekey key install");
                black_box(session);
            },
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(benches, bench_steady_state, bench_generation_install);
criterion_main!(benches);
