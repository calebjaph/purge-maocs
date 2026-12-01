use criterion::{criterion_group, criterion_main, Criterion};

fn bench_placeholder(criterion: &mut Criterion) {
    criterion.bench_function("placeholder", |bencher| bencher.iter(|| std::hint::black_box(1)));
}

criterion_group!(benches, bench_placeholder);
criterion_main!(benches);
