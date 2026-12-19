FROM rustlang/rust:nightly@sha256:ed84c2c3e7f2197e9db4448658472b7263b6e536635af3129a1160d0462d0107 as fuzz

WORKDIR /build

COPY rust-toolchain.toml ./
COPY Cargo.lock ./

COPY Cargo.toml Cargo.toml
COPY Makefile Makefile
COPY apps/ ./apps/
COPY fuzz/ ./fuzz/
COPY octets/ ./octets/
COPY qlog/ ./qlog/
COPY quiche/ ./quiche/

RUN apt-get update && apt-get install -y cmake && rm -rf /var/lib/apt/lists/*

RUN cargo install cargo-fuzz
RUN make build-fuzz

##
## quiche-libfuzzer: quiche image for fuzzing
##
FROM debian:latest@sha256:a6a49c76a9f57125e5351d1fabd20e68b6ee5a0d4a2346dc95e793f240f081c9 as quiche-libfuzzer

LABEL maintainer="alessandro@cloudflare.com"

WORKDIR /home/mayhem/

RUN apt-get update && apt-get install -y ca-certificates llvm && rm -rf /var/lib/apt/lists/*

COPY fuzz/cert.crt ./
COPY fuzz/cert.key ./

COPY --from=fuzz \
     /build/fuzz/target/x86_64-unknown-linux-gnu/release/packet_recv_client \
     /build/fuzz/target/x86_64-unknown-linux-gnu/release/packet_recv_server \
     /build/fuzz/target/x86_64-unknown-linux-gnu/release/packets_recv_server \
     /build/fuzz/target/x86_64-unknown-linux-gnu/release/packets_posths_server \
     /build/fuzz/target/x86_64-unknown-linux-gnu/release/qpack_decode \
     ./
