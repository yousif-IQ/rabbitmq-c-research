#!/usr/bin/env bash
# Builds rabbitmq-c v0.16.0 (vulnerable to both findings) and runs both PoCs.
set -u
cd /work/rabbitmq-c

echo "==> Building rabbitmq-c v0.16.0 with AddressSanitizer"
cmake -S . -B build-asan -G Ninja \
  -DBUILD_TESTING=OFF -DBUILD_TOOLS=OFF -DBUILD_EXAMPLES=OFF \
  -DBUILD_SHARED_LIBS=OFF -DENABLE_SSL_SUPPORT=OFF \
  -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER=gcc \
  -DCMAKE_C_FLAGS="-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
cmake --build build-asan -j"$(nproc)"

echo
echo "================================================================"
echo "  Finding 1 — CVE-2026-61547 : heap buffer overflow"
echo "================================================================"
gcc -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
  -DAMQP_STATIC -DHAVE_CONFIG_H \
  -Iinclude -Ibuild-asan/include -Ibuild-asan/librabbitmq -Ilibrabbitmq \
  /work/poc/CVE-2026-61547/poc_send_frame_body_oob.c \
  build-asan/librabbitmq/librabbitmq.a \
  -o /tmp/poc_oob
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 \
  /tmp/poc_oob || echo "[expected] AddressSanitizer aborted on the heap-buffer-overflow"

echo
echo "================================================================"
echo "  Finding 2 — GHSA-5fp7-wg2f-hhgp : memory-exhaustion DoS"
echo "================================================================"
# A plain (non-ASan) build is used here so RSS growth is measured cleanly.
cmake -S . -B build-clean \
  -DBUILD_TESTING=OFF -DBUILD_TOOLS=OFF -DBUILD_EXAMPLES=OFF \
  -DBUILD_SHARED_LIBS=OFF -DENABLE_SSL_SUPPORT=OFF >/dev/null
cmake --build build-clean -j"$(nproc)" >/dev/null
cc -O0 -g /work/poc/GHSA-5fp7-wg2f-hhgp/harness_socket_unknown_stream.c \
  build-clean/librabbitmq/librabbitmq.a \
  -Ibuild-clean/include -Iinclude -lpthread \
  -o /tmp/harness_dos
/tmp/harness_dos

echo
echo "Done. See docs/ for the full write-ups."
