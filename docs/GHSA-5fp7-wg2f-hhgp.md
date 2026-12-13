# GHSA-5fp7-wg2f-hhgp — Remote client-side memory exhaustion

| | |
|---|---|
| **Advisory** | [GHSA-5fp7-wg2f-hhgp](https://github.com/alanxz/rabbitmq-c/security/advisories/GHSA-5fp7-wg2f-hhgp) |
| **CVE** | none assigned |
| **CWE** | CWE-400 (Uncontrolled Resource Consumption), CWE-770 (Allocation without Limits) |
| **Severity** | High — CVSS 3.1 **7.5** (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`) |
| **Affected** | `rabbitmq-c <= 0.17.0` |
| **Fixed in** | `0.18.0` ([PR #899](https://github.com/alanxz/rabbitmq-c/pull/899)) |
| **Credit** | finder: `yousif-IQ` |
| **Tested revision** | `6ddbdb2d8c1f63dcd3eb65c7a33d36b1d6417eed` |

## Summary

A malicious or untrusted AMQP peer can make a `rabbitmq-c` client consume increasing amounts of memory by sending small frames with an unrecognized frame type, or frames using channel numbers greater than the negotiated `channel_max`. The client creates a per-channel memory pool and allocates storage for the complete frame **before** validating the channel or the frame type. Unknown frames are then ignored without recycling the associated pool pages. A sustained stream causes client-side memory exhaustion and may terminate the client through allocation failure or the OS OOM mechanism.

This is a **remote client-side denial-of-service** affecting availability only. No out-of-bounds write, use-after-free, information disclosure, or code execution was observed.

## Affected code path

```text
amqp_handle_input()
  └─ amqp_get_or_create_channel_pool()
       └─ amqp_pool_alloc_bytes()
            └─ frame-type validation / dispatch   ← happens too late
```

In `librabbitmq/amqp_connection.c`, the parser reads the channel and frame size and calls `amqp_get_or_create_channel_pool(state, channel)` **before** validating the channel against `state->channel_max` and before validating the frame type.

In `librabbitmq/amqp_mem.c`, a newly used channel pool is initialized with `state->frame_max` as its page size. With the normal `frame_max` of `131072`, a single small frame can cause a page of ~128 KiB to be retained by the channel pool.

For an unknown frame type, `amqp_handle_input()` sets `decoded_frame->frame_type = 0` and ignores the frame. `wait_frame_inner()` continues, but never recycles the pool of the ignored frame. `recycle_amqp_pool()` resets allocation cursors and frees large blocks, yet pool pages remain allocated until the connection is destroyed.

## Proof of concept

The PoC is fully local: it uses a Unix `socketpair()` and does **not** connect to any broker or external service. The child process sends `262144` eight-byte frames with an unknown frame type (`0xff`) on channel 1 while `channel_max` is set to 1. The parent reads the stream with `amqp_simple_wait_frame()`.

PoC source: [`../poc/GHSA-5fp7-wg2f-hhgp/harness_socket_unknown_stream.c`](../poc/GHSA-5fp7-wg2f-hhgp/harness_socket_unknown_stream.c).

### Build against the tested revision

```bash
git clone https://github.com/alanxz/rabbitmq-c.git
cd rabbitmq-c
git checkout 6ddbdb2d8c1f63dcd3eb65c7a33d36b1d6417eed
cmake -S . -B build-clean \
  -DBUILD_TESTING=OFF -DBUILD_TOOLS=OFF \
  -DBUILD_EXAMPLES=OFF -DBUILD_SHARED_LIBS=OFF -DENABLE_SSL_SUPPORT=OFF
cmake --build build-clean -j2
cc -O0 -g harness_socket_unknown_stream.c \
  build-clean/librabbitmq/librabbitmq.a \
  -Ibuild-clean/include -Iinclude -lpthread \
  -o harness_socket_unknown_stream
./harness_socket_unknown_stream
```

### Observed result (vulnerable source)

```text
channel=1 channel_max=1 frames=262144 frame_bytes=8 wait_rc=-7 \
  rss_before_kib=1472 rss_after_kib=3620
child_exit=0 result=unknown frames were accepted and ignored while pages accumulated
```

The child wrote all frames. `wait_rc=-7` occurs after the local peer closes the socket and is not a crash. Peak RSS grew by ~2148 KiB in this bounded run, even though each frame is only 8 bytes.

### Control build proves the root cause

A control build that adds validation **before** `amqp_get_or_create_channel_pool()` rejects the first frame with `AMQP_STATUS_BAD_AMQP_DATA` (`-2`) and shows no memory growth:

```text
channel=1 channel_max=1 frames=262144 frame_bytes=8 wait_rc=-2 \
  rss_before_kib=1476 rss_after_kib=1476
```

A smaller parser test also sent 128 unknown frames on channels 2–129 with `channel_max=1`; the vulnerable source accepted and ignored them instead of rejecting them before creating channel pools.

## Impact

An attacker controlling the AMQP peer, or an on-path attacker against plaintext AMQP, can hold a client connection open and stream small frames. The client retains pool pages and consumes substantial memory, leading to allocation failures, process termination, or system-level memory pressure. Availability loss only.

## Fix

Validate `channel_max` and the frame type **before** calling `amqp_get_or_create_channel_pool()` or allocating frame storage. Reject unknown frame types and heartbeat frames whose channel is not zero. Recycle or release temporary allocations for intentionally ignored frames, and consider a per-connection memory budget. Shipped in [PR #899](https://github.com/alanxz/rabbitmq-c/pull/899), released in `0.18.0`.

## Timeline

- Reported privately via GitHub security advisory.
- Fixed and merged ([#899](https://github.com/alanxz/rabbitmq-c/pull/899)).
- Released in `0.18.0`; advisory published `2026-09-15`.
