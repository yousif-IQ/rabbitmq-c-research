# rabbitmq-c security research

Vulnerability research into [`rabbitmq-c`](https://github.com/alanxz/rabbitmq-c), the official C AMQP 0-9-1 client library for RabbitMQ. Two issues were found, reported, and fixed upstream.

> **Author:** Yousif Wazni ([`yousif-IQ`](https://github.com/yousif-IQ)) — credited **finder** on both advisories.
> **Status:** both issues are public, fixed, and reproduced from source with proof of concept.
> **Scope:** research against a local build of an open-source library. No production broker, no third-party service, no network target.

---

## Findings

| # | ID | Class | Severity | Affected | Fixed in | Fix PR |
|---|----|-------|----------|----------|----------|--------|
| 1 | [CVE-2026-61547](https://www.cve.org/CVERecord?id=CVE-2026-61547) · [GHSA-hfjv-vcp3-39wh](https://github.com/alanxz/rabbitmq-c/security/advisories/GHSA-hfjv-vcp3-39wh) | Heap out-of-bounds write (CWE-787) | **Critical — CVSS 9.8** | `<= 0.16.0` | `0.17.0` | [#892](https://github.com/alanxz/rabbitmq-c/pull/892) |
| 2 | [GHSA-5fp7-wg2f-hhgp](https://github.com/alanxz/rabbitmq-c/security/advisories/GHSA-5fp7-wg2f-hhgp) | Memory-exhaustion DoS (CWE-400 / CWE-770) | **High — CVSS 7.5** | `<= 0.17.0` | `0.18.0` | [#899](https://github.com/alanxz/rabbitmq-c/pull/899) |

Each finding has its own write-up and a self-contained, reproducible PoC:

- **[docs/CVE-2026-61547.md](docs/CVE-2026-61547.md)** — the heap overflow, root cause, and ASan trace.
- **[docs/GHSA-5fp7-wg2f-hhgp.md](docs/GHSA-5fp7-wg2f-hhgp.md)** — the memory-exhaustion DoS, with a control build that proves the fix.

---

## Finding 1 — Heap buffer overflow in `amqp_frame_to_bytes()` (CVE-2026-61547)

`amqp_send_frame()` serializes an `AMQP_FRAME_BODY` by `memcpy`-ing `body_fragment.len` bytes into the connection's fixed outbound buffer (default 64 KiB) **without checking that the body fits**. A caller that passes an oversized body frame triggers a heap out-of-bounds write — memory corruption and process crash — entirely locally, before any socket write.

```c
case AMQP_FRAME_BODY: {
  const amqp_bytes_t *body = &frame->payload.body_fragment;
  memcpy(amqp_offset(out_frame, HEADER_SIZE),
         body->bytes,
         body->len);        /* body->len is trusted, never bounded */
  out_frame_len = body->len;
  break;
}
```

AddressSanitizer confirms a `WRITE of size 200000` landing `0 bytes after 65536-byte region`.

**Fix:** bound `body->len` against the outbound buffer capacity and return `AMQP_STATUS_BAD_AMQP_DATA` instead of copying.

Full analysis + PoC: **[docs/CVE-2026-61547.md](docs/CVE-2026-61547.md)**.

---

## Finding 2 — Remote client-side memory exhaustion (GHSA-5fp7-wg2f-hhgp)

The frame parser creates a per-channel memory pool and allocates storage for a full frame **before** validating the channel against `channel_max` or checking the frame type. Unknown frame types are then ignored without recycling the pool pages. A malicious or on-path AMQP peer streaming tiny (8-byte) frames with an unknown type, or frames on out-of-range channels, makes the client retain ~128 KiB pages per channel and grow without bound — an availability-only DoS ending in allocation failure or OOM.

A control build that adds validation **before** `amqp_get_or_create_channel_pool()` rejects the first frame and shows zero memory growth — proving the root cause.

**Fix:** validate `channel_max` and frame type before allocating; reject unknown frame types and misrouted heartbeats; recycle ignored allocations.

Full analysis + PoC: **[docs/GHSA-5fp7-wg2f-hhgp.md](docs/GHSA-5fp7-wg2f-hhgp.md)**.

---

## Reproducing

Both PoCs build against an upstream source checkout. The fastest path is the provided Docker lab, which pins the vulnerable revisions:

```bash
docker build -t rabbitmq-c-research .
docker run --rm rabbitmq-c-research        # runs both PoCs under ASan
```

Or build manually — see each `docs/*.md` for exact `cmake` and `gcc` commands.

---

## Responsible disclosure

Both issues were reported privately through GitHub's security-advisory process to the `rabbitmq-c` maintainers, fixed, and released before this public write-up. This repository documents only already-public, already-patched vulnerabilities, for educational and defensive purposes.

## License

Documentation and PoC code in this repository are released under the [MIT License](LICENSE).
