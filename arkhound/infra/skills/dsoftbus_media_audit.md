# OpenHarmony DSoftBus & Multimedia Parser Audit Reference Card

## 1. DSoftBus / Distributed Data Services
- **Unauthenticated / Pre-Auth Protocol Paths**:
  - Prioritize CoAP/BLE discovery, auth handshake (`ProcessAuthData`, `AuthOnDataReceived`), and session open packet parsers reachable from adjacent network peers before session key establishment.
- **Length & TLV / Header Validation**:
  - Check `head->len`, TLV length fields, and `cJSON` string/array extractions against actual received packet buffer length (`dataLen`) before `memcpy_s` / `SoftBusCalloc` / pointer arithmetic (CWE-125 / CWE-787 / CWE-190).
  - Verify signed/unsigned mismatches (`int32_t` length checked `< max` without checking `< 0`, then cast to `size_t`).
- **Lifecycle & Concurrency**:
  - Inspect session/channel teardown callbacks for Use-After-Free or missing mutex locks across asynchronous network threads (CWE-416 / CWE-362).

## 2. Multimedia & Image Frameworks
- **Integer Overflow in Dimensions & Allocations**:
  - Audit `width * height * bytesPerPixel`, `stride * height`, box/atom/chunk `size + headerSize` for 32-bit unsigned/signed wraparound prior to heap allocation (CWE-190 -> CWE-122 / CWE-787).
- **Out-of-Bounds Reads & Uninitialized Memory**:
  - Check bitstream/buffer offset increments (`offset + len <= totalSize`, avoiding `offset + len` overflow itself; prefer `len <= totalSize - offset`).
- **Object Lifetime**:
  - Audit codec/decoder reset, error-return cleanup, and shared buffer references for double-free or dangling pointer reuse (CWE-415 / CWE-416).
