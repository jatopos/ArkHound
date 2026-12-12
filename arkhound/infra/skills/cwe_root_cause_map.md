# Canonical OpenHarmony C/C++ Root-Cause CWE Guide (Level 3)

Classify strictly by **root cause** at the vulnerable trigger line, not merely downstream crash symptoms.

| Root Cause at Trigger Line | Canonical CWE |
| :--- | :---: |
| Missing authorization / permission check on privileged SA/IPC handler | `CWE-862` |
| Incorrect / bypassable authorization check (e.g., wrong token/UID/userId checked) | `CWE-863` |
| Missing authentication for remote / distributed critical function | `CWE-306` |
| Integer overflow or wraparound (e.g., `w * h * bpp`, `offset + len`) | `CWE-190` |
| Integer underflow (`len - headerSize` when `len < headerSize`) | `CWE-191` |
| Signed-to-unsigned conversion error (negative `int` passed as `size_t`) | `CWE-195` |
| Out-of-bounds write (stack/heap buffer overflow on write/copy) | `CWE-787` |
| Out-of-bounds read (reading past packet/buffer end) | `CWE-125` |
| Heap-based buffer overflow (specific heap copy without bounds check) | `CWE-122` |
| Use After Free (dangling raw pointer / broken refcount) | `CWE-416` |
| Double Free | `CWE-415` |
| NULL Pointer Dereference | `CWE-476` |
| Race Condition / TOCTOU (missing lock or check-then-use file/state) | `CWE-362` / `CWE-367` |
| Path Traversal (`../` in caller-supplied file path) | `CWE-22` |
| Uncontrolled Resource Consumption (unbounded `Parcel` allocation / loop) | `CWE-400` / `CWE-770` |
| Command Injection | `CWE-78` |
| Use of Uninitialized Variable / Memory | `CWE-457` / `CWE-908` |
