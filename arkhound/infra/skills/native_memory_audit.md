# OpenHarmony Native C/C++ Library & Engine Audit Reference Card

Focus on concrete, directly verifiable C/C++ memory-safety, pointer-lifecycle,
and arithmetic defects in native SDK APIs (`interfaces/native/`), client/framework
layers (`frameworks/`), utilities (`utils/`), and runtime/VM engines (`ecmascript/*`, `web_webview`).

## High-Signal Defect Classes & Root-Cause CWEs
1. **Unchecked Allocation / Null Dereference (`CWE-476`)**:
   - `ptr = new (std::nothrow) Foo(...)` or `malloc`/`calloc`/`realloc` followed by `ptr->...` or `*ptr` without checking `ptr == nullptr`.
   - Dereferencing `map[key]->...` before verifying `map.find(key) != map.end()` or `map[key] != nullptr`.
   - Pinpoint the exact **dereference line** (or missing check immediately before dereference) as `trigger_line`.
2. **Smart-Pointer Manual Delete / Double Free (`CWE-415`)**:
   - Calling `delete g_obj;` on an `OHOS::sptr<T>` / `std::shared_ptr<T>` / `std::unique_ptr<T>` managed object (destructor frees a second time).
3. **Dangling Pointer / Use-After-Free (`CWE-416`)**:
   - Storing `.c_str()` from a temporary `std::string` (e.g. `std::to_string(...).c_str()`) and using it on subsequent lines.
   - Using an object or raw pointer after `free()` / `delete` / container reallocation / `erase()`.
4. **Buffer Overflow / Out-of-Bounds Read or Write (`CWE-787` / `CWE-125`)**:
   - `memcpy` / `memmove` / `strcpy` / raw array indexing where length is attacker-influenced or lacks upper-bound validation against destination buffer capacity.
5. **Integer Overflow / Divide-by-Zero (`CWE-190` / `CWE-369`)**:
   - Unchecked `sizeof(T) * count` or `width * height` before `malloc`/`new[]`, or division by an unvalidated variable.
6. **Resource / File Descriptor Leak (`CWE-775` / `CWE-401`)**:
   - Early error returns after `malloc`/`new`/`open`/`socketpair` without freeing or closing the acquired resource.
7. **Asymmetric Locking / Data Race / TOCTOU (`CWE-362` / `CWE-667`)**:
   - A shared non-atomic member variable (`foo_`, counter, container, or pointer) is mutated under a `std::mutex` (`std::lock_guard`/`std::unique_lock`) in sibling methods (e.g., `Remove*`/`Release*`/`Destroy*`), while another concurrent method (e.g., `Add*`/`Update*`/`Get*`) mutates or reads it **without holding the mutex** (verify callers do not always hold the same mutex and the member is not `std::atomic`).
   - Pinpoint the exact unlocked mutation line as `trigger_line`.
8. **Async Raw `this` Capture UAF (`CWE-416`) & Parcel Unchecked Index/Size (`CWE-129`/`CWE-787`/`CWE-190`)**:
   - Capturing raw `[this]` in `PostTask`/`std::thread`/callback lambdas without holding `shared_from_this()`/`wptr` when object destruction can race with callback execution.
   - Using `MessageParcel::ReadInt32/ReadUint32` or `Unmarshalling` length values directly in `vector::resize`/`malloc`/`memcpy`/`array[idx]` without upper/lower bound checks (including inline implementations in `.h` headers).
9. **Unchecked `nlohmann::json` Type Access (`CWE-755` / `CWE-617`) & Untrusted Integer-as-FD (`CWE-284` / `CWE-20`)**:
   - Under OpenHarmony `-fno-exceptions`, calling `json.at("k")` or `json.get<std::string>()` after only `contains("k")` without `is_string()` / `is_number()` triggers `std::abort()` and crashes critical SA processes (`foundation`, etc.).
   - Passing an attacker-controlled JSON or Parcel integer directly into `lseek`/`read`/`pread`/`fstat` instead of validating a real IPC `ReadFileDescriptor()` exposes process-local descriptors.


