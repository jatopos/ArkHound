# OpenHarmony ArkTS / JS Runtime & Web Engine Audit Reference Card (`ENGINE_SUBDIR`)

Focus strictly on concrete C/C++ VM, runtime, and parser vulnerabilities in engines such as
`arkcompiler_ets_runtime/ecmascript/*` and `web_webview`:

## Top High-Signal VM / Engine Defect Classes & Root-Cause CWEs
1. **Missing Exception / Abrupt Completion Check (`CWE-755` / `CWE-476` / `CWE-704`)**:
   - Calling `ToObject`, `ToNumber`, `ToBigInt`, `ToString`, `ToIndex`, `GetProperty`, `SetProperty`, `FastGetProperty`, `Call`, or `Parse*` without `RETURN_EXCEPTION_IF_ABRUPT_COMPLETION(thread)` / `RETURN_VALUE_IF_ABRUPT_COMPLETION(...)`, causing subsequent `Cast()` or dereference on `JSTaggedValue::Exception()` / `nullptr`!
2. **Detached ArrayBuffer / Re-entrancy Use-After-Free & OOB (`CWE-416` / `CWE-787` / `CWE-125`)**:
   - In `TypedArray` / `DataView` / `ArrayBuffer` helpers, invoking user JS callbacks (`ToNumber`, `ToBigInt`, `GetProperty`, comparator in `Sort`, `SpeciesConstructor`, `valueOf`) can detach or resize the underlying `ArrayBuffer` or shrink the `JSArray`. Using cached `dataPtr`, `byteLength`, or `length` afterward without re-checking `IsDetachedBuffer()` causes UAF or OOB read/write!
3. **GC Raw-Pointer Hazard (`CWE-416`)**:
   - Holding a raw pointer (`TaggedObject *`, `EcmaString *`, `uint8_t *data = str->GetDataUtf8()`) across a GC-triggering allocation (`factory->New...`, `ToString`, `GetProperty`) instead of wrapping in `JSHandle<T>` -> moving GC relocates the object and leaves a dangling pointer!
4. **Integer Overflow / Signed-Unsigned Truncation / Shift UB (`CWE-190` / `CWE-191` / `CWE-681` / `CWE-369`)**:
   - `static_cast<int32_t>` / `static_cast<uint32_t>` on `int64_t` / `double` / `size_t` (negative lengths wrapping to huge `size_t`, `INT_MIN` negation, `NaN`/`Infinity` conversions, `offset + count` overflow before `memcpy_s` or bounds checks, divide-by-zero).
5. **Parser Out-of-Bounds & Stack Overflow (`CWE-125` / `CWE-787` / `CWE-674`)**:
   - `json_parser`, `json_stringifier`, `number_helper`, `dtoa_helper`, `utf_helper`, `path_helper`, `regexp`: reading past `end_` pointer (`current_ + k <= end_` missing or off-by-one), writing past fixed stack/heap buffers, or unbounded recursive descent without a depth limit (`CWE-674`).
6. **Type Confusion / Unchecked `Cast` / Null Deref (`CWE-843` / `CWE-476`)**:
   - Calling `Foo::Cast(val.GetTaggedObject())` without verifying `val.IsFoo()` / `val.IsHeapObject()` / `!val.IsHole()` / `!val.IsUndefined()`.

Always pinpoint the **exact single trigger line** on the baseline source tree and verify guards in surrounding callers/headers.
