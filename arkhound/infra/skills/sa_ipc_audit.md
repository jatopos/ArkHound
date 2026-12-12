# OpenHarmony SA / IPC White-Box Audit Reference Card

Focus exclusively on **externally reachable** trust boundaries (`normal_hap` / `sh` / cross-user / cross-device).

## High-Signal Audit Checklist
1. **Pre-Auth Deserialization (`MessageParcel`)**:
   - Inspect all `ReadInt32` / `ReadUint32` / `ReadRawData` / `ReadBuffer` / `ReadParcelable` / `ReadStringVector` calls executed *before* `VerifyCallingPermission` / `VerifyAccessToken` / `CheckSystemApp`.
   - Check whether untrusted length/count values control `std::vector::resize`, `new[]`, `malloc`, or loop bounds without a sane upper cap (CWE-190 / CWE-787 / CWE-770).
2. **Missing or Asymmetric Permission Verification (Privilege Delta)**:
   - Compare permission checks across sibling handlers in the same `*Stub` class.
   - Verify whether `GetCallingTokenID()` / `GetCallingFullTokenID()` / `GetCallingUid()` is checked *before* acting on caller-supplied `userId`, `bundleName`, `tokenId`, or `want` parameters (CWE-862 / CWE-863 / CWE-639).
   - Beware of checking `VerifyCallingPermission` on a caller-supplied `tokenId` instead of `IPCSkeleton::GetCallingTokenID()`.
3. **Path, File Descriptor & TOCTOU Handling**:
   - Check `ReadString` paths passed to `open` / `unlink` / `rename` / bundle install dirs for traversal (`..`) or symlink following (CWE-22 / CWE-59).
   - Check `ReadFileDescriptor()` ownership and bounds; confirm `close(fd)` does not double-close or leak privileged descriptors.
4. **Exclusions (Avoid False Positives)**:
   - Confirm SELinux `.te` allows an untrusted domain to acquire the SA, or trace a legitimate external caller.
   - Reject self-triggering / internal-only helper paths with no external untrusted data entry.
