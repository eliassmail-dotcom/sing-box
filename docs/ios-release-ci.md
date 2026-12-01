# iOS release CI

B84 is a CI-only successor to B83. Production Swift and core are unchanged.

- Pin APPLE_SHA, CORE_SOURCE_SHA, CORE_FRAMEWORK_RUN, SYNC_SHA and LOCAL_GENERATOR_SHA; never select the latest framework by date.
- UI-only or local generator changes: reuse the exact previously validated device/simulator Libbox. A changed core revision/build flags/toolchain requires a separate successful core/Libbox build and new pins. An unavailable artifact is not permission to substitute a framework.
- After B84, use the durable verified-ios-libbox.zip asset of a successful candidate (pin CORE_CACHE_TAG and the exact SHA-256 from its SHA256SUMS). Keep the original CORE_FRAMEWORK_RUN for provenance. Cache SHA, framework SHA256SUMS, source and sync hashes are all verified before use. No need to rebuild the core merely because the temporary artifact expired.
- Resolve dependencies once; build simulator target once; execute graph test in a separate XCTest host and all remaining native tests in a second host on the same booted simulator. Retry infrastructure startup failure only. Require zero failures/skips and exact expected count; update count only when adding/removing actual tests.
- No screenshot rendering/export/upload. All former screenshot fixture functional assertions remain in tests.
- Archive once after functional gates, create portable/unsigned variants, verify hashes and First-Light marker, publish candidate and request private OTA. Do not bypass the gates.
- B84 timing baseline must be measured from the actual successful run; target 15–30 minutes with warm simulator, not a guaranteed SLA.
- For future delivery use this workflow and the checked-in scripts/run_release_ios_tests.py in Apple source. Keep CI changes separate from production core.
