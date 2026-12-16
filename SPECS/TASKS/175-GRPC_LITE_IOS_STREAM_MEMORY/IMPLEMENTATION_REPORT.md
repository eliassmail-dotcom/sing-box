# IMPLEMENTATION REPORT — 175 GRPC_LITE_IOS_STREAM_MEMORY

## Реализовано

- Новый `stream_limiter_lx.go`: общий iOS-only limiter, capacity 16, context-aware acquire, exactly-once release, net.Conn wrapper.
- `client.go`: минимальный marked seam для acquire и оборачивания возвращённого соединения.
- Новый race test suite: platform policy, blocking admission/release, cancellation, terminal read release, concurrent Close.
- Новый CI job `test-grpc-lite (memory limiter, race)`.

## Проверено

- `gofmt`: PASS.
- `go vet ./transport/v2raygrpclite/`: PASS.
- `go test -race -count=1 ./transport/v2raygrpclite/`: PASS (CI run 49751667833, job 153264327761, 1.084s).
- Полный lx CI и native build: выполняются на момент отчёта.
- iOS device measurement: не выполнялось.

## Остаток

Значение 16 — начальная защита. Production acceptance запрещён до полной сборки, iOS memory/throughput measurements и подтверждения владельца.
