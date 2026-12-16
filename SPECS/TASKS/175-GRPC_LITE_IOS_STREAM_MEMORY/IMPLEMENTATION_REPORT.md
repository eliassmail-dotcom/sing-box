# IMPLEMENTATION REPORT — 175 GRPC_LITE_IOS_STREAM_MEMORY

## Реализовано

- Новый `stream_limiter_lx.go`: общий iOS-only limiter, capacity 16, context-aware acquire и exactly-once release.
- `client.go`: минимальный marked seam для admission до создания HTTP/2 request stream; release привязан к `GunConn.onClose`.
- `limitedConn` встраивает `*GunConn`, сохраняет его optional interfaces и закрывает stream при терминальных Read/Write/WriteBuffer ошибках.
- Race tests: platform policy, blocking admission/release, cancellation, terminal read/write, concurrent Close.
- Отдельный CI job `test-grpc-lite`.

## Проверено

- `gofmt`: PASS.
- `go vet ./transport/v2raygrpclite/`: PASS.
- `go test -race -count=1 ./transport/v2raygrpclite/`: PASS.
- Полный lx CI, включая native build, negative checks, Windows tests, Linux/macOS/Windows vet, gofmt и остальные race suites: PASS — [run 49756641386](https://github.com/eliassmail-dotcom/sing-box/actions/runs/49756641386).
- Отдельный Windows schema gate после RawMessage fix: PASS.

## Остаток

Значение 16 остаётся начальной защитой до полевого измерения. iOS build с точным core SHA, peak/return RSS на реальном iPhone, throughput/latency и owner acceptance ещё не выполнены. До этого статус задачи — I, не D; production/OTA release не разрешён.
