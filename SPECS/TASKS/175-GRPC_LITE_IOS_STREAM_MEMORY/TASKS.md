# TASKS — 175 GRPC_LITE_IOS_STREAM_MEMORY

- [x] Проверить upstream x/net/http2 per-stream scratch allocation и peer SETTINGS.
- [x] Добавить iOS-only aggregate limiter с capacity 16.
- [x] Добавить отменяемое ожидание слота.
- [x] Добавить exactly-once release на Close и terminal I/O.
- [x] Добавить тесты policy, admission/release, cancellation, EOF и concurrent Close.
- [x] Добавить отдельный lx-ci job для gofmt, vet и race suite.
- [x] Подтвердить полный lx CI и native build (run 49756641386: PASS).
- [ ] Сверить branch/commit и включить core в iOS build.
- [ ] Измерить peak/return RSS на реальном iPhone при 16/17/32/54 потоках.
- [ ] Проверить throughput/latency и получить owner acceptance лимита.
- [x] Обновить SPEC статус и implementation report; статус I до полевого подтверждения.
