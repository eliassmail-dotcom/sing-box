# PLAN — 175 GRPC_LITE_IOS_STREAM_MEMORY

## Решение

Ограничить агрегатную конкуренцию gRPC-lite на iOS, не менять удалённый peer и не рассчитывать на серверную настройку. Лимит 16 — начальное инженерное значение, не окончательно принятое продуктовое значение до измерения на устройстве.

## Шаги

1. Проверить upstream x/net/http2 v0.62.0: per-stream scratch allocation и влияние peer SETTINGS.
2. Вынести admission limiter и net.Conn wrapper в новый `*_lx.go` файл.
3. В существующем client seam добавить acquire до создания request и вернуть wrapped conn; маркеры ограничивают upstream diff.
4. Проверить cancellation, idempotent release, terminal I/O и concurrent Close.
5. Добавить отдельный CI job с gofmt, vet и race suite для пакета.
6. Выполнить full lx CI и сборку; затем собрать iOS приложение только в общем P0 release gate с точным core SHA.
7. На реальном iPhone измерить пиковую память, поведение после закрытия потоков, throughput и задержку при 16/17/32/54 параллельных соединениях. Пересмотреть лимит по данным.
8. До полевой приёмки оставить статус I/O; не сливать в production и не публиковать OTA.

## Риски

- 16 одновременно активных потоков может увеличить ожидание при массовых параллельных запросах.
- `sync.Pool` и runtime GC могут задерживать снижение RSS после закрытия потоков.
- Лимит действует на процесс, но не на другие независимые процессы.
- Успешные Linux race tests не заменяют iOS memory/throughput measurements.
