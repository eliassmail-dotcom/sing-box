# SPEC: 175 — GRPC_LITE_IOS_STREAM_MEMORY

**Фича:** [004-HOTFIXES](../../FEATURES/004-HOTFIXES/FEATURE.md)

| Поле | Значение |
|------|----------|
| Тип | B (bug) — ограничение пикового потребления памяти gRPC-lite HTTP/2-клиента на iOS |
| Статус | I (implemented) — код, тесты, полная LX-сборка и обязательный CI PASS; реальный iPhone memory/throughput acceptance ещё не выполнены |
| Ветка | `lx-sec-001-grpc-lite-memory` |
| Build-tag | нет: поведение меняется только на `GOOS=ios`, прочие платформы сохраняют прежний путь |
| Источник | P0 #4801 / upstream SagerNet/sing-box#4801; владелец дал GO 2026-12-16 |

## 1. Симптом и причина

gRPC-lite создаёт один streaming HTTP/2 request на каждый проксируемый поток. В `golang.org/x/net/http2` `clientStream.writeRequestBody` выделяет scratch buffer по SETTINGS_MAX_FRAME_SIZE, объявленному удалённым peer, с верхним пределом 512 KiB. При 54 активных потоках это до ~27 MiB scratch buffers; буферы могут оставаться в `sync.Pool` после завершения запросов. У клиента нет контроля над настройками произвольного удалённого VLESS-сервера.

`http2.Server.MaxReadFrameSize` управляет настройкой принадлежащего нам сервера и не защищает исходящий клиент от произвольного peer. `http2.Transport.MaxReadFrameSize` клиента ограничивает приём и рекламируется peer, но не ограничивает SETTINGS_MAX_FRAME_SIZE, полученный от него.

## 2. Контракт

- На iOS единый процессный лимит активных gRPC-lite request-streams — 16.
- При достижении лимита новые `DialContext` ждут свободный слот; ожидание отменяется исходным контекстом.
- Слот удерживается на протяжении жизни возвращённого соединения.
- Слот освобождается ровно один раз после `Close` либо терминальной ошибки чтения/записи, закрывающей нижележащий stream.
- Не допускается освобождение слота до фактического закрытия соединения.
- На Windows, macOS, Linux и Android лимит не применяется; их поведение не меняется.
- Серверный frame-size cap может быть отдельной мерой для наших серверов, но не заменяет клиентский лимит.

## 3. Границы

- Не меняет протокол, формат конфигурации, service_name, TLS, keepalive или параметры сервера.
- Не ограничивает обычный HTTP/2 и другие транспорты; только gRPC-lite client.
- Не вводит лимит для не-iOS платформ.
- Не обещает немедленного возврата RSS к исходному значению: runtime и `sync.Pool` могут удерживать освобождённые буферы до GC. Цель — ограничить одновременно удерживаемый объём и измерить поведение на устройстве.

## 4. Реализация и цена мержа

- Новые файлы: `transport/v2raygrpclite/stream_limiter_lx.go`, `stream_limiter_lx_test.go`. `limitedConn` встраивает `*GunConn`, сохраняя дополнительные интерфейсы; release подключён через `GunConn.onClose`.
- Один upstream seam: два коротких блока `// lx:begin sec001` в `transport/v2raygrpclite/client.go` — admission в начале `DialContext` и обёртка возвращаемого соединения. Других upstream-файлов не меняется.
- CI: отдельный `test-grpc-lite` job в `.github/workflows/lx-ci.yml` (gofmt, vet, race).
- Внешние зависимости и submodule gitlinks не меняются.

## 5. Критерии приёмки

1. iOS-only policy: capacity 16; все прочие GOOS получают nil limiter.
2. 17-й stream не проходит до release одного из первых 16.
3. Ожидание слота завершается `context.Canceled` / `context.DeadlineExceeded` без утечки.
4. Release идемпотентен; повторный и конкурентный `Close` не освобождает чужой слот.
5. EOF/ошибка чтения и ошибка записи закрывают соединение и освобождают слот.
6. `go vet ./transport/v2raygrpclite/`, `go test -race -count=1 ./transport/v2raygrpclite/`, lx CI и полная сборка проходят.
7. iOS build использует точный core SHA; на реальном iPhone фиксируются peak memory, возврат памяти после серии запусков, параллельность и throughput. Значение 16 подтверждается или пересматривается по измерениям.
8. Владелец подтверждает приемлемость задержки при 17+ параллельных соединениях до включения в production release.

## 6. Условие снятия

Снять хотфикс, когда upstream `golang.org/x/net/http2` предоставляет проверенный клиентский предел для peer-advertised max outgoing frame size либо исправляет per-stream scratch-buffer retention так, что iOS-процесс больше не нуждается в этом ограничении. Проверять при каждом bump `golang.org/x/net`.
