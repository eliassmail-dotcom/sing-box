# SPEC: 176 — SCHEMA_RAWMESSAGE

**Фича:** [001-BUILD_CI_CD](../../FEATURES/001-BUILD_CI_CD/FEATURE.md)

| Поле | Значение |
|------|----------|
| Тип | B (bug) — schema generator должен описывать json.RawMessage как произвольное JSON-значение |
| Статус | O (open) — исправление внесено, обязательный Windows CI повторно выполняется |
| Ветка | `lx-sec-001-grpc-lite-memory` |
| Build-tag | нет |
| Источник | Обнаружено обязательным Windows gate при реализации P0 SEC-001, 2026-12-16 |

## Симптом

`schema.Generate(option.Options)` завершался ошибкой на `json.RawMessage` в `TrojanInboundOptions.transport.V2RayQUICOptions.finalmask_udp.LXFinalMaskUDPMaskOptions.settings`: тип реализует `json.Unmarshaler`, поэтому общий guard трактовал его как неподдерживаемый custom JSON type. RawMessage по контракту может содержать любой JSON, поэтому отсутствие ограничений в JSON Schema корректно.

## Контракт

- `encoding/json.RawMessage` описывается как unconstrained JSON schema node (пустой schema object, допускающий любой JSON).
- Другие custom types, реализующие `json.Unmarshaler`, по-прежнему требуют явного `Describer` и не получают автоматический обход проверки.
- Существующие ограничения и описание остальных типов не меняются.

## Критерии

1. Существующий `TestSchemaGeneratesWithLXTypes` проходит на Windows и Linux.
2. Поле RawMessage присутствует в схеме без искусственного ограничения типа.
3. Неподдерживаемые custom JSON types продолжают возвращать явную ошибку.
4. `go vet`, затронутые тесты и полный lx CI зелёные.
