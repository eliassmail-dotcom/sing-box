# IMPLEMENTATION REPORT — 176 SCHEMA_RAWMESSAGE

Исправление добавлено в `schema/generator.go`: `encoding/json.RawMessage` описывается как unconstrained JSON node до общего guard custom Unmarshaler. Другие custom JSON types остаются под прежней строгой проверкой.

Причина найдена в обязательном Windows job run 49751667833: `TestSchemaGeneratesWithLXTypes` падал на RawMessage field `finalmask_udp.settings`. Повторный CI после исправления ещё не завершён.
