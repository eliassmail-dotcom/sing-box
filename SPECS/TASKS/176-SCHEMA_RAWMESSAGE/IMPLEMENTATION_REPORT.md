# IMPLEMENTATION REPORT — 176 SCHEMA_RAWMESSAGE

Исправление добавлено в `schema/generator.go`: `encoding/json.RawMessage` описывается как unconstrained JSON node до общего guard custom Unmarshaler. Другие custom JSON types остаются под прежней строгой проверкой.

Причина найдена в обязательном Windows job: `TestSchemaGeneratesWithLXTypes` падал на RawMessage field `finalmask_udp.settings`. После точечной поддержки тест прошёл на Windows; полный lx CI и native build также PASS в run 49756641386.
