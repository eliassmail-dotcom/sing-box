# PLAN — 176 SCHEMA_RAWMESSAGE

1. Добавить узкое распознавание именно `encoding/json.RawMessage` до общего guard custom Unmarshaler.
2. Возвращать пустой JSON Schema node: RawMessage может содержать scalar, array, object, string, number, boolean или null.
3. Не ослаблять проверку для остальных типов с `UnmarshalJSON`.
4. Использовать существующий integration test `TestSchemaGeneratesWithLXTypes`, который проходит весь граф option.Options.
5. Перезапустить полный CI; зафиксировать, что Windows gate теперь проходит.
