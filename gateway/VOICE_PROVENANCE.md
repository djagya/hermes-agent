# Inbound native-voice provenance

The user row of a native voice message carries `display_metadata.inbound_voice`:

```json
{"inbound_voice":{"schema":1,"platform_message_id":"fixture-message","audio_paths":["/example/cache/voice.ogg"]}}
```

`gateway/voice_source_metadata.py` builds it from the adapter's event, never from the transcript or a
guessed path. `gateway/response_filters.py::display_metadata_for_event` adds it for ordinary turns,
queued follow-ups and failed-turn rows; `/bg` passes it to its own row. `agent/voice_provenance.py`
keeps it through compaction and gateway replay.

- Only `voice` events with a message id and absolute local paths get a binding. Audio documents,
  missing ids, empty media, relative paths and remote URLs do not.
- Several clips stay a list, in arrival order without duplicates. There is no message id per clip: a
  consumer that needs one clip must reject several paths, not take the first.
- It is provenance, not proof that the file still exists or who may read it. Paths are private runtime
  data: never copy real rows into fixtures or logs.
