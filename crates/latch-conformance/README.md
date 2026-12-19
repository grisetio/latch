# latch-conformance

Conformance checks for the Latch v1 standard: the JSON Schema generator, portable test vectors,
and read-only probes of live implementations. Run `latch-conformance --help` for every mode.

## Design

- Vectors are data. They hold the expected normalized wire forms, signed bytes, error codes, and
  audit anchors, and they need no network or daemon.
- Schema definitions double as exhaustive Rust witnesses. Each declaration checks the field types
  and supplies the Serde codec the tests use.
- The schema validator implements a deliberately closed subset of JSON Schema Draft 2020-12. It
  checks every schema node before it looks at the instance, including unused definitions and
  unselected branches.
- Patterns use a Thompson construction for the regular subset of ECMAScript patterns that the
  schemas use. The active set visits each state at most once per input position.
- Reflection exercises every registered Rust decoder. It expands tagged unions and flattened
  compositions, then removes one field at a time to measure the required keys.
- Probes are read-only. One deadline (`--timeout-secs`) covers the whole selected probe.
