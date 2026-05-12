"""Per-service canned responses for the mock SDK layer.

Each module exposes a `RESPONSES` dict whose keys come from
`agentforge.mocks._hashing.hash_messages(...)` (or `hash_prompt`,
`hash_text`) and whose values are real SDK Pydantic objects.

Authors of new fixtures: compute the key with the same hash function
the mock will use at lookup time. The Eval Sub-Agent's recorder will
emit these files automatically once `dump_recorded_to_file()` lands
in slice 7.
"""
