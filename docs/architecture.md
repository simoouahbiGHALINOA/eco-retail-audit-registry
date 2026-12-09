# Retail audit registry architecture

## Event records

Each event carries a one-based sequence, caller-supplied Unix timestamp, actor, action, subject ID, details, previous digest, and its own digest. Required identity fields must be non-empty after trimming. Timestamps may be equal, but cannot move backwards.

## Chain encoding

The first entry references the fixed `GENESIS` marker. Later entries reference the preceding entry's lowercase hexadecimal SHA-256 digest. The digest covers a versioned domain separator, big-endian sequence and timestamp, then length-prefixed UTF-8 actor, action, subject, details, and previous-digest fields. Length-prefixing makes field boundaries unambiguous.

`verify` checks sequence continuity, previous links, timestamp ordering, required fields, and recomputed digests. `from_entries` performs this verification before accepting an imported chain. The registry exposes entries as an immutable slice.

## Security boundaries

Hash chaining detects accidental changes and unauthorized edits only when a trusted copy of a chain head or prior record exists. It does not authenticate actors, sign events, prevent deletion of a suffix, or protect process memory. Deployments should enforce write authorization and independently retain/checkpoint trusted chain heads.
