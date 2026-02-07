# KEM Response Handling Analysis (Auftrag 33a)

Analysis of what happens when a peer sends `RKParamsProposed` and we respond with `KEM Nothing`.

**Source file:** `src/Simplex/Messaging/Crypto/Ratchet.hs`

---

## Q1: Peer sends KEM Proposed, we reply KEM Nothing — does the ratchet accept or abort?

**The ratchet accepts it. No abort. Graceful degradation to pure DH.**

The key function is `pqRatchetStep` (line 1072). When we receive a message with KEM parameters in the header, the KEM processing branch is double-gated:

```haskell
Just (ARKP _ ps)
  | pqEnc && current rv >= pqRatchetE2EEncryptVersion -> do
      -- full KEM processing: decapsulate, encapsulate, generate new keypair
  | otherwise -> do
      (ss, _) <- sharedSecret
      pure (ss, Nothing, Nothing)   -- no KEM secrets, no KEM state
```

If our local `rcEnableKEM = PQEncOff` (i.e., `pqEnc = False`), we fall into the `otherwise` branch (line 1092-1095). In that branch:

1. `sharedSecret` is called. For `RKParamsProposed k`, this returns `(Nothing, k)` — **no shared secret**, just reads the public key.
2. The result is `(kemSS=Nothing, kemSS'=Nothing, rcKEM'=Nothing)`.

Then in `ratchetStep` (line 1049-1051):
```haskell
let (rcRK', rcCKr', rcNHKr') = rootKdf rcRK msgDHRs rcDHRs kemSS    -- Nothing
    (rcRK'', rcCKs', rcNHKs') = rootKdf rcRK' msgDHRs rcDHRs' kemSS' -- Nothing
```

Both `rootKdf` calls receive `Nothing` — only DH is used, no KEM material enters the key derivation.

On the **sending side** (`rcEncryptHeader`): when `rcKEM = Nothing`, the header's `msgKEM` field is `Nothing` (because `msgKEM = msgKEMParams <$> rcKEM`). So our response contains no KEM.

**Conclusion:** The ratchet does not abort. The peer's KEM Proposed is ignored, and the ratchet continues as pure DH.

---

## Q2: Is there a PQSupportOff mode that ignores KEM?

**Yes, and there are two levels:**

### Level 1: `PQSupportOff` (connection-level, `rcSupportKEM`)

Controls header padding size and signals to the peer that PQ is not supported.

- `paddedHeaderLen` returns 88 bytes (vs. 2310 when PQ enabled) — lines 716-719
- At connection setup, `replyKEM_` (line 839-844) returns `Nothing` when `PQSupportOff`:
  ```haskell
  replyKEM_ v kem_ = \case
    PQSupportOn | v >= pqRatchetE2EEncryptVersion -> Just $ ...
    _ -> Nothing   -- PQSupportOff → no KEM in initial reply
  ```

### Level 2: `PQEncOff` (per-message, `rcEnableKEM`)

The operative control during ratchet operation:

- `pqRatchetStep` ignores received KEM parameters (falls into `otherwise` branch)
- `rcEncryptHeader` clears KEM accepted state when `pqEnc_ == Just PQEncOff` (line 951):
  ```haskell
  rcKEM = if pqEnc_ == Just PQEncOff
          then (\rck -> rck {rcKEMs = Nothing}) <$> rcKEM
          else rcKEM
  ```
  This causes the next message to send only `RKParamsProposed` (no ciphertext), effectively downgrading.

**Conclusion:** `PQSupportOff` blocks KEM entirely at the connection level. `PQEncOff` blocks KEM per-message in an active ratchet. Both prevent KEM material from entering key derivation.

---

## Q3: Is kemSecret in rootKdf only used when KEM is actually accepted? Or is it mandatory from v3?

**kemSecret is NOT mandatory from v3. It is always optional.**

The `rootKdf` signature (line 1159):
```haskell
rootKdf :: ... -> Maybe KEMSharedKey -> (RatchetKey, RatchetKey, Key)
```

The fourth parameter is `Maybe KEMSharedKey`. The implementation:
```haskell
ss = case kemSecret_ of
  Just (KEMSharedKey s) -> dhOut <> BA.convert s   -- DH + KEM (64 bytes)
  Nothing -> dhOut                                  -- DH only (32 bytes)
```

Whether a kemSecret is present is decided in `pqRatchetStep`, depending on three conditions:
1. `pqEnc = True` (local PQ encryption enabled)
2. `current rv >= pqRatchetE2EEncryptVersion` (version >= 3)
3. The peer actually included KEM parameters AND sent `RKParamsAccepted` (with ciphertext)

A `kemSS` (received secret) exists **only** when:
- `RKParamsAccepted` is received (ciphertext + key)
- AND we have a local KEM key pair (`rcKEM`) to decapsulate

A `kemSS'` (new sending secret) exists **only** when:
- We enter the full KEM branch (line 1083-1091)
- Which requires `pqEnc && v >= 3` AND KEM parameters in the header

**Conclusion:** kemSecret only flows into rootKdf when both sides actively participate in KEM. Version 3 enables the possibility, but does not enforce it.

---

## Q4: Does KEM secret flow into Root KDF? Without it, would rootKdf produce different keys?

**Yes, KEM secret is concatenated into the HKDF input material. Without it, different keys are derived.**

The mechanism (lines 1161-1165):
```haskell
dhOut = dhBytes' (dh' k pk)           -- 32-byte DH result
ss = case kemSecret_ of
  Just (KEMSharedKey s) -> dhOut <> BA.convert s   -- 64-byte input
  Nothing -> dhOut                                  -- 32-byte input
(rk', ck, nhk) = hkdf3 rk ss "SimpleXRootRatchet"
```

The HKDF receives different-length input keying material, so the output keys are definitively different.

### Can the two sides get out of sync?

**No, not through normal operation.** The protocol ensures symmetry:

1. **Symmetry by protocol flow:** When Alice computes `kemSS` on receive (by decapsulating a ciphertext), Bob used that same `kemSS` on send (by encapsulating). Both sides feed the identical KEM secret into the same `rootKdf` round.

2. **Deterministic decision:** `kemSS` is `Just` if and only if `RKParamsAccepted` is received AND local KEM keys exist. If Bob sends a ciphertext, Alice must have the keys (otherwise `throwE CERatchetKEMState` at line 1100).

3. **No KEM = no KEM on both sides:** If we respond with `PQEncOff`, we send no KEM. The peer sees `msgKEM = Nothing`, enters the `Nothing` branch of `pqRatchetStep` (line 1076), and their next `rootKdf` also receives `Nothing`.

### The one failure mode

If Bob sends `RKParamsAccepted` (with ciphertext) but Alice has lost her `rcKEM` state, decapsulation fails:
```haskell
RKParamsAccepted ct k -> case rcKEM of
  Nothing -> throwE CERatchetKEMState   -- hard error!
```
This is a **state corruption** problem, not a protocol design flaw.

**Conclusion:** Without KEM secret, `rootKdf` produces different keys. But both sides are always synchronized as long as the ratchet state is consistent. A unilateral omission of KEM secret is impossible in normal protocol flow — either both sides use it, or neither does.

---

## Summary

| Scenario | Ratchet behavior |
|---|---|
| Peer sends KEM Proposed, we have PQEncOff | Proposed is ignored, ratchet continues as pure DH |
| Peer sends KEM Proposed, we have PQSupportOff | KEM is never processed, ratchet is DH-only |
| Peer sends KEM Accepted, we have matching keys | KEM secret enters rootKdf, hybrid DH+KEM |
| Peer sends KEM Accepted, we lost rcKEM state | `CERatchetKEMState` error — hard failure |
| Both sides PQEncOn, v >= 3 | Full post-quantum hybrid ratchet |
| One side downgrades PQEnc mid-conversation | Next ratchet step drops KEM, both sides converge to DH-only |

The design is **permissive on downgrade, strict on mismatch**: you can always fall back to DH, but if a KEM ciphertext arrives without the corresponding local key, it aborts.
