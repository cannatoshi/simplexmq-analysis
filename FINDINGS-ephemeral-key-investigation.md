# SimpleX Ephemeral Key (e2ePubKey) Investigation

## Overview

This document analyzes the per-queue E2E encryption in SimpleX, specifically the
`e2ePubKey_` field in message headers and the `e2eDhSecret` shared secret.

---

## 1. What does `e2ePubKey_ = Nothing` mean on the Reply Queue?

**It means the X25519 DH shared secret is already established. The sender encrypts
with the pre-computed `e2eDhSecret` without needing to re-send their public key.**

### The two-phase per-queue E2E setup

**Phase 1 — Confirmation (`e2ePubKey_ = Just`):**

The receiver shares its DH public key out-of-band in `SMPQueueAddress.dhPublicKey`
(embedded in the invitation URI or reply queue info).

When the sender creates a `SndQueue` via `newSndQueue` (`Agent.hs:3366-3391`):

```haskell
-- Agent.hs:3371
(e2ePubKey, e2ePrivKey) <- atomically $ C.generateKeyPair g

-- Agent.hs:3381-3382
e2eDhSecret = C.dh' rcvE2ePubDhKey e2ePrivKey,  -- compute shared secret
e2ePubKey = Just e2ePubKey,                      -- store sender's public key
```

The sender immediately computes the DH secret. The first message (confirmation)
includes the sender's public key in the `PubHeader` so the receiver can compute
the same secret.

**Phase 2 — Regular messages (`e2ePubKey_ = Nothing`):**

Once the receiver processes the confirmation, it computes the same secret:

```haskell
-- Agent.hs:2711-2712
(Nothing, Just e2ePubKey) -> do
    let e2eDh = C.dh' e2ePubKey e2ePrivKey
```

...and stores it via `setRcvQueueConfirmedE2E` (`AgentStore.hs:545-556`).

All subsequent messages use the stored `e2eDhSecret` — no key in the header.

### Where does e2eDhSecret come from?

It comes from the X25519 DH exchange between:
- The **receiver's** ephemeral public key (shared out-of-band in `SMPQueueAddress`)
- The **sender's** ephemeral public key (sent in the confirmation message header)

Both sides compute `C.dh'(otherPubKey, myPrivKey)` and arrive at the same secret.

### Data structures

**RcvQueue** (`Store.hs:68-104`):
- `e2ePrivKey :: C.PrivateKeyX25519` — generated at RcvQueue creation, never changes
- `e2eDhSecret :: Maybe C.DhSecretX25519` — `Nothing` until confirmation, then `Just`

**SndQueue** (`Store.hs:168-196`):
- `e2ePubKey :: Maybe C.PublicKeyX25519` — always `Just` (set at creation, never cleared)
- `e2eDhSecret :: C.DhSecretX25519` — computed at creation, always available (not Maybe)

---

## 2. When does the Joiner send `e2ePubKey = Nothing`?

**Only after confirmation is complete. The first message ALWAYS has `Just`.**

### Evidence from sending functions

`sendConfirmation` (`Client.hs:1646-1652`) — pattern-matches on `e2ePubKey@Just {}`:

```haskell
sendConfirmation c nm sq@SndQueue {..., e2ePubKey = e2ePubKey@Just {}} agentConfirmation = do
  ...
  msg <- agentCbEncrypt sq e2ePubKey $ smpEncode clientMsg  -- passes Just key
```

`sendAgentMessage` (`Client.hs:1799-1803`) — explicitly passes `Nothing`:

```haskell
sendAgentMessage c sq@SndQueue {..} msgFlags agentMsg = do
  let clientMsg = SMP.ClientMessage SMP.PHEmpty agentMsg
  msg <- agentCbEncrypt sq Nothing $ smpEncode clientMsg    -- passes Nothing
```

`agentCbEncrypt` (`Client.hs:1925-1933`) puts whatever it receives into the `PubHeader`:

```haskell
agentCbEncrypt SndQueue {e2eDhSecret, smpClientVersion} e2ePubKey msg = do
  cmNonce <- atomically . C.randomCbNonce =<< asks random
  let paddedLen = maybe SMP.e2eEncMessageLength (const SMP.e2eEncConfirmationLength) e2ePubKey
  cmEncBody <- liftEither . first cryptoError $
    C.cbEncrypt e2eDhSecret cmNonce msg paddedLen
  let cmHeader = SMP.PubHeader smpClientVersion e2ePubKey  -- Nothing or Just, as passed
  pure $ smpEncode SMP.ClientMsgEnvelope {cmHeader, cmNonce, cmEncBody}
```

### Protocol rule

- **First message on any queue** → confirmation → `e2ePubKey = Just` (always)
- **All subsequent messages** → `e2ePubKey = Nothing` (always)

### Receiver dispatch table (`Agent.hs:2710-2835`)

| `(e2eDhSecret, e2ePubKey_)` | Meaning |
|---|---|
| `(Nothing, Just key)` | First message: compute DH secret, process confirmation |
| `(Just dh, Nothing)` | Normal message: use stored secret, process payload |
| `(Just dh, Just _)` | Repeated confirmation (ACK failed, server re-delivers) |
| `(Nothing, Nothing)` | Error: "msg: no keys" — should not happen |

---

## 3. `newSndQueue` (`Agent.hs:3366`) — Does it clear `e2ePubKey` after first send?

**No. `SndQueue.e2ePubKey` stays `Just` in the database forever.**

There is no `UPDATE snd_queues SET e2e_pub_key = ...` anywhere in the codebase.

The field is:
- Set to `Just` at creation time (`Agent.hs:3382`)
- Stored to the database as `Just` (`AgentStore.hs:2018`)
- Read back as `Just` (`AgentStore.hs:2215, 2220`)
- Never updated or cleared

### The key insight: SndQueue.e2ePubKey vs header e2ePubKey are decoupled

`SndQueue.e2ePubKey` is a stored record of what was generated, NOT a "current state
to send." The sending functions independently decide what goes in the header:

- `sendConfirmation` reads `e2ePubKey` from SndQueue and forwards it
- `sendAgentMessage` ignores SndQueue's field entirely and hardcodes `Nothing`

The `e2ePubKey` also determines padding length:
- `Just` → `e2eEncConfirmationLength` (larger, for confirmation messages)
- `Nothing` → `e2eEncMessageLength` (normal, for regular messages)

---

## 4. Contact Queue E2E vs Reply Queue E2E

**They use the identical mechanism. The difference is directional, not structural.**

### Shared mechanism

Both queue types use the same per-queue E2E encryption:

1. Whoever creates the `RcvQueue` generates an X25519 key pair
2. The public key is shared to the sender via `SMPQueueAddress.dhPublicKey`
3. The sender computes `e2eDhSecret` at `SndQueue` creation
4. The sender sends their public key in the first message (confirmation)
5. The receiver computes the same `e2eDhSecret` upon receiving it
6. All subsequent messages: encrypted with stored secret, no key in header

### Contact Queue (Joiner → Creator direction)

1. **Creator** creates RcvQueue, shares DH public key in invitation URI
2. **Joiner** creates SndQueue via `newSndQueue`, computes `e2eDhSecret`
3. **Joiner** sends confirmation with `e2ePubKey = Just` via `sendConfirmation`
4. **Creator** receives it, hits `(Nothing, Just e2ePubKey)` case (`Agent.hs:2711`)
5. **Creator** computes `e2eDh = C.dh' e2ePubKey e2ePrivKey`, stores via `setRcvQueueConfirmedE2E`
6. Subsequent messages: `(Just e2eDh, Nothing)` case (`Agent.hs:2722`)

### Reply Queue (Creator → Joiner direction)

1. **Joiner** creates its own RcvQueue, includes DH public key in `smpReplyQueues`
   inside the confirmation message body
2. **Creator** creates SndQueue for the reply queue via `newSndQueue`, computes `e2eDhSecret`
3. **Creator** sends its confirmation with `e2ePubKey = Just`
4. **Joiner** receives it on reply queue, hits `(Nothing, Just e2ePubKey)` case
5. **Joiner** computes `e2eDh`, stores via `setRcvQueueConfirmedE2E`
6. Subsequent messages: `(Just e2eDh, Nothing)` case

### Why `maybe_e2e = ','` appears in both

When you see `maybe_e2e = ','` (empty field, comma delimiter) in wire captures
for both Contact Queue and Reply Queue, it means `e2ePubKey = Nothing`:

```haskell
-- Protocol.hs:1074-1082
data PubHeader = PubHeader
  { phVersion :: VersionSMPC,
    phE2ePubDhKey :: Maybe C.PublicKeyX25519
  }

instance Encoding PubHeader where
  smpEncode (PubHeader v k) = smpEncode (v, k)
```

The `Maybe` encoding serializes `Nothing` as an empty field (just a comma in the
smpEncode tuple format). This is the **normal steady-state** for all messages after
the initial confirmation on each queue direction.

---

## Two Encryption Layers

The per-queue E2E (`e2eDhSecret`, X25519) is a **transport-level** encryption layer.
On top of it, actual message content is additionally encrypted with the **double ratchet**
(X448 X3DH), negotiated separately via `e2eEncryption_` / `RatchetParams` during the
confirmation exchange.

| Layer | Algorithm | Key exchange | Ratcheted? |
|---|---|---|---|
| Per-queue E2E | X25519 DH → NaCl crypto_box | Once per queue | No |
| Double ratchet | X448 X3DH → Signal protocol | Once per connection | Yes |

The per-queue E2E provides confidentiality even if the SMP server is compromised.
The double ratchet provides forward secrecy and break-in recovery on top of that.

---

## Key File References

| Functionality | File | Lines |
|---|---|---|
| RcvQueue data structure | `Agent/Store.hs` | 68-104 |
| SndQueue data structure | `Agent/Store.hs` | 168-196 |
| SndQueue creation with DH | `Agent.hs` | 3366-3391 |
| Receiver dispatch on (e2eDhSecret, e2ePubKey_) | `Agent.hs` | 2710-2835 |
| E2E secret stored on receiver | `Agent/Store/AgentStore.hs` | 545-556 |
| sendConfirmation (with e2ePubKey=Just) | `Agent/Client.hs` | 1646-1652 |
| sendAgentMessage (with e2ePubKey=Nothing) | `Agent/Client.hs` | 1799-1803 |
| agentCbEncrypt (header construction) | `Agent/Client.hs` | 1925-1933 |
| PubHeader definition | `Protocol.hs` | 1074-1082 |
| ClientMsgEnvelope definition | `Protocol.hs` | 1066-1072 |
