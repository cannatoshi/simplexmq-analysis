# SMP ACK Protocol Analysis

**Auftrag 45c** — Analysis of the ACK command in the SimpleX Messaging Protocol (SMP).

## 1. Wire Format — What Exactly Is Sent?

### Command definition (`Protocol.hs:555`)

```haskell
ACK :: MsgId -> Command Recipient
```

### Encoding (`Protocol.hs:1692`)

```haskell
ACK msgId -> e (ACK_, ' ', msgId)
```

On the wire the bytes are:

```
ACK <SP> <MsgId>
```

- `ACK` — 3-byte ASCII tag (the `ACK_` command tag encodes to `"ACK"`, see `Protocol.hs:973`)
- `<SP>` — single space (0x20)
- `<MsgId>` — the server-assigned message ID (binary, SMP-encoded)

The MsgId references the specific message being acknowledged. An empty MsgId (`B.null msgId`) is also accepted by the server as a wildcard "acknowledge whatever was last delivered" (see `Server.hs:1806`).

### Decoding (`Protocol.hs:1787`)

```haskell
ACK_ -> ACK <$> _smpP
```

The parser reads the tag `"ACK"` then parses the MsgId with `_smpP`.

### Full transmission frame

Like all SMP commands, ACK is wrapped in a signed transmission:

```
<CorrId> <SP> <QueueId> <SP> ACK <SP> <MsgId>
```

The entire frame is signed with the recipient's private authentication key before being sent over TLS.

## 2. When Must ACK Be Sent?

**After every MSG delivery.** The server operates a strict one-message-at-a-time delivery model per queue subscription.

The flow is:

1. Server delivers MSG to the subscribed recipient
2. Server records the delivery in `delivered :: TVar (Maybe (MsgId, RoundedSystemTime))` (`STM.hs:422`)
3. Server **will not deliver the next message** until ACK clears this TVar
4. Recipient processes the message and sends ACK
5. Server receives ACK, clears the delivered state, and immediately delivers the next queued message (if any)

At the agent level (`Agent.hs:1946-1977`), `ackMessage'` does three things in sequence:
1. **ack** — marks as acknowledged locally and sends `ACK msgId` to the SMP server
2. **sendRcpt** (duplex connections only) — optionally sends a delivery receipt back to the sender
3. **del** — deletes the message from local storage

## 3. Is ACK a Recipient Command?

**Yes.** ACK is exclusively a Recipient command.

### Type-level proof (`Protocol.hs:555`)

```haskell
ACK :: MsgId -> Command Recipient
```

The GADT tag `Recipient` statically guarantees ACK can only be constructed as a recipient command.

### Command tag classification (`Protocol.hs:1001`)

```haskell
"ACK" -> Just $ CT SRecipient ACK_
```

Parsing maps `"ACK"` to `CT SRecipient ACK_`, confirming the Recipient party.

### Authentication requirement (`Protocol.hs:1733-1750`)

As a Recipient command, ACK requires:
- A non-empty **entity ID** (the recipient queue ID)
- A valid **authentication signature** (signed with `rcv_private_auth_key`)

If either is missing the server rejects with `CMD NO_AUTH`.

## 4. What Happens When ACK Is Missing?

**The server blocks delivery of the next message.** This is the core flow-control mechanism in SMP.

### Blocking mechanism (`Server.hs:1913-1914`)

When a new message arrives from a sender (via SEND) and the server tries to deliver it:

```haskell
readTVar delivered >>= \case
  Just _ -> pure Nothing   -- BLOCKED: a message was already delivered, do not deliver more
  Nothing -> ...           -- OK: can deliver next message
```

If `delivered` is `Just _` (i.e., a previous MSG is still unacknowledged), the server **refuses to deliver** the new message. The new message stays in the queue.

### ACK clears the block (`Server.hs:1803-1808`)

```haskell
getDelivered Sub {delivered, subThread} = do
  readTVar delivered $>>= \(msgId', ts) ->
    if msgId == msgId' || B.null msgId
      then writeTVar delivered Nothing $> Just (subThread, ts)
      else pure Nothing
```

When ACK is received:
1. The server checks that `msgId` matches the delivered message (or is empty/wildcard)
2. Sets `delivered` to `Nothing` — **unblocking** the next delivery
3. Deletes the acknowledged message from the queue (`tryDelPeekMsg`)
4. Immediately peeks the next message and delivers it in the same response (`Server.hs:1794-1800`)

### Consequences of missing ACK

| Scenario | Result |
|----------|--------|
| ACK never sent | Queue backs up; no further MSG delivered to this subscription |
| ACK sent with wrong MsgId | Server returns `NO_MSG` error; delivered state unchanged |
| ACK sent with empty MsgId | Wildcard — acknowledges whatever is pending (fallback) |
| New SEND arrives while unacked | Message queued on server but not delivered to recipient |

### Subscription pending state (`Server.hs:1918`)

If the send queue (`sndQ`) is full when a delivery is attempted, the subscription enters `SubPending` state. When ACK eventually arrives and clears `delivered`, the pending delivery can proceed.

## 5. Server-Side ACK Response

After processing ACK, the server responds with one of:

- **`MSG <encrypted_next_msg>`** — if there is another message in the queue, it is delivered immediately
- **`OK`** — if the queue is empty after acknowledging

This means ACK doubles as a "deliver next" request — the protocol pipelines acknowledgment and delivery into a single round-trip.

## Summary

```
Sender                    Server                     Recipient
  |                         |                            |
  |--- SEND msg1 --------->|                            |
  |                         |--- MSG msg1 ------------->|
  |                         |  [delivered = Just msg1]   |
  |                         |                            |
  |--- SEND msg2 --------->|                            |
  |                         |  [msg2 queued, NOT        |
  |                         |   delivered — blocked]     |
  |                         |                            |
  |                         |<-- ACK msg1 --------------|
  |                         |  [delivered = Nothing]     |
  |                         |  [delete msg1 from queue]  |
  |                         |  [peek msg2]               |
  |                         |--- MSG msg2 ------------->|
  |                         |  [delivered = Just msg2]   |
  |                         |                            |
  |                         |<-- ACK msg2 --------------|
  |                         |--- OK ------------------->|
```

### Key source locations

| Component | File | Lines |
|-----------|------|-------|
| ACK type definition | `src/Simplex/Messaging/Protocol.hs` | 555 |
| ACK wire encoding | `src/Simplex/Messaging/Protocol.hs` | 1692 |
| ACK wire decoding | `src/Simplex/Messaging/Protocol.hs` | 1787 |
| ACK tag string | `src/Simplex/Messaging/Protocol.hs` | 973, 1001 |
| Auth validation | `src/Simplex/Messaging/Protocol.hs` | 1733–1750 |
| `acknowledgeMsg` (server) | `src/Simplex/Messaging/Server.hs` | 1779–1828 |
| Delivery blocking check | `src/Simplex/Messaging/Server.hs` | 1913–1914 |
| `Sub` / `delivered` TVar | `src/Simplex/Messaging/Server/Env/STM.hs` | 420–423 |
| `ackMessage'` (agent) | `src/Simplex/Messaging/Agent.hs` | 1946–1977 |
| `ackQueueMessage` (agent) | `src/Simplex/Messaging/Agent.hs` | 2064–2080 |
