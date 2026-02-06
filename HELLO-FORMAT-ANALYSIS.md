# Agent HELLO Message Format Analysis

## 1. Tag and Type

The HELLO message uses the tag **`'H'`**, not `'M'`.

**Source:** `src/Simplex/Messaging/Agent/Protocol.hs:933`

```haskell
instance Encoding AMsgType where
  smpEncode = \case
    HELLO_ -> "H"
    A_MSG_ -> "M"    -- A_MSG uses 'M', not HELLO
    ...
```

There are three related type constructors:

| Type            | Constructor  | Location       |
|-----------------|-------------|----------------|
| `AMessage`      | `HELLO`     | Protocol.hs:963 |
| `AMsgType`      | `HELLO_`    | Protocol.hs:920 |
| `AgentMessageType` | `AM_HELLO_` | Protocol.hs:855 |

All serialize to `"H"`.

## 2. Body/Content

**HELLO has NO body.** It is a nullary constructor with zero associated data.

```haskell
data AMessage
  = HELLO                          -- no payload
  | A_MSG MsgBody                  -- has payload
  | A_RCVD (NonEmpty AMessageReceipt)  -- has payload
  ...
```

When serialized, HELLO encodes as just the tag byte `'H'` (via `smpEncode HELLO_`).

The purpose is documented as: *"the first message in the queue to validate it is secured"* (Protocol.hs:962).

## 3. When HELLO is Sent

HELLO is sent in the **v2 duplexHandshake** flow. There are two sending points:

### 3a. First HELLO — Sent by the Accepting Party After Securing the Queue

**Trigger:** `ICDuplexSecure` internal command (Agent.hs:1549-1551)

```haskell
ICDuplexSecure _rId senderKey -> ... do
  secure rq senderKey          -- first: secure the receive queue with sender's key
  void $ enqueueMessage c cData sq SMP.MsgFlags {notification = True} HELLO
```

**Flow leading here:**
1. Accepting party receives SMP CONF message → `smpConfirmation` fires → notifies user with `CONF`
2. User calls `allowConnection` → `acceptConfirmation` + enqueues `ICAllowSecure`
3. `ICAllowSecure` processes → if sender included a `senderKey`, enqueues `ICDuplexSecure`
4. `ICDuplexSecure` executes → **secures the queue, then sends HELLO**

So: HELLO is sent **after** the accepting party processes the peer's confirmation and secures the receive queue.

### 3b. Reply HELLO — Sent by the Initiating Party After Receiving HELLO

**Trigger:** `helloMsg` handler (Agent.hs:2975-2995)

```haskell
helloMsg srvMsgId MsgMeta {pqEncryption} conn' = do
  case status of
    Active -> prohibited "hello: active"
    _ -> case conn' of
      DuplexConnection _ _ (sq@SndQueue {status = sndStatus} :| _)
        | sndStatus == Active -> do        -- already sent our HELLO → this is the reply
            notify $ CON pqEncryption      -- CONNECTION ESTABLISHED
        | otherwise -> enqueueDuplexHello sq  -- haven't sent yet → send reply HELLO
```

When the initiating party receives the first HELLO and its `sndStatus /= Active`, it sends a reply HELLO via `enqueueDuplexHello`.

When the accepting party receives the reply HELLO and its `sndStatus == Active` (because it already sent its own HELLO), it fires `CON` — the connection is established.

### Sequence Diagram (v2 duplexHandshake)

```
Initiating Party                    Accepting Party
      |                                   |
      |--- CONF (with reply queues) ----->|
      |                                   | user: allowConnection
      |                                   | ICAllowSecure → ICDuplexSecure
      |                                   | secure(queue, senderKey)
      |<---------- HELLO (first) ---------|  (Agent.hs:1551)
      |                                   |
      | helloMsg: sndStatus!=Active       |
      | enqueueDuplexHello                |
      |---------- HELLO (reply) --------->|
      |                                   | helloMsg: sndStatus==Active
      |                                   | notify CON  ← connection established
```

### Key Comment from Source (Agent.hs:1866-1869)

> If initiating party were to send CON to the user without waiting for reply HELLO
> (to reduce handshake time), it would lead to the non-deterministic internal ID of
> the first sent message, and to some other race conditions, because it can be sent
> before HELLO is received.

## 4. Encryption

**Yes, HELLO is encrypted with the Double Ratchet** (EncRatchetMessage).

### Encryption Pipeline

The full encryption path for HELLO (same as all `AMessage` types):

```
HELLO
  → smpEncode (AgentMessage (APrivHeader sndMsgId prevMsgHash) HELLO)
    = 'M' <sndMsgId> <prevMsgHash> 'H'
  → agentRatchetEncryptHeader (derives key from current ratchet state)
  → CR.rcEncryptMsg encryptKey paddedLen agentMsgStr
    = EncRatchetMessage { emHeader, emBody, emAuthTag }
  → smpEncode (AgentMsgEnvelope { agentVersion, encAgentMessage })
    = <agentVersion> 'M' <encAgentMessage>
```

**Source:** Agent.hs:1713-1720 and Agent.hs:1786-1794

### Wire Format (Layered)

```
Outer Layer (plaintext):
  <agentVersion:Word16> 'M' <encAgentMessage:ByteString>
                         ^^^
                     AgentMsgEnvelope tag (NOT AMessage tag)

encAgentMessage (EncRatchetMessage, encrypted):
  <encHeader> <authTag:16bytes> <encBody>

After decryption (AgentMessage):
  'M' <sndMsgId:Word32> <prevMsgHash:32bytes> 'H'
  ^^^                                          ^^^
  AgentMessage tag                       AMessage HELLO tag
```

**Important distinction:** The `'M'` in the outer envelope is the `AgentMsgEnvelope` discriminator (meaning "this is an encrypted agent message"), not the `AMessage` type. The actual `AMessage` HELLO tag `'H'` is inside the encrypted body.

### Ratchet State

HELLO is encrypted with whatever ratchet state exists at send time:

- **Accepting party's first HELLO:** The ratchet was initialized during `smpConfirmation` processing (Agent.hs:2920, `initRcvRatchet`) and stored. By the time HELLO is sent, the ratchet has a sending chain key (`rcCKs`) derived from the X3DH key agreement.

- **Initiating party's reply HELLO:** The ratchet was initialized when the initiating party created the connection (`initSndRatchet` during `joinConnection`). The ratchet performs a symmetric-key ratchet step on the sending chain to derive the message key.

The encryption uses:
- **AEAD** (authenticated encryption with associated data)
- **Header encryption** with `rcHKs` (header key for sending)
- **Message encryption** with a derived message key from `rcCKs` (chain key for sending)
- Each message advances the sending chain via `chainKdf`

**Source:** `src/Simplex/Messaging/Crypto/Ratchet.hs:902-975`

## Summary

| Property | Value |
|----------|-------|
| **AMessage tag** | `'H'` |
| **Body** | Empty (no payload) |
| **Purpose** | Validate queue is secured |
| **First sent by** | Accepting party, after `ICDuplexSecure` (post-confirmation + queue secured) |
| **Reply sent by** | Initiating party, upon receiving first HELLO |
| **CON fired by** | Accepting party, upon receiving reply HELLO |
| **Encrypted** | Yes, Double Ratchet (EncRatchetMessage) |
| **Outer envelope tag** | `'M'` (AgentMsgEnvelope) |
| **Ratchet operation** | Symmetric ratchet step on sending chain |
