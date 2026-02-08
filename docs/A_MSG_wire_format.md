# A_MSG Wire Format — Byte-by-Byte Documentation

This document describes the complete binary wire format of an `A_MSG` (agent text
message) in SimplexMQ, from the outermost SMP envelope down to the message body.

---

## Layer Overview

An A_MSG passes through four nested encoding layers:

```
SMP transport frame
 └─ ClientMsgEnvelope        (SMP-level client message envelope)
     └─ ClientMessage         (SMP-level: PrivHeader + payload)
         └─ AgentMsgEnvelope  (Agent-level outer envelope)
             └─ [encrypted]
                 └─ AgentMessage      (Agent-level inner message)
                     ├─ APrivHeader   (sndMsgId + prevMsgHash)
                     └─ AMessage      (tag 'M' + body)
```

---

## Layer 1: SMP ClientMsgEnvelope

**Source:** `src/Simplex/Messaging/Protocol.hs:1084-1089`

This is the outermost layer that the SMP sender transmits via `SEND`.

```
Offset  Size   Field                 Encoding
──────  ────   ─────                 ────────
0       2      cmHeader.phVersion    Word16 big-endian (SMP client version)
2       1      cmHeader.phE2ePubDhKey  Maybe tag: '0' (Nothing) or '1'+key
2/3     24     cmNonce               CbNonce: 24 raw bytes (no length prefix)
26/27   *      cmEncBody             Tail: all remaining bytes (encrypted)
```

**Encoding instance** (`Encoding ClientMsgEnvelope`):
```haskell
smpEncode (cmHeader, cmNonce, Tail cmEncBody)
```

The `PubHeader` encodes as `(VersionSMPC, Maybe PublicKeyX25519)`:
- `VersionSMPC` → `Word16` → 2 bytes big-endian
- `Maybe PublicKeyX25519` → `'0'` (1 byte) when Nothing, or `'1'` + 32 bytes when Just

The `CbNonce` encodes as 24 raw bytes (no length prefix).

The `cmEncBody` is encrypted with the per-queue DH shared secret (NaCl crypto_box).
After decryption it yields a `ClientMessage`.

---

## Layer 2: SMP ClientMessage

**Source:** `src/Simplex/Messaging/Protocol.hs:1091-1110`

```
Offset  Size   Field          Encoding
──────  ────   ─────          ────────
0       1      PrivHeader     '_' (PHEmpty) for regular messages
                               'K' + auth_key for confirmation
1       *      body           Tail: all remaining bytes
```

**Encoding instance** (`Encoding ClientMessage`):
```haskell
smpEncode (ClientMessage h msg) = smpEncode h <> msg
```

For regular A_MSG messages, the `PrivHeader` is `PHEmpty` → single byte `'_'` (0x5F).
The body is the `AgentMsgEnvelope` encoding.

---

## Layer 3: AgentMsgEnvelope (variant `AgentMsgEnvelope`)

**Source:** `src/Simplex/Messaging/Agent/Protocol.hs:772-821`

This is the agent-level outer envelope. For regular messages, the
`AgentMsgEnvelope` constructor is used (not `AgentConfirmation`).

```
Offset  Size   Field              Encoding
──────  ────   ─────              ────────
0       2      agentVersion       Word16 big-endian (SMP agent protocol version)
2       1      envelope tag       'M' (0x4D) — indicates AgentMsgEnvelope variant
3       *      encAgentMessage    Tail: all remaining bytes (double-ratchet encrypted)
```

**Encoding instance**:
```haskell
AgentMsgEnvelope {agentVersion, encAgentMessage} ->
  smpEncode (agentVersion, 'M', Tail encAgentMessage)
```

The `encAgentMessage` is encrypted using the double-ratchet (CR.rcEncryptMsg).
After decryption and unpadding, it yields the `AgentMessage` encoding.

### Note on agentVersion vs smpVersion

The task description mentions both `agentVersion` (Word16) and `smpVersion` (Word16).
These exist at **different layers**:

- **agentVersion** (VersionSMPA): In `AgentMsgEnvelope` at offset 0 — the SMP *agent*
  protocol version.
- **smpVersion** (VersionSMPC): In `PubHeader` of `ClientMsgEnvelope` at offset 0 —
  the SMP *client* protocol version.

They are NOT adjacent in the same structure. `agentVersion` is only visible after
decrypting the SMP-level encryption.

---

## Layer 4: AgentMessage (variant `AgentMessage`)

**Source:** `src/Simplex/Messaging/Agent/Protocol.hs:826-848`

After double-ratchet decryption, the plaintext is parsed as `AgentMessage`.

```
Offset  Size   Field                       Encoding
──────  ────   ─────                       ────────
0       1      message variant tag         'M' (0x4D) — indicates AgentMessage (with header)
1       8      APrivHeader.sndMsgId        Int64: 8 bytes (2×Word32 big-endian)
9       1      APrivHeader.prevMsgHash len 1-byte length prefix (0x00 for empty, 0x20 for SHA-256)
10      0|32   APrivHeader.prevMsgHash     N bytes of hash data
10|42   1      AMessage type tag           'M' (0x4D) — indicates A_MSG
11|43   *      msgBody                     Tail: all remaining bytes (the message content)
```

### Detailed field-by-field breakdown:

#### 4a. AgentMessage variant tag (1 byte)

```haskell
AgentMessage hdr aMsg -> smpEncode ('M', hdr, aMsg)
```

Byte value: `0x4D` (`'M'`). Encoded as `Char` → `B.singleton` → 1 byte.

This `'M'` indicates the `AgentMessage` variant (as opposed to `'I'` =
`AgentConnInfo`, `'D'` = `AgentConnInfoReply`, `'R'` = `AgentRatchetInfo`).

#### 4b. APrivHeader (9–41 bytes)

**Source:** `src/Simplex/Messaging/Agent/Protocol.hs:906-917`

```haskell
data APrivHeader = APrivHeader
  { sndMsgId :: AgentMsgId,      -- Int64
    prevMsgHash :: MsgHash        -- ByteString
  }

instance Encoding APrivHeader where
  smpEncode APrivHeader {sndMsgId, prevMsgHash} =
    smpEncode (sndMsgId, prevMsgHash)
```

Encodes as tuple `(Int64, ByteString)`:

| Field        | Encoding                                           | Size        |
|--------------|----------------------------------------------------|-------------|
| `sndMsgId`   | Int64: `w32(i >> 32) <> w32(i)` — 2×Word32 BE     | 8 bytes     |
| `prevMsgHash`| ByteString: 1-byte length prefix + data            | 1 + N bytes |

**prevMsgHash on first message:**
The database initializes `last_snd_msg_hash` to `x''` (empty blob). So the first
message has `prevMsgHash = ""` (empty ByteString), encoded as:
- Length byte: `0x00`
- Data: (nothing)
- **Total: 1 byte**

**prevMsgHash on subsequent messages:**
The hash is SHA-256 (32 bytes), so:
- Length byte: `0x20`
- Data: 32 bytes of hash
- **Total: 33 bytes**

#### 4c. AMessage variant A_MSG (1 byte tag + body)

**Source:** `src/Simplex/Messaging/Agent/Protocol.hs:1038-1060`

```haskell
data AMsgType = ... | A_MSG_ | ...

instance Encoding AMsgType where
  smpEncode = \case
    A_MSG_ -> "M"
    ...

instance Encoding AMessage where
  smpEncode = \case
    A_MSG body -> smpEncode (A_MSG_, Tail body)
    ...
```

Encodes as tuple `(AMsgType, Tail)`:

| Field     | Encoding                                    | Size    |
|-----------|---------------------------------------------|---------|
| `A_MSG_`  | ByteString literal `"M"`                    | 1 byte  |
| `body`    | `Tail`: raw bytes, no length prefix, to EOF | N bytes |

The `Tail` type consumes/emits all remaining bytes without any framing.
The message body is an opaque `ByteString` (`MsgBody`). Its content
is application-defined (SimpleX Chat uses JSON).

---

## MsgFlags

**Source:** `src/Simplex/Messaging/Protocol.hs:880-897`

```haskell
data MsgFlags = MsgFlags {notification :: Bool}

instance Encoding MsgFlags where
  smpEncode MsgFlags {notification} = smpEncode notification
```

`MsgFlags` encodes as a single byte:
- `notification = True`  → `'T'` (0x54)
- `notification = False` → `'F'` (0x46)

**Important:** `MsgFlags` is NOT part of the `AgentMessage` / `AMessage` wire format.
It travels separately as a parameter of the SMP `SEND` command:

```haskell
SEND :: MsgFlags -> MsgBody -> Command Sender
```

The SMP server stores `MsgFlags` in the `Message` metadata and delivers it to the
recipient alongside the message body, but it is not embedded inside the encrypted
agent message payload.

---

## Complete Wire Layout Example

### Scenario: First A_MSG, notification=True

Assuming `smpClientVersion=3`, `agentVersion=5`, `sndMsgId=1`, first message
(prevMsgHash empty), body = `"Hello"` (5 bytes, UTF-8).

#### SMP SEND command carries:
```
MsgFlags = 'T' (notification=True)   ← separate SEND parameter
MsgBody  = <ClientMsgEnvelope bytes>  ← the encrypted envelope below
```

#### ClientMsgEnvelope (SMP-level):
```
Offset  Hex            Field
0-1     00 03          PubHeader.phVersion = 3 (Word16 BE)
2       30             PubHeader.phE2ePubDhKey = Nothing ('0')
3-26    xx..xx         CbNonce (24 bytes)
27-*    xx..xx         cmEncBody (encrypted with per-queue DH secret)
```

#### ClientMessage (after SMP decryption):
```
Offset  Hex            Field
0       5F             PrivHeader = PHEmpty ('_')
1-*     xx..xx         AgentMsgEnvelope bytes
```

#### AgentMsgEnvelope:
```
Offset  Hex            Field
0-1     00 05          agentVersion = 5 (Word16 BE)
2       4D             envelope tag = 'M'
3-*     xx..xx         encAgentMessage (double-ratchet encrypted)
```

#### AgentMessage (after double-ratchet decryption + unpadding):
```
Offset  Hex              Field
0       4D               AgentMessage tag = 'M'
1-8     00 00 00 00      sndMsgId = 1 (Int64: 2×Word32 BE)
        00 00 00 01
9       00               prevMsgHash length = 0 (first message → empty)
                          (no hash data follows)
10      4D               AMessage tag = 'M' (A_MSG)
11-15   48 65 6C 6C 6F   msgBody = "Hello" (Tail, raw bytes to end)
```

**Total AgentMessage plaintext: 16 bytes** (for this example).

### Scenario: Subsequent A_MSG (with 32-byte prevMsgHash)

```
Offset  Hex              Field
0       4D               AgentMessage tag = 'M'
1-8     00 00 00 00      sndMsgId = 2 (Int64)
        00 00 00 02
9       20               prevMsgHash length = 32 (0x20)
10-41   xx..xx           prevMsgHash (32 bytes SHA-256)
42      4D               AMessage tag = 'M' (A_MSG)
43-*    xx..xx           msgBody (Tail, raw bytes to end)
```

**Total AgentMessage plaintext: 43 + len(msgBody) bytes.**

---

## Double-Ratchet Padding

Before encryption, the `AgentMessage` plaintext is padded:

**Source:** `src/Simplex/Messaging/Crypto.hs:1059-1064`

```haskell
pad msg paddedLen =
  encodeWord16 (fromIntegral len) <> msg <> B.replicate padLen '#'
```

The padded format:
```
Offset  Size   Field
0       2      original message length (Word16 BE)
2       N      original AgentMessage bytes
2+N     P      padding: '#' (0x23) repeated to fill paddedLen
```

This padded blob is what gets double-ratchet encrypted and placed into
`AgentMsgEnvelope.encAgentMessage`.

---

## Summary of all encoding primitives used

| Haskell Type   | Wire Encoding                              | Size         |
|----------------|--------------------------------------------|--------------|
| `Char`         | Single byte (ASCII)                        | 1 byte       |
| `Bool`         | `'T'` (0x54) or `'F'` (0x46)              | 1 byte       |
| `Word16`       | Big-endian 2 bytes                         | 2 bytes      |
| `Word32`       | Big-endian 4 bytes                         | 4 bytes      |
| `Int64`        | 2×Word32 big-endian                        | 8 bytes      |
| `ByteString`   | 1-byte length prefix + data               | 1+N bytes    |
| `Large`        | 2-byte (Word16) length prefix + data       | 2+N bytes    |
| `Tail`         | Raw bytes to end (no length prefix)        | N bytes      |
| `CbNonce`      | 24 raw bytes                               | 24 bytes     |
| `Maybe a`      | `'0'` if Nothing, `'1'` + encode(a) if Just| 1 or 1+a     |
| `(a, b)`       | `encode(a) <> encode(b)` (concatenation)   | varies       |
| `Version v`    | Word16 big-endian                          | 2 bytes      |
| `SystemTime`   | Int64 (seconds since epoch)                | 8 bytes      |

---

## Source file references

| Component           | File                                              | Lines     |
|---------------------|---------------------------------------------------|-----------|
| `AgentMsgEnvelope`  | `src/Simplex/Messaging/Agent/Protocol.hs`         | 772–821   |
| `AgentMessage`      | `src/Simplex/Messaging/Agent/Protocol.hs`         | 826–848   |
| `APrivHeader`       | `src/Simplex/Messaging/Agent/Protocol.hs`         | 906–917   |
| `AMsgType`          | `src/Simplex/Messaging/Agent/Protocol.hs`         | 919–941   |
| `AMessage`          | `src/Simplex/Messaging/Agent/Protocol.hs`         | 961–980   |
| `AMessage Encoding` | `src/Simplex/Messaging/Agent/Protocol.hs`         | 1038–1060 |
| `encodeAgentMsgStr` | `src/Simplex/Messaging/Agent.hs`                  | 1727–1731 |
| `sendAgentMessage`  | `src/Simplex/Messaging/Agent/Client.hs`           | 1799–1803 |
| `ClientMsgEnvelope` | `src/Simplex/Messaging/Protocol.hs`               | 1067–1089 |
| `ClientMessage`     | `src/Simplex/Messaging/Protocol.hs`               | 1091–1110 |
| `MsgFlags`          | `src/Simplex/Messaging/Protocol.hs`               | 880–897   |
| `Encoding` class    | `src/Simplex/Messaging/Encoding.hs`               | 36–50     |
| `Tail`              | `src/Simplex/Messaging/Encoding.hs`               | 124–130   |
| `CbNonce`           | `src/Simplex/Messaging/Crypto.hs`                 | 1350–1391 |
| `pad`               | `src/Simplex/Messaging/Crypto.hs`                 | 1059–1064 |
| DB schema           | `src/.../Migrations/agent_schema.sql`             | 13–22     |
