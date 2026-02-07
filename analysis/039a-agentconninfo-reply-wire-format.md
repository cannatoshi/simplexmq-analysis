# Auftrag 39a: AgentConnInfoReply Wire Format Analysis

## 1. Exaktes Wire-Format von AgentConnInfoReply

### Source: `src/Simplex/Messaging/Agent/Protocol.hs:826-848`

```haskell
data AgentMessage
  = AgentConnInfo ConnInfo                             -- Tag 'I'
  | AgentConnInfoReply (NonEmpty SMPQueueInfo) ConnInfo -- Tag 'D'
  | AgentRatchetInfo ByteString                        -- Tag 'R'
  | AgentMessage APrivHeader AMessage                  -- Tag 'M'

instance Encoding AgentMessage where
  smpEncode = \case
    AgentConnInfoReply smpQueues cInfo -> smpEncode ('D', smpQueues, Tail cInfo)
```

### Binary Layout after Ratchet Decryption

```
Offset  Size     Field            Description
──────────────────────────────────────────────────────────
0       1        tag              'D' (0x44) = AgentConnInfoReply
1       1        listLen          Count of SMPQueueInfo entries (1-byte, typically 0x01)
2       var      smpQueueInfo[0]  First (usually only) SMPQueueInfo
...     var      smpQueueInfo[N]  Additional entries if listLen > 1
var     rest     connInfo (Tail)  Raw remaining bytes = JSON ConnInfo (your profile etc.)
```

**What's between 'D' and the JSON `{`**: The 1-byte list count + the complete binary-encoded `SMPQueueInfo` structure.

### ABNF (from `protocol/agent-protocol.md:199-202`)

```abnf
agentConnInfoReply = %s"D" smpQueues connInfo
connInfo = *OCTET
```

---

## 2. SMPQueueInfo Encoding: Length-Prefixed Fields (NOT raw)

### Source: `src/Simplex/Messaging/Agent/Protocol.hs:1270-1287`

```haskell
data SMPQueueInfo = SMPQueueInfo
  { clientVersion :: VersionSMPC     -- Word16 big-endian
  , queueAddress  :: SMPQueueAddress
  }

data SMPQueueAddress = SMPQueueAddress
  { smpServer   :: SMPServer         -- ProtocolServer
  , senderId    :: SMP.SenderId      -- EntityId (= ByteString, length-prefixed)
  , dhPublicKey  :: C.PublicKeyX25519 -- X.509 DER-encoded, length-prefixed
  , queueMode   :: Maybe QueueMode   -- optional, version-dependent
  }
```

**Encoding (modern path, `clientVersion > initialSMPClientVersion`):**

```haskell
smpEncode (SMPQueueInfo clientVersion addr) =
    smpEncode (clientVersion, smpServer, senderId, dhPublicKey)
    -- optionally followed by queueMode or sndSecure depending on version
```

This expands via tuple Encoding to concatenation:

```
Field            Encoding
───────────────────────────────────────────────────────────────
clientVersion    2 bytes big-endian (Word16 via Version newtype)
smpServer        see ProtocolServer below
senderId         1-byte length + N bytes (ByteString encoding)
dhPublicKey      1-byte length + DER-encoded X.509 public key
[queueMode]      optional: 'M' or 'C' (version-dependent)
[sndSecure]      optional: 'T' or 'F' (version-dependent)
```

### ProtocolServer (= SMPServer) Encoding

Source: `src/Simplex/Messaging/Protocol.hs:1247-1265`

```haskell
instance Encoding (ProtocolServer p) where
  smpEncode ProtocolServer {host, port, keyHash} =
    smpEncode (host, port, keyHash)
```

Which expands to:

```
Field            Encoding
───────────────────────────────────────────────────────────────
host             NonEmpty TransportHost:
                   1-byte count
                   each host: 1-byte len + UTF-8 hostname string
port             1-byte len + ASCII port string (e.g. "5223")
keyHash          1-byte len + raw key hash bytes
```

### Full SMPQueueInfo Binary Layout

```
Offset  Encoding          Field
──────────────────────────────────────────────
+0      [2 bytes BE]      clientVersion (Word16)
+2      [1 byte]          host count (NonEmpty TransportHost)
+3      [1 byte]          host[0] string length
+4      [N bytes]         host[0] hostname (e.g. "smp1.example.com")
        ...               additional hosts if count > 1
        [1 byte]          port string length
        [N bytes]         port string (e.g. "5223")
        [1 byte]          keyHash length
        [N bytes]         keyHash bytes
        [1 byte]          senderId length
        [N bytes]         senderId bytes (typically 24 bytes)
        [1 byte]          dhPublicKey length
        [N bytes]         dhPublicKey (X.509 DER of X25519, typically 44 bytes)
        [0 or 1 byte]     optional queueMode ('M'/'C') or sndSecure ('T'/'F')
```

**Every sub-field uses 1-byte length prefix** (max 255 bytes). This is core to the `Encoding ByteString` instance:

```haskell
-- src/Simplex/Messaging/Encoding.hs:99-104
instance Encoding ByteString where
  smpEncode s = B.cons (lenEncode $ B.length s) s  -- prepend 1-byte length
  smpP = A.take =<< lenP                           -- read 1-byte length, take N bytes
```

---

## 3. NonEmpty List Encoding: 1-Byte Count (NOT Haskell-specific)

### Source: `src/Simplex/Messaging/Encoding.hs:152-170`

```haskell
-- lists encode/parse as a sequence of items prefixed with list length (as 1 byte)
smpEncodeList :: Encoding a => [a] -> ByteString
smpEncodeList xs = B.cons (lenEncode $ length xs) . B.concat $ map smpEncode xs

instance Encoding a => Encoding (L.NonEmpty a) where
  smpEncode = smpEncodeList . L.toList
  smpP =
    lenP >>= \case
      0 -> fail "empty list"
      n -> L.fromList <$> A.count n smpP
```

**Format:**
```
[1 byte: count N] [item_1] [item_2] ... [item_N]
```

- Count is a single byte (0-255), NOT a varint or Haskell-specific encoding
- Items are concatenated directly, no separators
- For NonEmpty, count is always >= 1
- In practice for `AgentConnInfoReply`, count is typically `0x01` (one reply queue)

---

## 4. Complete Wire-Format Example

Given a typical `AgentConnInfoReply` with 1 reply queue pointing to `smp8.simplex.im:5223`:

```
Byte    Hex    Description
────────────────────────────────────────────────────────────────
[0]     44     'D' tag (AgentConnInfoReply)
[1]     01     NonEmpty list count = 1 (one SMPQueueInfo)
── SMPQueueInfo starts ──
[2-3]   00 0C  clientVersion = 12 (Word16 BE, e.g. smpClientVersion 12)
[4]     01     host count = 1
[5]     12     host[0] length = 18
[6-23]  ...    "smp8.simplex.im" (18 bytes)
[24]    04     port length = 4
[25-28] ...    "5223" (4 bytes ASCII)
[29]    20     keyHash length = 32
[30-61] ...    32 bytes SHA-256 key fingerprint
[62]    18     senderId length = 24
[63-86] ...    24 bytes sender queue ID
[87]    2C     dhPublicKey length = 44
[88-131]...    44 bytes X.509 DER-encoded X25519 public key
[132]   4D     queueMode = 'M' (QMMessaging) -- if version >= shortLinksSMPClientVersion
── SMPQueueInfo ends ──
── ConnInfo (Tail) starts ──
[133]   7B     '{' -- start of JSON ConnInfo
[134+]  ...    rest of JSON profile data
```

### Hex-Dump Interpretation Guide

When you see the ratchet-decrypted payload in a hex dump:

```
44 01 00 0C 01 12 73 6D 70 38 2E 73 69 6D 70 6C
^  ^  ^---^ ^  ^  ^----- hostname bytes --------
|  |  |     |  |
|  |  |     |  host[0] string length
|  |  |     host count
|  |  clientVersion (Word16 BE)
|  list count (NonEmpty)
'D' tag
```

### Key Sizes (typical)

| Field | Typical Size | Notes |
|-------|-------------|-------|
| Tag 'D' | 1 byte | always 0x44 |
| List count | 1 byte | typically 0x01 |
| clientVersion | 2 bytes | Word16 big-endian |
| Server hosts | ~20-30 bytes | 1 count + len-prefixed hostnames |
| Server port | ~5-6 bytes | len + "5223" or similar |
| keyHash | ~33 bytes | len + 32 bytes SHA-256 |
| senderId | ~25 bytes | len + 24 bytes typical |
| dhPublicKey | ~45 bytes | len + 44 bytes X.509 DER X25519 |
| queueMode | 0-1 bytes | version-dependent |
| **Total before JSON** | **~130-140 bytes** | approximate |

---

## 5. Confirmation from Protocol Spec

The ABNF in `protocol/agent-protocol.md` lines 244-258 confirms:

```abnf
smpServer    = hosts port keyHash
hosts        = length 1*host              ; 1-byte count + length-prefixed hosts
host         = shortString
port         = shortString
keyHash      = shortString
senderId     = shortString

shortString  = length *OCTET             ; 1-byte length prefix
length       = 1*1 OCTET                 ; single byte
version      = 2*2 OCTET                 ; Word16 big-endian
```

This matches the Haskell implementation exactly. The protocol is self-describing via length prefixes, not Haskell-specific.

---

## Summary

| Question | Answer |
|----------|--------|
| What comes after 'D'? | 1-byte list count + binary SMPQueueInfo(s) + raw JSON tail |
| Is SMPQueueInfo length-prefixed? | Each **sub-field** is individually 1-byte length-prefixed. The SMPQueueInfo itself is NOT wrapped in an outer length — it's parsed field-by-field. |
| NonEmpty encoding? | 1-byte count (simple, not Haskell-specific), items concatenated |
| Wire format source? | Matches ABNF spec in `protocol/agent-protocol.md` exactly |
