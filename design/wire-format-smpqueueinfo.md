# SMPQueueInfo Wire Format Analysis (Auftrag 37a)

Source files analyzed:
- `src/Simplex/Messaging/Encoding.hs` — Encoding typeclass & primitives
- `src/Simplex/Messaging/Agent/Protocol.hs:836-848` — AgentMessage encoding
- `src/Simplex/Messaging/Agent/Protocol.hs:1273-1287` — SMPQueueInfo encoding
- `src/Simplex/Messaging/Agent/Protocol.hs:1393-1394` — queueModeP parser
- `src/Simplex/Messaging/Protocol.hs:277-287` — Version constants
- `src/Simplex/Messaging/Protocol.hs:611-614` — senderCanSecure
- `src/Simplex/Messaging/Version/Internal.hs:9-14` — Version encoding (Word16)
- `src/Simplex/Messaging/Crypto.hs:317,604-605` — PublicKey encoding (X.509 DER)
- `src/Simplex/Messaging/Server/QueueStore/QueueInfo.hs` — QueueMode encoding

---

## Frage 1: AgentConnInfoReply Wire Format

**Source:** `src/Simplex/Messaging/Agent/Protocol.hs:836-848`

```haskell
instance Encoding AgentMessage where
  smpEncode = \case
    AgentConnInfo cInfo -> smpEncode ('I', Tail cInfo)
    AgentConnInfoReply smpQueues cInfo -> smpEncode ('D', smpQueues, Tail cInfo)
    AgentRatchetInfo info -> smpEncode ('R', Tail info)
    AgentMessage hdr aMsg -> smpEncode ('M', hdr, aMsg)
```

**Wire layout:**

```
'D' (1 byte, 0x44)
| NonEmpty SMPQueueInfo (see Frage 2)
| ConnInfo (remaining bytes — Tail, no length prefix)
```

- `'D'` = tag byte (stands for "duplex")
- `smpQueues` = `NonEmpty SMPQueueInfo`, length-prefixed list (see Frage 2)
- `cInfo` = `ConnInfo` (`ByteString`), encoded as `Tail` — consumes **all remaining bytes**, NO length prefix

**Decoder:**
```haskell
'D' -> AgentConnInfoReply <$> smpP <*> (unTail <$> smpP)
```

---

## Frage 2: NonEmpty SMPQueueInfo Length Prefix

**Source:** `src/Simplex/Messaging/Encoding.hs`

```haskell
instance Encoding a => Encoding (L.NonEmpty a) where
  smpEncode = smpEncodeList . L.toList
  smpP = lenP >>= \case
    0 -> fail "empty list"
    n -> L.fromList <$> A.count n smpP

smpEncodeList :: Encoding a => [a] -> ByteString
smpEncodeList xs = B.cons (lenEncode $ length xs) . B.concat $ map smpEncode xs
```

**Answer: 1-byte count prefix.**

```
[count: 1 byte] [SMPQueueInfo_1] [SMPQueueInfo_2] ... [SMPQueueInfo_N]
```

- `lenEncode` encodes the count as a single `Word8` byte (max 255 elements)
- Each element is encoded via `smpEncode` and concatenated without separators
- For a typical reply with 1 queue: `0x01` followed by one `SMPQueueInfo`

---

## Frage 3: SMPQueueInfo Byte Layout

**Source:** `src/Simplex/Messaging/Agent/Protocol.hs:1273-1287`

```haskell
instance Encoding SMPQueueInfo where
  smpEncode (SMPQueueInfo clientVersion SMPQueueAddress {smpServer, senderId, dhPublicKey, queueMode})
    | clientVersion >= shortLinksSMPClientVersion = addrEnc <> maybe "" smpEncode queueMode
    | clientVersion >= sndAuthKeySMPClientVersion && sndSecure = addrEnc <> smpEncode sndSecure
    | clientVersion > initialSMPClientVersion = addrEnc
    | otherwise = smpEncode clientVersion <> legacyEncodeServer smpServer <> smpEncode (senderId, dhPublicKey)
    where
      addrEnc = smpEncode (clientVersion, smpServer, senderId, dhPublicKey)
      sndSecure = senderCanSecure queueMode
```

Version constants (`src/Simplex/Messaging/Protocol.hs:277-287`):
- `initialSMPClientVersion` = Version 1
- `sndAuthKeySMPClientVersion` = Version 3
- `shortLinksSMPClientVersion` = Version 4

### Case A: Modern (clientVersion >= 4, shortLinksSMPClientVersion)

```
[clientVersion: 2 bytes BE]       -- Word16, e.g. 0x00 0x04
[SMPServer]                       -- see Frage 4
[senderId: 1 byte len + N bytes]  -- EntityId as ByteString
[dhPublicKey: 1 byte len + N bytes] -- X.509 DER encoded X25519 (see Frage 5)
[queueMode: optional]             -- Nothing="" (0 bytes), Just QMMessaging='M', Just QMContact='C'
```

Note: for `Maybe QueueMode` in this case it does NOT use the standard `Maybe` encoding (`'0'`/`'1'` prefix). Instead it uses `maybe "" smpEncode queueMode` — if `Nothing`, nothing is appended; if `Just`, the raw QueueMode byte is appended.

### Case B: Version 3 with sndSecure=True

```
[clientVersion: 2 bytes BE]       -- 0x00 0x03
[SMPServer]
[senderId: 1 byte len + N bytes]
[dhPublicKey: 1 byte len + N bytes]
[sndSecure: 1 byte 'T']           -- Bool True = 'T'
```

### Case C: Version 2 (> initialSMPClientVersion, < sndAuthKeySMPClientVersion)

```
[clientVersion: 2 bytes BE]       -- 0x00 0x02
[SMPServer]
[senderId: 1 byte len + N bytes]
[dhPublicKey: 1 byte len + N bytes]
```

### Case D: Version 1 (legacy)

```
[clientVersion: 2 bytes BE]       -- 0x00 0x01
[single host (legacy server)]     -- legacyEncodeServer: only first host
[senderId: 1 byte len + N bytes]
[dhPublicKey: 1 byte len + N bytes]
```

### Decoder (all versions)

```haskell
smpP = do
  clientVersion <- smpP                     -- Word16
  smpServer <- if clientVersion > initialSMPClientVersion
               then smpP                    -- modern ProtocolServer
               else updateSMPServerHosts <$> legacyServerP  -- legacy
  (senderId, dhPublicKey) <- smpP           -- (ByteString, PublicKeyX25519)
  queueMode <- queueModeP                   -- flexible parser
  pure $ SMPQueueInfo clientVersion SMPQueueAddress {..}
```

The `queueModeP` parser (`src/Simplex/Messaging/Agent/Protocol.hs:1393-1394`):
```haskell
queueModeP :: Parser (Maybe QueueMode)
queueModeP = Just <$> smpP <|> optional ((\case True -> QMMessaging; _ -> QMContact) <$> smpP)
```

This tries, in order:
1. Parse a raw QueueMode byte ('M' or 'C') -> `Just QMMessaging` / `Just QMContact`
2. Parse a Bool ('T' or 'F') -> `Just QMMessaging` / `Just QMContact` (compat with Case B)
3. If nothing remains -> `Nothing` (via `optional`)

---

## Frage 4: SMPServer (ProtocolServer) Wire Format

**Source:** `src/Simplex/Messaging/Protocol.hs`

```haskell
instance ProtocolTypeI p => Encoding (ProtocolServer p) where
  smpEncode ProtocolServer {host, port, keyHash} =
    smpEncode (host, port, keyHash)
```

This encodes as a 3-tuple (concatenated, no separators):

```
[host: NonEmpty TransportHost]
  [count: 1 byte]              -- number of hosts
  [host_1: 1 byte len + string]  -- e.g. "smp1.example.com"
  [host_2: 1 byte len + string]  -- e.g. "abc...xyz.onion"
  ...
[port: 1 byte len + string]   -- ServiceName as ByteString, e.g. "5223"
[keyHash: 1 byte len + bytes] -- raw SHA-256 hash bytes (32 bytes typically)
```

Each `TransportHost` is encoded as a string-encoded ByteString:
```haskell
instance Encoding TransportHost where
  smpEncode = smpEncode . strEncode  -- string -> length-prefixed ByteString
```

String representations: `"192.168.1.1"`, `"[::1]"`, `"example.onion"`, `"host.example.com"`

**Legacy server** (`legacyEncodeServer`): encodes only `L.head host` (single host, not as NonEmpty list):
```haskell
legacyEncodeServer ProtocolServer {host, port, keyHash} =
  smpEncode (L.head host, port, keyHash)
```

So legacy = `[host_string: 1b len + str] [port: 1b len + str] [keyHash: 1b len + bytes]`
Modern = `[host_count: 1b] [host_1: 1b len + str] ... [port: 1b len + str] [keyHash: 1b len + bytes]`

---

## Frage 5: dhPublicKey (X25519) Encoding

**Source:** `src/Simplex/Messaging/Crypto.hs:317,604-605`

```haskell
instance AlgorithmI a => Encoding (PublicKey a) where
  smpEncode = smpEncode . encodePubKey

encodePubKey :: CryptoPublicKey k => k -> ByteString
encodePubKey = toPubKey $ encodeASNObj . publicToX509
```

The encoding chain is:
1. `publicToX509` converts `PublicKeyX25519 k` -> `X.PubKeyX25519 k` (x509 library type)
2. `encodeASNObj` serializes to DER/ASN.1 format: `toStrict . encodeASN1 DER $ toASN1 k []`
3. The resulting ByteString is then length-prefixed via `smpEncode @ByteString`

**NOT raw 32 bytes.** The key is wrapped in X.509 SubjectPublicKeyInfo DER structure.

An X25519 public key in X.509 DER is **44 bytes**:
```
30 2a                          -- SEQUENCE (42 bytes)
  30 05                        -- SEQUENCE (5 bytes)
    06 03 2b 65 6e             -- OID 1.3.101.110 (X25519)
  03 21 00                     -- BIT STRING (33 bytes, 0 unused bits)
    [32 bytes raw X25519 key]
```

**Wire format on SMP protocol:**
```
[length: 1 byte = 0x2C (44)]  -- ByteString length prefix
[44 bytes X.509 DER]          -- SubjectPublicKeyInfo
```

Total: **45 bytes** (1 byte length + 44 bytes DER).

---

## Frage 6: QueueMode Encoding

**Source:** `src/Simplex/Messaging/Server/QueueStore/QueueInfo.hs`

```haskell
data QueueMode = QMMessaging | QMContact

instance Encoding QueueMode where
  smpEncode = \case
    QMMessaging -> "M"   -- 1 byte: 0x4D
    QMContact -> "C"     -- 1 byte: 0x43
```

**NOT using `Maybe` encoding.** The `Maybe QueueMode` is handled differently depending on context:

### In SMPQueueInfo (version >= 4):
```haskell
maybe "" smpEncode queueMode
```
- `Nothing` -> empty (0 bytes appended)
- `Just QMMessaging` -> `'M'` (1 byte)
- `Just QMContact` -> `'C'` (1 byte)

### In SMPQueueInfo (version 3, sndSecure):
```haskell
smpEncode sndSecure  -- Bool: 'T' or 'F'
```
- `senderCanSecure (Just QMMessaging)` = `True` -> `'T'` (1 byte)

### Standard `Maybe` encoding (NOT used here, but for reference):
```haskell
instance Encoding a => Encoding (Maybe a) where
  smpEncode = maybe "0" (('1' `B.cons`) . smpEncode)
```
- `Nothing` -> `'0'` (1 byte)
- `Just x` -> `'1'` + smpEncode x

---

## Complete Wire Format Example

For a typical modern `AgentConnInfoReply` with 1 queue (version 4, QMMessaging):

```
Offset  Bytes           Meaning
------  -----           -------
0       44              'D' — AgentConnInfoReply tag
1       01              NonEmpty count = 1

--- SMPQueueInfo #1 ---
2-3     00 04           clientVersion = 4 (Word16 BE)

--- SMPServer ---
4       01              host count = 1
5       XX              host_1 length (e.g. 22 for "smp1.example.com:5223")
6..     ...             host_1 string bytes
+0      XX              port length (e.g. 4 for "5223")
+1..    ...             port string bytes (e.g. "5223")
+0      XX              keyHash length (typically 32)
+1..    ...             keyHash bytes (32 bytes SHA-256)

--- SenderId ---
+0      XX              senderId length (typically 24 bytes base64url -> raw)
+1..    ...             senderId bytes

--- DH Public Key ---
+0      2C              dhPublicKey length = 44 (X.509 DER)
+1..    ...             44 bytes X.509 DER encoded X25519 key

--- QueueMode ---
+0      4D              'M' = QMMessaging

--- ConnInfo (Tail) ---
+0..    ...             remaining bytes = ConnInfo (no length prefix)
```

---

## Key Encoding Primitives Summary

| Type | Wire Format |
|------|-------------|
| `Word16` | 2 bytes big-endian |
| `ByteString` | 1-byte length prefix + data (max 255 bytes) |
| `Large` (ByteString) | 2-byte (Word16) length prefix + data |
| `Tail` (ByteString) | raw bytes, no prefix, consumes all remaining |
| `Bool` | `'T'` or `'F'` (1 byte) |
| `Maybe a` | `'0'` (Nothing) or `'1'` + smpEncode a |
| `NonEmpty a` | 1-byte count + concatenated smpEncode of each element |
| `Char` | 1 byte ASCII |
| `(a, b)` | smpEncode a ++ smpEncode b (no separator) |
| `Version v` | Word16 (2 bytes BE) |
| `PublicKey X25519` | ByteString-encoded X.509 DER (1 + 44 = 45 bytes) |
| `EntityId` / `SenderId` | ByteString (1-byte len + raw bytes) |
| `KeyHash` | ByteString (1-byte len + raw bytes) |
| `QueueMode` | `'M'` or `'C'` (1 byte) |
| `ProtocolServer` | NonEmpty TransportHost + port + keyHash |
| `TransportHost` | ByteString (1-byte len + string-encoded host) |
