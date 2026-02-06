# ACK Wire Format Detail — SMP Transport Layer

## 1. Wie wird `srvMsgId` im eingehenden MSG mitgeliefert?

### MSG-Kommando Definition

```haskell
-- src/Simplex/Messaging/Protocol.hs:718-721
data RcvMessage = RcvMessage
  { msgId   :: MsgId,
    msgBody :: EncRcvMsgBody  -- e2e-verschlüsselt
  }
```

### MSG Serialisierung (Server → Client)

```haskell
-- src/Simplex/Messaging/Protocol.hs:1832-1833
MSG RcvMessage {msgId, msgBody = EncRcvMsgBody body} ->
  e (MSG_, ' ', msgId, Tail body)
```

### Position im Byte-Stream

Innerhalb des **Command-Teils** einer SMP-Transmission:

```
"MSG" <SP> <len:1><msgId:24> <encryptedBody...bis Blockende>
```

| Offset (relativ zum Command-Start) | Inhalt |
|---|---|
| 0–2 | `MSG` (3 Bytes ASCII-Tag) |
| 3 | `0x20` (Space) |
| 4 | Längenbyte des `msgId` (Wert: `0x18` = 24) |
| 5–28 | `msgId` — 24 Raw-Bytes |
| 29–Ende | Verschlüsselter Nachrichteninhalt (`EncRcvMsgBody`, `Tail`-kodiert = kein Längenpräfix, geht bis Blockende) |

### MSG-Parsing (Client-Seite)

```haskell
-- src/Simplex/Messaging/Protocol.hs:1855-1859
MSG_ -> do
  msgId <- _smpP          -- Space + length-prefixed ByteString
  MSG . RcvMessage msgId <$> bodyP
  where
    bodyP = EncRcvMsgBody . unTail <$> smpP  -- Rest des Blocks
```

---

## 2. Wie lang ist `srvMsgId`? Raw Bytes vs. Base64?

### Typ-Definition

```haskell
-- src/Simplex/Messaging/Protocol.hs:1448-1449
-- | SMP message server ID.
type MsgId = ByteString
```

### Erzeugung auf dem Server

```haskell
-- src/Simplex/Messaging/Server.hs:1852
msgId <- randomId' msgIdBytes

-- src/Simplex/Messaging/Server.hs:2099-2100
randomId' :: Int -> M s ByteString
randomId' n = atomically . C.randomBytes n =<< asks random
```

### Konfigurierte Länge

```haskell
-- src/Simplex/Messaging/Server/Main.hs:409
msgIdBytes = 24  -- must be at least 24 bytes, it is used as 192-bit nonce for XSalsa20
```

### Antwort

| Eigenschaft | Wert |
|---|---|
| **Rohe Länge** | **24 Bytes Raw-Binärdaten** (kein Base64!) |
| **Wire-Encoding** | 1 Byte Längenpräfix (`0x18`) + 24 Bytes Daten = **25 Bytes total** |
| **Zweck** | Wird auch als 192-Bit-Nonce für XSalsa20 verwendet |
| **Erzeugung** | `C.randomBytes 24` — kryptographisch zufällig |

Die `Encoding ByteString`-Instanz (`src/Simplex/Messaging/Encoding.hs:100-104`) kodiert immer als Längenpräfix + Raw-Bytes:

```haskell
instance Encoding ByteString where
  smpEncode s = B.cons (lenEncode $ B.length s) s   -- 1-Byte length + raw data
  smpP = A.take =<< lenP                            -- read length, take N bytes
```

---

## 3. Braucht ACK eine Signatur? Welcher Key? Welches Format?

### Ja — ACK erfordert zwingend eine Autorisierung.

```haskell
-- src/Simplex/Messaging/Protocol.hs:1732-1735
checkCredentials auth (EntityId entId) cmd = case cmd of
  ...
  -- other client commands must have both signature and queue ID
  _
    | isNothing auth || B.null entId -> Left $ CMD NO_AUTH
    | otherwise -> Right cmd
```

ACK fällt unter den Wildcard-Fall `_` und benötigt **beides**:
- `auth` ≠ `Nothing` (Signatur/Authenticator vorhanden)
- `entId` ≠ `""` (Queue-ID gesetzt)

### Welcher Key?

```haskell
-- src/Simplex/Messaging/Protocol.hs:1414-1417
-- | Recipient's private key used by the recipient to authorize
--   (v6: sign, v7: encrypt hash) SMP commands.
type RcvPrivateAuthKey = C.APrivateAuthKey
```

Es gibt **zwei Autorisierungs-Modi** je nach Protokollversion:

#### Modus A: Signatur (SMP v6)

```haskell
-- src/Simplex/Messaging/Protocol.hs:498
TASignature C.ASignature
```

- **Key:** `RcvPrivateAuthKey` (Ed25519 oder Ed448)
- **Signatur-Größe:** 64 Bytes (Ed25519) oder 114 Bytes (Ed448)
- **Signiert wird:** Die gesamte Transmission (sessionId + corrId + queueId + command)

#### Modus B: CryptoBox-Authenticator (SMP v7+)

```haskell
-- src/Simplex/Messaging/Protocol.hs:499
TAAuthenticator C.CbAuthenticator

-- src/Simplex/Messaging/Crypto.hs:1337-1340
newtype CbAuthenticator = CbAuthenticator ByteString
cbAuthenticatorSize = hashDigestSize SHA512 + authTagSize  -- 64 + 16 = 80 Bytes

-- src/Simplex/Messaging/Crypto.hs:1343-1344
cbAuthenticate :: PublicKeyX25519 -> PrivateKeyX25519 -> CbNonce -> ByteString -> CbAuthenticator
cbAuthenticate k pk nonce msg = CbAuthenticator $ cbEncryptNoPad (dh' k pk) nonce (sha512Hash msg)
```

- **Key:** X25519 DH-Schlüsselpaar (Recipient-Private + Server-Public)
- **Authenticator-Größe:** 80 Bytes (SHA-512 Hash = 64 + AuthTag = 16)
- **Verfahren:** SHA-512-Hash der Transmission wird mit crypto_box (XSalsa20-Poly1305) verschlüsselt

### Erkennung auf dem Server

```haskell
-- src/Simplex/Messaging/Protocol.hs:517-518
| B.length s == C.cbAuthenticatorSize = Right $ Just (TAAuthenticator ...)  -- 80 Bytes → v7
| otherwise = (\sig -> Just (TASignature sig, ...)) <$> C.decodeSignature s  -- sonst → v6
```

---

## 4. Wird ACK im selben SMP Block gesendet wie andere Commands?

### Ja — Batching ist möglich.

```haskell
-- src/Simplex/Messaging/Protocol.hs:2120-2127
batchTransmissions' :: THandleParams v p -> NonEmpty (...) -> [TransportBatch r]
batchTransmissions' THandleParams {batch, blockSize = bSize, ...} ts
  | batch = batchTransmissions_ bSize $ L.map (first $ fmap $ tEncodeForBatch serviceAuth) ts
  | otherwise = map mkBatch1 $ L.toList ts
```

- **Batching aktiv:** Mehrere Transmissions werden in einen Block gepackt, solange sie zusammen in den Block passen (16.384 Bytes)
- **Batching inaktiv:** Jede Transmission geht als einzelner Block raus
- **Batch-Format:** Ein 1-Byte-Zähler am Blockanfang gibt die Anzahl der Transmissions an; jede Transmission ist dann mit `Large`-Encoding (2-Byte-Längenpräfix) versehen

```haskell
-- src/Simplex/Messaging/Protocol.hs:2164-2165
tEncodeForBatch serviceAuth = smpEncode . Large . tEncode serviceAuth

-- src/Simplex/Messaging/Protocol.hs:2168-2169
tEncodeBatch1 serviceAuth t = lenEncode 1 `B.cons` tEncodeForBatch serviceAuth t
```

Ein ACK-Command ist relativ klein (~130 Bytes) und kann problemlos mit anderen Commands im selben Block gesendet werden.

---

## 5. Exaktes Byte-Layout eines ACK-Blocks

### Aufbau einer vollständigen ACK-Transmission

Die Transmission wird durch mehrere Schichten zusammengesetzt:

```haskell
-- src/Simplex/Messaging/Protocol.hs:2160-2161
tEncode serviceAuth (auth, t) = tEncodeAuth serviceAuth auth <> t

-- src/Simplex/Messaging/Protocol.hs:2183-2192
encodeTransmission THandleParams {thVersion = v, sessionId, implySessId} t =
  if implySessId then t' else smpEncode sessionId <> t'
  where
    t' = encodeTransmission_ v t

encodeTransmission_ v (CorrId corrId, queueId, command) =
  smpEncode (corrId, queueId) <> encodeProtocol v command

-- Command-Encoding:
-- src/Simplex/Messaging/Protocol.hs:1692
ACK msgId -> e (ACK_, ' ', msgId)
```

### Konkretes Beispiel (Ed25519-Signatur, SMP v6)

Annahmen:
- Ed25519-Signatur (64 Bytes)
- SessionId = 32 Bytes, `implySessId = false`
- CorrId = 8 Bytes (typisch)
- QueueId = 24 Bytes
- MsgId = 24 Bytes

```
┌─────────────────────────────────────────────────────────────────────┐
│  AUTHENTICATOR (tEncodeAuth)                                        │
├─────┬───────────────────────────────────────────────────────────────┤
│  0  │ 0x40 — Längenbyte der Signatur (64 dezimal)                  │
├─────┼───────────────────────────────────────────────────────────────┤
│ 1   │ 64 Bytes Ed25519-Signatur                                     │
│ –64 │ (Signiert: sessionId ‖ corrId ‖ queueId ‖ command)           │
├─────┼───────────────────────────────────────────────────────────────┤
│     │  SESSION ID (smpEncode sessionId)                             │
├─────┼───────────────────────────────────────────────────────────────┤
│ 65  │ 0x20 — Längenbyte der SessionId (32 dezimal)                  │
├─────┼───────────────────────────────────────────────────────────────┤
│ 66  │ 32 Bytes SessionId                                            │
│ –97 │                                                               │
├─────┼───────────────────────────────────────────────────────────────┤
│     │  CORRELATION ID (smpEncode corrId)                            │
├─────┼───────────────────────────────────────────────────────────────┤
│ 98  │ 0x08 — Längenbyte der CorrId (8 dezimal)                     │
├─────┼───────────────────────────────────────────────────────────────┤
│ 99  │ 8 Bytes CorrId                                                │
│–106 │                                                               │
├─────┼───────────────────────────────────────────────────────────────┤
│     │  ENTITY ID / QUEUE ID (smpEncode queueId)                    │
├─────┼───────────────────────────────────────────────────────────────┤
│ 107 │ 0x18 — Längenbyte der QueueId (24 dezimal)                   │
├─────┼───────────────────────────────────────────────────────────────┤
│ 108 │ 24 Bytes QueueId (Recipient Queue ID)                        │
│–131 │                                                               │
├─────┼───────────────────────────────────────────────────────────────┤
│     │  COMMAND (encodeProtocol → smpEncode)                         │
├─────┼───────────────────────────────────────────────────────────────┤
│ 132 │ 'A' (0x41)                                                    │
├─────┼───────────────────────────────────────────────────────────────┤
│ 133 │ 'C' (0x43)                                                    │
├─────┼───────────────────────────────────────────────────────────────┤
│ 134 │ 'K' (0x4B)                                                    │
├─────┼───────────────────────────────────────────────────────────────┤
│ 135 │ ' ' (0x20) — Space                                           │
├─────┼───────────────────────────────────────────────────────────────┤
│ 136 │ 0x18 — Längenbyte der MsgId (24 dezimal)                     │
├─────┼───────────────────────────────────────────────────────────────┤
│ 137 │ 24 Bytes MsgId (= srvMsgId aus empfangenem MSG)              │
│–160 │                                                               │
├─────┼───────────────────────────────────────────────────────────────┤
│     │  PADDING (Transport Layer)                                    │
├─────┼───────────────────────────────────────────────────────────────┤
│ 161 │ Aufgefüllt bis 16.384 Bytes (SMP Block Size)                 │
│–16383│ Random Padding oder Nullen (via C.pad)                       │
└─────┴───────────────────────────────────────────────────────────────┘
```

**Gesamte Nutzdaten: 161 Bytes** (bei den obigen Annahmen), Rest ist Padding auf 16.384 Bytes.

### Konkretes Beispiel (CryptoBox-Authenticator, SMP v7+)

Mit CbAuthenticator (80 Bytes) und `implySessId = true`:

```
Offset  Inhalt
──────  ──────────────────────────────────────
  0     0x50 — Längenbyte des Authenticators (80 dezimal)
  1–80  80 Bytes CbAuthenticator
         (SHA-512-Hash der Transmission, verschlüsselt mit crypto_box)
 81     0x08 — Längenbyte CorrId
 82–89  8 Bytes CorrId
 90     0x18 — Längenbyte QueueId
 91–114 24 Bytes QueueId
115     'A' (0x41)
116     'C' (0x43)
117     'K' (0x4B)
118     ' ' (0x20)
119     0x18 — Längenbyte MsgId
120–143 24 Bytes MsgId
──────  ──────────────────────────────────────
144–    Padding bis 16.384 Bytes
```

**Gesamte Nutzdaten: 144 Bytes** (v7, mit implySessId).

### Hexdump-Beispiel (schematisch, v7)

```
50                          # auth length = 80
xx xx xx ... (80 bytes)     # CbAuthenticator
08                          # corrId length = 8
cc cc cc cc cc cc cc cc     # CorrId (8 Bytes)
18                          # queueId length = 24
qq qq qq ... (24 bytes)     # QueueId
41 43 4B                    # "ACK"
20                          # Space
18                          # msgId length = 24
mm mm mm ... (24 bytes)     # MsgId (= srvMsgId aus MSG)
00 00 00 ...                # Padding bis 16384 Bytes
```

### Bei Batching

Wenn Batching aktiv ist, wird der Block so strukturiert:

```
Offset  Inhalt
──────  ──────────────────────────────────────
  0     N — Anzahl Transmissions im Batch (1 Byte)
  1–2   Längenpräfix der 1. Transmission (2 Bytes, Big-Endian, "Large"-Encoding)
  3–... Transmission 1 (auth ‖ [sessionId] ‖ corrId ‖ queueId ‖ command)
  ...   Längenpräfix der 2. Transmission (2 Bytes)
  ...   Transmission 2
  ...   ...
  ...   Padding bis 16.384 Bytes
```

---

## Zusammenfassung

| Frage | Antwort |
|---|---|
| **srvMsgId im MSG** | Steht direkt nach `"MSG" + Space` als length-prefixed ByteString (Byte 4–28 des Command-Teils) |
| **srvMsgId Länge** | **24 Bytes Raw-Binär** + 1 Byte Längenpräfix = 25 Bytes Wire-Format. Kein Base64 auf dem Wire. |
| **ACK Signatur** | **Ja, zwingend.** v6: Ed25519-Signatur (64 B) mit `RcvPrivateAuthKey`. v7+: CbAuthenticator (80 B) mit X25519-DH. |
| **Gleicher Block** | **Ja**, bei aktivem Batching. ACK ist ~144–161 Bytes klein und passt problemlos mit anderen Commands in einen 16.384-Byte-Block. |
| **ACK-Payload** | Nur `"ACK" <SP> <len:1><msgId:24>` = 29 Bytes Command-Anteil |

### Quellreferenzen

| Datei | Zeile | Inhalt |
|---|---|---|
| `Protocol.hs` | 555 | `ACK :: MsgId -> Command Recipient` |
| `Protocol.hs` | 1449 | `type MsgId = ByteString` |
| `Protocol.hs` | 1692 | `ACK msgId -> e (ACK_, ' ', msgId)` |
| `Protocol.hs` | 1732–1735 | `checkCredentials`: ACK erfordert Auth + EntityId |
| `Protocol.hs` | 1832–1833 | MSG-Encoding mit `msgId` |
| `Protocol.hs` | 2190–2192 | `encodeTransmission_` — Zusammenbau corrId + queueId + command |
| `Server/Main.hs` | 409 | `msgIdBytes = 24` |
| `Server.hs` | 1852 | `msgId <- randomId' msgIdBytes` |
| `Encoding.hs` | 100–104 | ByteString-Encoding: 1-Byte-Länge + Raw-Daten |
| `Crypto.hs` | 1337–1344 | CbAuthenticator: 80 Bytes, SHA-512 + crypto_box |
| `Transport.hs` | 151–152 | `smpBlockSize = 16384` |
