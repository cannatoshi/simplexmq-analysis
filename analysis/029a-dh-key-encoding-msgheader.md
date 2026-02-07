# Auftrag 29a: DH Key Encoding in MsgHeader

## Frage 1: Wie wird msgDHRs (X448 Public Key) im MsgHeader encodiert?

**Antwort: X.509 DER (SubjectPublicKeyInfo) mit 1-Byte Length-Prefix. NICHT raw 56 Bytes.**

### Encoding-Kette im Detail

```
smpEncode (k :: PublicKey X448)
  → smpEncode (encodePubKey k)           -- Crypto.hs:567-568
    → smpEncode (encodeASNObj (publicToX509 k))  -- Crypto.hs:604-605
      → smpEncode (encodeASNObj (PubKeyX448 rawKey))  -- Crypto.hs:1464
        → smpEncode (derBytes :: ByteString)    -- Crypto.hs:1473-1474
          → B.cons (lenEncode (B.length derBytes)) derBytes  -- Encoding.hs:101
```

### Relevante Instanzen

**`Encoding (PublicKey a)`** — `src/Simplex/Messaging/Crypto.hs:567-571`:
```haskell
instance AlgorithmI a => Encoding (PublicKey a) where
  smpEncode = smpEncode . encodePubKey
  smpDecode = decodePubKey
```

**`encodePubKey`** — `src/Simplex/Messaging/Crypto.hs:604-606`:
```haskell
encodePubKey :: CryptoPublicKey k => k -> ByteString
encodePubKey = toPubKey $ encodeASNObj . publicToX509
```

**`publicToX509`** — `src/Simplex/Messaging/Crypto.hs:1459-1464`:
```haskell
publicToX509 :: PublicKey a -> X.PubKey
publicToX509 = \case
  PublicKeyX448 k -> X.PubKeyX448 k
  -- ...
```

**`encodeASNObj`** — `src/Simplex/Messaging/Crypto.hs:1473-1474`:
```haskell
encodeASNObj :: ASN1Object a => a -> ByteString
encodeASNObj k = toStrict . encodeASN1 DER $ toASN1 k []
```

**`Encoding ByteString`** — `src/Simplex/Messaging/Encoding.hs:100-103`:
```haskell
instance Encoding ByteString where
  smpEncode s = B.cons (lenEncode $ B.length s) s  -- 1-Byte Length-Prefix!
```

### X.509 DER Struktur für X448 Public Key (68 Bytes)

```
30 42                         -- SEQUENCE (66 bytes content)
  30 05                       --   SEQUENCE (5 bytes = AlgorithmIdentifier)
    06 03 2B 65 6F            --     OID 1.3.101.111 (X448)
  03 39                       --   BIT STRING (57 bytes)
    00                        --     unused bits = 0
    <56 bytes raw key>        --     the actual X448 public key
```

**Gesamtgröße X.509 DER: 68 Bytes**

### smpEncode Ergebnis für PublicKey X448

```
[0x44] [68 Bytes X.509 DER]
  ^         ^
  |         +-- encodeASNObj . publicToX509
  +-- lenEncode 68 = chr(68) = 0x44
```

**Gesamtgröße: 1 + 68 = 69 Bytes**

Zum Vergleich, PublicKey X25519:
- X.509 DER: 44 Bytes
- smpEncode: 1 + 44 = 45 Bytes

---

## Frage 2: Wie wird msgKEM = Nothing encodiert?

**Antwort: Als ASCII `'0'` = `0x30`, ein einzelnes Byte.**

### Relevante Instanz

**`Encoding (Maybe a)`** — `src/Simplex/Messaging/Encoding.hs:114-122`:
```haskell
instance Encoding a => Encoding (Maybe a) where
  smpEncode = maybe "0" (('1' `B.cons`) . smpEncode)
  smpP =
    smpP >>= \case
      '0' -> pure Nothing
      '1' -> Just <$> smpP
      _ -> fail "invalid Maybe tag"
```

| Wert | Encoding |
|------|----------|
| `Nothing` | `0x30` (ASCII `'0'`) — 1 Byte |
| `Just x` | `0x31` (ASCII `'1'`) ++ `smpEncode x` — 1+ Bytes |

NICHT `0x00`, NICHT `','` (0x2C) — es ist der ASCII-Buchstabe `'0'`.

---

## Frage 3: Exakte Byte-Zusammensetzung des MsgHeader für v3, non-PQ

### Encoder-Auswahl

`src/Simplex/Messaging/Crypto/Ratchet.hs:727-730`:
```haskell
encodeMsgHeader v MsgHeader {msgMaxVersion, msgDHRs, msgKEM, msgPN, msgNs}
  | v >= pqRatchetE2EEncryptVersion = smpEncode (msgMaxVersion, msgDHRs, msgKEM, msgPN, msgNs)
  | otherwise = smpEncode (msgMaxVersion, msgDHRs, msgPN, msgNs)
```

Bei v3 (`pqRatchetE2EEncryptVersion = VersionE2E 3`): **erster Branch** — 5-Tupel mit msgKEM.

### Byte-Layout (X448 Key, msgKEM = Nothing)

```
Offset  Größe  Feld            Encoding                     Werte (Beispiel)
──────  ─────  ──────────────  ───────────────────────────  ─────────────────
0       2      msgMaxVersion   Word16 big-endian            00 03
2       1      DH key length   lenEncode(68) = 0x44         44
3       68     msgDHRs DER     X.509 SubjectPublicKeyInfo   30 42 30 05 06 03
                                                             2B 65 6F 03 39 00
                                                             <56 Bytes raw key>
71      1      msgKEM tag      '0' = Nothing                30
72      4      msgPN           Word32 big-endian            00 00 00 00
76      4      msgNs           Word32 big-endian            00 00 00 00
──────  ─────  ──────────────  ───────────────────────────
Total:  80 Bytes (unpaddiert)
```

### Byte-Layout (X25519 Key, msgKEM = Nothing)

```
Offset  Größe  Feld            Encoding                     Werte (Beispiel)
──────  ─────  ──────────────  ───────────────────────────  ─────────────────
0       2      msgMaxVersion   Word16 big-endian            00 03
2       1      DH key length   lenEncode(44) = 0x2C         2C
3       44     msgDHRs DER     X.509 SubjectPublicKeyInfo   30 2A 30 05 06 03
                                                             2B 65 6E 03 21 00
                                                             <32 Bytes raw key>
47      1      msgKEM tag      '0' = Nothing                30
48      4      msgPN           Word32 big-endian            00 00 00 00
52      4      msgNs           Word32 big-endian            00 00 00 00
──────  ─────  ──────────────  ───────────────────────────
Total:  56 Bytes (unpaddiert)
```

### Padding auf paddedHeaderLen

Der MsgHeader-Plaintext wird auf `paddedHeaderLen` gepaddet (`Ratchet.hs:716-719`):
- v3, non-PQ (PQSupportOff oder msgKEM=Nothing): **88 Bytes**
- v3, PQ (PQSupportOn): **2310 Bytes**

### EncMessageHeader Wrapper (verschlüsselter Header)

Der encodierte MsgHeader wird als `EncMessageHeader` verpackt (`Ratchet.hs:742-762`):

```
Offset  Größe  Feld        Encoding
──────  ─────  ──────────  ────────────────────────────────────────────
0       2      ehVersion   Word16 (current ratchet version, e.g. 0x0003)
2       16     ehIV        raw 16 Bytes (ivSize @AES256)
18      16     ehAuthTag   raw 16 Bytes (authTagSize = 128/8)
34      2      ehBody len  Word16 big-endian (Large prefix, bei v>=3)
36      88     ehBody      AES-256-GCM verschlüsselter + gepaddeter MsgHeader
──────  ─────  ──────────
Total:  124 Bytes (v3, non-PQ EncMessageHeader)
```

Hinweis: Bei v>=3 wird `encodeLarge` verwendet (`Ratchet.hs:758-762`), d.h. `ehBody`
bekommt einen **2-Byte** Length-Prefix (Word16). Bei v<3 ist es ein 1-Byte Length-Prefix.
Daher `headerLenLength = 3` im Test (2 Bytes version + 1 Byte → nein: 2 extra Bytes von
Large + 1 regulär = 3, s. `DoubleRatchetTests.hs:96-98`).

### fullHeaderLen Berechnung (Ratchet.hs:723-724)

```haskell
fullHeaderLen v pq = 2 + 1 + paddedHeaderLen v pq + authTagSize + ivSize @AES256
```

Für v3, non-PQ:
```
= 2 (ehVersion) + 1 (1-byte length, historisch) + 88 (padded header) + 16 (auth tag) + 16 (IV)
= 123
```

Aber: Bei v>=3 gibt es `headerLenLength = 3` statt 1 (2 extra Bytes wegen Large).
Der tatsächliche Gesamtverbrauch im Test:
```
headerLenLength + fullHeaderLen = 3 + 123 = 126
```

Korrektur basierend auf dem Kommentar im Code (`DoubleRatchetTests.hs:97`):
> `3 -- two bytes are added because of two Large used in new encoding`

Das `fullHeaderLen` berechnet den "Basis"-Wert, und `headerLenLength` addiert die
Extra-Bytes, die durch die Large-Encoding bei v>=3 entstehen.

---

## Zusammenfassung der Kernfakten

| Aspekt | Ergebnis |
|--------|----------|
| PublicKey X448 Encoding | X.509 DER (68B) + 1-Byte Length-Prefix = **69 Bytes** |
| PublicKey X25519 Encoding | X.509 DER (44B) + 1-Byte Length-Prefix = **45 Bytes** |
| Raw key in DER? | Nein — volle X.509 SubjectPublicKeyInfo Struktur |
| `Nothing` Encoding | ASCII `'0'` = **0x30** (1 Byte) |
| `Just x` Encoding | ASCII `'1'` = 0x31 + smpEncode x |
| MsgHeader v3 X448 non-PQ | **80 Bytes** unpadded, **88 Bytes** padded |
| MsgHeader v3 X25519 non-PQ | **56 Bytes** unpadded, **88 Bytes** padded |
| v3 vs v2 Unterschied | v3 encodiert msgKEM-Feld (Nothing='0'), v2 lässt es weg |

### Quelldateien

- `src/Simplex/Messaging/Crypto/Ratchet.hs:703-740` — MsgHeader Type + Encoding
- `src/Simplex/Messaging/Crypto.hs:567-571, 604-606` — PublicKey Encoding
- `src/Simplex/Messaging/Crypto.hs:1459-1464, 1473-1474` — X.509 DER Encoding
- `src/Simplex/Messaging/Encoding.hs:100-103` — ByteString 1-Byte Length-Prefix
- `src/Simplex/Messaging/Encoding.hs:114-122` — Maybe Encoding ('0'/'1')
- `src/Simplex/Messaging/Version/Internal.hs:9-14` — Version = Word16
