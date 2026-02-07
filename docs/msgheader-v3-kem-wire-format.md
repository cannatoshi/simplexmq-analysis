# MsgHeader v3 Wire Format mit KEM (SNTRUP761)

Analyse basierend auf `src/Simplex/Messaging/Crypto/Ratchet.hs` und zugehörigen Modulen.

---

## 1. MsgHeader Datenstruktur

**Datei:** `src/Simplex/Messaging/Crypto/Ratchet.hs:703-711`

```haskell
data MsgHeader a = MsgHeader
  { msgMaxVersion :: VersionE2E,       -- max unterstützte Ratchet-Version
    msgDHRs       :: PublicKey a,       -- DH Ratchet Public Key (X448)
    msgKEM        :: Maybe ARKEMParams, -- Optional: PQ-KEM-Parameter
    msgPN         :: Word32,            -- Previous chain message number
    msgNs         :: Word32             -- Current sending chain message number
  }
```

**Felder:**

| Feld | Typ | Beschreibung |
|------|-----|-------------|
| `msgMaxVersion` | `VersionE2E` (= `Word16`) | Maximal unterstützte E2E-Version des Senders |
| `msgDHRs` | `PublicKey X448` | DH-Ratchet Public Key (X.509 DER-encodiert) |
| `msgKEM` | `Maybe ARKEMParams` | Post-Quantum KEM-Parameter (ab v3) |
| `msgPN` | `Word32` | Nachrichtennummer der vorherigen Sendekette |
| `msgNs` | `Word32` | Aktuelle Nachrichtennummer in der Sendekette |

---

## 2. MsgHeader Encoding (encodeMsgHeader)

**Datei:** `src/Simplex/Messaging/Crypto/Ratchet.hs:727-730`

```haskell
encodeMsgHeader :: AlgorithmI a => VersionE2E -> MsgHeader a -> ByteString
encodeMsgHeader v MsgHeader {msgMaxVersion, msgDHRs, msgKEM, msgPN, msgNs}
  | v >= pqRatchetE2EEncryptVersion = smpEncode (msgMaxVersion, msgDHRs, msgKEM, msgPN, msgNs)
  | otherwise = smpEncode (msgMaxVersion, msgDHRs, msgPN, msgNs)
```

**Wichtig:** Der Parameter `v` ist die **aktuelle** Ratchet-Version (nicht `msgMaxVersion`!). Sie bestimmt das Wire-Format:

- **v >= 3 (pqRatchetE2EEncryptVersion):** 5-Tupel mit KEM-Feld
- **v < 3:** 4-Tupel ohne KEM-Feld

Die Tuple-Encoding ist simple Konkatenation (`B.concat` der einzelnen `smpEncode`-Ergebnisse), ohne Trennzeichen.

---

## 3. Das KEM-Feld im Detail

### 3.1 Der KEM-Algorithmus: SNTRUP761 (nicht Kyber!)

SimpleXMQ verwendet **SNTRUP761**, nicht Kyber1024.

**Definierte Größen** (`cbits/sntrup761.h`):

| Konstante | Wert |
|-----------|------|
| `SNTRUP761_PUBLICKEY_SIZE` | **1158 Bytes** |
| `SNTRUP761_CIPHERTEXT_SIZE` | **1039 Bytes** |
| `SNTRUP761_SECRETKEY_SIZE` | 1763 Bytes |
| `SNTRUP761_SIZE` (Shared Secret) | 32 Bytes |

### 3.2 ARKEMParams Typ-Hierarchie

```haskell
-- Zwei Zustände im KEM-Handshake:
data RatchetKEMState = RKSProposed | RKSAccepted

-- Zustandsabhängige Parameter:
data RKEMParams (s :: RatchetKEMState) where
  RKParamsProposed :: KEMPublicKey -> RKEMParams 'RKSProposed
  RKParamsAccepted :: KEMCiphertext -> KEMPublicKey -> RKEMParams 'RKSAccepted

-- Existenziell quantifizierter Wrapper:
data ARKEMParams = forall s. RatchetKEMStateI s => ARKP (SRatchetKEMState s) (RKEMParams s)
```

### 3.3 ARKEMParams Wire-Encoding

**Datei:** `src/Simplex/Messaging/Crypto/Ratchet.hs:202-214`

```haskell
instance Encoding ARKEMParams where
  smpEncode (ARKP _ ps) = smpEncode ps    -- delegiert an RKEMParams
  smpP =
    smpP >>= \case
      'P' -> ARKP SRKSProposed . RKParamsProposed <$> smpP
      'A' -> ARKP SRKSAccepted .: RKParamsAccepted <$> smpP <*> smpP
      _ -> fail "bad ratchet KEM params"

instance RatchetKEMStateI s => Encoding (RKEMParams s) where
  smpEncode = \case
    RKParamsProposed k    -> smpEncode ('P', k)
    RKParamsAccepted ct k -> smpEncode ('A', ct, k)
```

**Wire-Format von ARKEMParams:**

**Fall "Proposed"** (nur Public Key senden):
```
'P' (0x50)  |  KEMPublicKey
  1 Byte    |  2B Länge (Large) + 1158B Daten = 1160 Bytes
            |
            Gesamt: 1161 Bytes
```

**Fall "Accepted"** (Ciphertext + neuer Public Key):
```
'A' (0x41)  |  KEMCiphertext                  |  KEMPublicKey
  1 Byte    |  2B Länge (Large) + 1039B Daten |  2B Länge (Large) + 1158B Daten
            |  = 1041 Bytes                   |  = 1160 Bytes
            |
            Gesamt: 2202 Bytes
```

### 3.4 KEMPublicKey / KEMCiphertext Encoding

**Datei:** `src/Simplex/Messaging/Crypto/SNTRUP761/Bindings.hs:74-84`

```haskell
instance Encoding KEMPublicKey where
  smpEncode (KEMPublicKey pk) = smpEncode . Large $ BA.convert pk   -- 2-Byte Länge (Word16)
  smpP = KEMPublicKey . BA.convert . unLarge <$> smpP

instance Encoding KEMCiphertext where
  smpEncode (KEMCiphertext c) = smpEncode . Large $ BA.convert c    -- 2-Byte Länge (Word16)
  smpP = KEMCiphertext . BA.convert . unLarge <$> smpP
```

Beide verwenden den `Large`-Wrapper (2-Byte Word16 Längenpräfix), da die Daten >255 Bytes sind.

---

## 4. Maybe-Encoding auf dem Wire

**Datei:** `src/Simplex/Messaging/Encoding.hs:114-122`

```haskell
instance Encoding a => Encoding (Maybe a) where
  smpEncode = maybe "0" (('1' `B.cons`) . smpEncode)
  smpP =
    smpP >>= \case
      '0' -> pure Nothing
      '1' -> Just <$> smpP
      _ -> fail "invalid Maybe tag"
```

| Wire-Byte | ASCII | Bedeutung |
|-----------|-------|-----------|
| `0x30` | `'0'` | `Nothing` — kein KEM |
| `0x31` | `'1'` | `Just` — gefolgt von ARKEMParams-Daten |

---

## 5. Exaktes Byte-Layout des MsgHeader (Plaintext vor AEAD)

### Primitive Encodings

| Typ | Encoding | Größe |
|-----|----------|-------|
| `Word16` (Version) | Big-Endian via `encodeWord16` | 2 Bytes |
| `Word32` (PN, Ns) | Big-Endian via `encodeWord32` | 4 Bytes |
| `ByteString` | 1-Byte Längenpräfix + Daten | 1 + len |
| `Large` | 2-Byte Längenpräfix (Word16 BE) + Daten | 2 + len |
| `PublicKey X448` | 1-Byte Längenpräfix + X.509 DER-encoded Key | variabel (~69B) |
| `IV` | Raw Bytes (kein Längenpräfix!) | 16 Bytes |
| `AuthTag` | Raw Bytes (kein Längenpräfix!) | 16 Bytes |

### 5.1 MsgHeader v2 (ohne KEM)

```
Offset  Größe   Feld
─────────────────────────────────────────────
0       2B      msgMaxVersion (Word16 BE)
2       ~69B    msgDHRs (1B len + X.509 DER X448)
~71     4B      msgPN (Word32 BE)
~75     4B      msgNs (Word32 BE)
─────────────────────────────────────────────
Total:  ~79 Bytes (Quellkommentar sagt ~69, s.u.)
```

> **Hinweis zum Kommentar in Zeile 713-714:** Der Quellkommentar sagt
> `69 = 2 (original size) + 2 + 1+56 (Curve448) + 4 + 4`. Die "1+56" deutet auf
> 57 Bytes für den Schlüssel hin (1B Länge + 56B Raw-Key). Die tatsächliche
> Größe hängt davon ab, ob X.509 DER oder Raw-Bytes verwendet werden.
> Die X.509 DER-Encoding eines X448-Schlüssels ist ~68 Bytes.

**Padded auf:** 88 Bytes (`paddedHeaderLen` für non-PQ)

### 5.2 MsgHeader v3 — KEM Nothing (PQ unterstützt, aber kein KEM aktiv)

```
Offset  Größe   Feld
─────────────────────────────────────────────
0       2B      msgMaxVersion (Word16 BE)
2       ~69B    msgDHRs (1B len + X.509 DER X448)
~71     1B      Maybe-Tag: '0' (0x30) = Nothing
~72     4B      msgPN (Word32 BE)
~76     4B      msgNs (Word32 BE)
─────────────────────────────────────────────
Total:  ~80 Bytes
```

**Padded auf:** 2310 Bytes (weil PQSupportOn + v >= 3)

### 5.3 MsgHeader v3 — KEM Proposed (Public Key wird vorgeschlagen)

```
Offset  Größe    Feld
─────────────────────────────────────────────
0       2B       msgMaxVersion (Word16 BE)
2       ~69B     msgDHRs (1B len + X.509 DER X448)
~71     1B       Maybe-Tag: '1' (0x31) = Just
~72     1B       KEM-State-Tag: 'P' (0x50)
~73     2B       KEMPublicKey Länge (Word16 BE) = 1158
~75     1158B    KEMPublicKey Daten (SNTRUP761)
─────────────────────────────────────────────
~1233   4B       msgPN (Word32 BE)
~1237   4B       msgNs (Word32 BE)
─────────────────────────────────────────────
Total:  ~1241 Bytes
```

### 5.4 MsgHeader v3 — KEM Accepted (Ciphertext + neuer Public Key)

```
Offset  Größe    Feld
─────────────────────────────────────────────
0       2B       msgMaxVersion (Word16 BE)
2       ~69B     msgDHRs (1B len + X.509 DER X448)
~71     1B       Maybe-Tag: '1' (0x31) = Just
~72     1B       KEM-State-Tag: 'A' (0x41)
~73     2B       KEMCiphertext Länge (Word16 BE) = 1039
~75     1039B    KEMCiphertext Daten (SNTRUP761)
─────────────────────────────────────────────
~1114   2B       KEMPublicKey Länge (Word16 BE) = 1158
~1116   1158B    KEMPublicKey Daten (SNTRUP761)
─────────────────────────────────────────────
~2274   4B       msgPN (Word32 BE)
~2278   4B       msgNs (Word32 BE)
─────────────────────────────────────────────
Total:  ~2282 Bytes
```

**Padded auf:** 2310 Bytes (2282 Bytes Daten + 2 Bytes Pad-Overhead + 26 Bytes Padding)

> Quellkommentar Zeile 715: "The exact size is 2288, added reserve"

### 5.5 Padding

Das Padding wird durch die `pad`-Funktion erzeugt (`src/Simplex/Messaging/Crypto.hs`):
- Fügt 2 Bytes Padding-Länge hinzu (als Word16 BE)
- Füllt den Rest mit Zufallsbytes auf die Zielgröße auf

```
canPad msgLen paddedLen = msgLen <= maxMsgLen && padLen >= 0
  where padLen = paddedLen - msgLen - 2
```

---

## 6. EncMessageHeader — Wie ehBody auf dem Wire steht

Der MsgHeader-Plaintext wird AEAD-verschlüsselt und in `EncMessageHeader` verpackt:

**Datei:** `src/Simplex/Messaging/Crypto/Ratchet.hs:742-756`

```haskell
data EncMessageHeader = EncMessageHeader
  { ehVersion :: VersionE2E,  -- aktuelle Ratchet-Version (bestimmt Format)
    ehIV      :: IV,           -- AES-256 IV
    ehAuthTag :: AuthTag,      -- AEAD Auth Tag
    ehBody    :: ByteString    -- verschlüsselter, gepadder MsgHeader
  }
```

**Wire-Encoding von EncMessageHeader:**

```haskell
smpEncode EncMessageHeader {ehVersion, ehIV, ehAuthTag, ehBody} =
    smpEncode (ehVersion, ehIV, ehAuthTag) <> encodeLarge ehVersion ehBody
```

```
┌──────────────┬────────┬──────────┬────────────────────────────┐
│ ehVersion    │ ehIV   │ ehAuthTag│ ehBody                     │
│ 2B (Word16)  │ 16B    │ 16B      │ Längenpräfix + Ciphertext  │
└──────────────┴────────┴──────────┴────────────────────────────┘
```

### ehBody Längen-Encoding (encodeLarge / largeP)

**Datei:** `src/Simplex/Messaging/Crypto/Ratchet.hs:759-770`

**Encoding:**
```haskell
encodeLarge v s
  | v >= pqRatchetE2EEncryptVersion = smpEncode $ Large s   -- 2-Byte Länge (Word16)
  | otherwise = smpEncode s                                  -- 1-Byte Länge
```

**Decoding (smart detection):**
```haskell
largeP = do
  len1 <- peekWord8'
  if len1 < 32 then unLarge <$> smpP else smpP
```

**Trick:** Da der Header nie kürzer als ~69 Bytes ist, wäre das erste Byte einer 1-Byte-Länge immer >= 32 (0x20). Bei 2-Byte Large-Format ist das erste Byte die obere Hälfte der Länge — für Längen bis 8191 ist dieses Byte <= 31 (0x1F). Dadurch kann der Parser automatisch erkennen, ob 1-Byte oder 2-Byte Längenpräfix vorliegt.

### Gesamtes EncMessageHeader auf dem Wire

**v2 (ohne PQ):**
```
2B Version | 16B IV | 16B AuthTag | 1B Länge | 88B Ciphertext
= 123 Bytes
```

**v3 (mit PQ):**
```
2B Version | 16B IV | 16B AuthTag | 2B Länge (Large) | 2310B Ciphertext
= 2346 Bytes
```

**fullHeaderLen** (Zeile 723-724): `2 + 1 + paddedHeaderLen + 16 + 16`
- Beachte: Dieser Wert wird nur in Tests verwendet und rechnet mit 1-Byte Länge.

---

## 7. smpDecode (msgHeaderP) — Dynamisch, nicht feste Offsets

**Datei:** `src/Simplex/Messaging/Crypto/Ratchet.hs:733-740`

```haskell
msgHeaderP :: AlgorithmI a => VersionE2E -> Parser (MsgHeader a)
msgHeaderP v = do
  msgMaxVersion <- smpP                                          -- Word16: 2B
  msgDHRs <- smpP                                               -- PublicKey: variabel
  msgKEM <- if v >= pqRatchetE2EEncryptVersion then smpP         -- Maybe ARKEMParams: variabel
            else pure Nothing
  msgPN <- smpP                                                  -- Word32: 4B
  msgNs <- smpP                                                  -- Word32: 4B
  pure MsgHeader {msgMaxVersion, msgDHRs, msgKEM, msgPN, msgNs}
```

**Antwort auf die Frage:** Das Decoding ist **versionsbasiert-dynamisch**, nicht per feste Offsets:

1. Der Parser `msgHeaderP` erhält `v` (die **aktuelle** Ratchet-Version aus `ehVersion` des EncMessageHeader) als Parameter
2. Die Felder werden **sequenziell** geparst — jeder Parser konsumiert genau so viele Bytes wie nötig
3. Das KEM-Feld wird **nur geparst wenn `v >= 3`** — sonst wird `Nothing` zurückgegeben
4. Innerhalb von ARKEMParams wird das Tag-Byte ('P' oder 'A') gelesen, um zu entscheiden, welche Variante folgt
5. KEMPublicKey und KEMCiphertext verwenden 2-Byte `Large`-Längenpräfixe, sodass der Parser die exakte Datenmenge kennt

**Parsing-Kette für v3 KEM Accepted:**
```
smpP @VersionE2E          → 2B konsumiert
smpP @(PublicKey X448)    → 1B Länge lesen → N Bytes DER konsumiert
smpP @(Maybe ARKEMParams) → '1' gelesen (Just)
  smpP @ARKEMParams       → 'A' gelesen (Accepted)
    smpP @KEMCiphertext   → 2B Länge lesen → 1039B konsumiert
    smpP @KEMPublicKey    → 2B Länge lesen → 1158B konsumiert
smpP @Word32              → 4B konsumiert (PN)
smpP @Word32              → 4B konsumiert (Ns)
```

---

## 8. Versionsübersicht

| Version | Konstante | Bedeutung |
|---------|-----------|-----------|
| v1 | — | Basis-Ratchet |
| v2 | `kdfX3DHE2EEncryptVersion` | KDF-basiertes X3DH |
| v3 | `pqRatchetE2EEncryptVersion` = `currentE2EEncryptVersion` | PQ-KEM Support (SNTRUP761) |

---

## 9. Zusammenfassung: Wire-Diagramm MsgHeader v3 Accepted

```
MsgHeader v3 (KEM Accepted) — Plaintext vor AEAD-Verschlüsselung:

Byte 0-1:     [Version Word16 BE]
Byte 2:       [DH Key Länge (1B)]
Byte 3-70:    [X448 Public Key, X.509 DER]       (~68B)
Byte ~71:     [0x31]  ← Maybe Just Tag
Byte ~72:     [0x41]  ← 'A' = Accepted
Byte ~73-74:  [CT Länge Word16 BE = 0x040F]       (1039)
Byte ~75-1113:[KEMCiphertext SNTRUP761]            (1039B)
Byte ~1114-1115: [PK Länge Word16 BE = 0x0486]    (1158)
Byte ~1116-2273: [KEMPublicKey SNTRUP761]          (1158B)
Byte ~2274-2277: [msgPN Word32 BE]
Byte ~2278-2281: [msgNs Word32 BE]
─────────────────────────────────────────────
~2282 Bytes Plaintext → gepaddet auf 2310 Bytes → AEAD-verschlüsselt als ehBody

Dann verpackt in EncMessageHeader:
[2B Version][16B IV][16B AuthTag][2B Large-Länge = 2310][2310B ehBody]
= 2346 Bytes EncMessageHeader total
```
