# PrivHeader & ClientMessage Encoding Analysis

## 1. Data Definitions

### `ClientMessage` (Protocol.hs:1091)
```haskell
data ClientMessage = ClientMessage PrivHeader ByteString
```

### `PrivHeader` (Protocol.hs:1093-1096)
```haskell
data PrivHeader
  = PHConfirmation C.APublicAuthKey
  | PHEmpty
  deriving (Show)
```

`APublicAuthKey` (Crypto.hs:467-470) is an existentially-typed public key that can be:
- **Ed25519** (32 bytes raw, 44 bytes X.509 DER)
- **Ed448** (57 bytes raw, 69 bytes X.509 DER)
- **X25519** (32 bytes raw, 44 bytes X.509 DER)

(Constrained by `AuthAlgorithm` type family: Ed25519, Ed448, X25519 are permitted.)

---

## 2. Encoding Instances

### `PrivHeader` Encoding (Protocol.hs:1098-1106)
```haskell
instance Encoding PrivHeader where
  smpEncode = \case
    PHConfirmation k -> "K" <> smpEncode k       -- 'K' = 0x4B
    PHEmpty          -> "_"                        -- '_' = 0x5F
  smpP =
    A.anyChar >>= \case
      'K' -> PHConfirmation <$> smpP              -- 0x4B -> PHConfirmation
      '_' -> pure PHEmpty                          -- 0x5F -> PHEmpty
      _   -> fail "invalid PrivHeader"
```

| Konstruktor       | Tag-Byte | Hex    |
|-------------------|----------|--------|
| `PHConfirmation k`| `'K'`    | `0x4B` |
| `PHEmpty`         | `'_'`    | `0x5F` |

**Nicht `'K'` aus der alten Doku:** Die alte Doku erwaehnte `smpConfirmationHeader = 'K'` - das stimmt immer noch. Und `emptyHeader = ' '` (Space) wurde zu `'_'` (Underscore, 0x5F) geaendert.

### `APublicAuthKey` Encoding (Crypto.hs:555-559)
```haskell
instance Encoding APublicAuthKey where
  smpEncode = smpEncode . encodePubKey      -- encodePubKey erzeugt X.509 DER ByteString
```
Da `Encoding ByteString` (Encoding.hs:100-101):
```haskell
instance Encoding ByteString where
  smpEncode s = B.cons (lenEncode $ B.length s) s   -- 1-Byte Laengenprefix + Daten
```
Fuer einen Ed25519/X25519 Key: `lenEncode 44 = chr(44) = ','` (0x2C), gefolgt von 44 Bytes DER-Daten.

### `ClientMessage` Encoding (Protocol.hs:1108-1110)
```haskell
instance Encoding ClientMessage where
  smpEncode (ClientMessage h msg) = smpEncode h <> msg
  smpP = ClientMessage <$> smpP <*> A.takeByteString
```
Keine zusaetzliche Laenge oder Trennzeichen - einfach `smpEncode PrivHeader` gefolgt vom restlichen Body.

---

## 3. Vollstaendige Nachrichtenstruktur (Encryption Layer)

### Sende-Seite (Agent/Client.hs:1925-1933)

```
agentCbEncrypt:
  1. msg = smpEncode (ClientMessage privHdr agentConfirmation)
  2. paddedLen = e2eEncConfirmationLength = 15904  (fuer Confirmations)
  3. cbEncrypt e2eDhSecret cmNonce msg paddedLen
```

`cbEncrypt` -> `sbEncrypt_` -> `pad msg paddedLen` dann `cryptoBox`:

### `pad` Funktion (Crypto.hs:1059-1065)
```haskell
pad msg paddedLen = encodeWord16 (fromIntegral len) <> msg <> B.replicate padLen '#'
  where
    len = B.length msg
    padLen = paddedLen - len - 2
```

### Ergebnis nach Padding (vor Verschluesselung):
```
Offset  | Inhalt
--------|--------------------------------------------------
[0..1]  | originalLength: Word16 big-endian (Laenge des ungepadden msg)
[2..]   | msg (= smpEncode ClientMessage)
[2+len..] | Padding: '#' Bytes bis paddedLen erreicht
```
Gesamtlaenge = paddedLen = 15904 Bytes

### Empfangs-Seite
```
cbDecrypt -> sbDecrypt_ -> sbDecryptNoPad_ dann unPad
unPad: liest Word16 originalLength, gibt B.take len rest zurueck
```
Nach `unPad` hat man den reinen `smpEncode ClientMessage` ByteString (ohne Laengen-Prefix, ohne Padding).

---

## 4. Was bedeutet 0x3a (58 = ':')?

### Es ist NICHT ein PrivHeader-Tag!
- `PHConfirmation` = `'K'` = 0x4B
- `PHEmpty` = `'_'` = 0x5F
- 0x3a passt zu keinem PrivHeader-Konstruktor.

### 0x3a ist das HIGH-Byte der `originalLength` (Word16)

Wenn die 15904 Bytes der entschluesselte E2E-Klartext sind (= das Ergebnis von `cryptoBox`-Entschluesselung, BEVOR `unPad` angewendet wird), dann:

```
Byte[0] = 0x3a  (High-Byte von originalLength)
Byte[1] = ???   (Low-Byte von originalLength)
```

`originalLength = 0x3a * 256 + Byte[1]`

Beispiel: Wenn Byte[1] = 0x00, dann originalLength = 14848.
Wenn Byte[1] = 0x01, dann originalLength = 14849. Etc.

### Plausibilitaetscheck:
- paddedLen = 15904
- originalLength muss <= 15902 sein (paddedLen - 2 fuer die Word16 Laenge selbst)
- 0x3a00 = 14848, 0x3aFF = 15103 -> beides plausibel fuer eine Confirmation-Nachricht

### Die tatsaechliche Nachricht beginnt bei Byte[2]:
```
Byte[2] = PrivHeader Tag ('K' = 0x4B fuer PHConfirmation, '_' = 0x5F fuer PHEmpty)
```

---

## 5. Zusammenfassung: Byte-Layout des 15904-Byte E2E-Klartexts

```
[0..1]    originalLength (Word16 big-endian) -- Byte[0]=0x3a ist das High-Byte!
[2]       PrivHeader Tag: 'K' (0x4B) oder '_' (0x5F)
[3..]     Falls 'K': Laengenbyte des X.509-DER-Keys (z.B. 0x2C=44 fuer Ed25519/X25519)
[4..47]   Falls 'K' + Ed25519: 44 Bytes X.509 DER-encoded Public Key
[48..]    clientBody (= smpEncode AgentConfirmation)
...
[2+origLen..15903]  Padding: '#' (0x23) Bytes
```

Fuer PHEmpty:
```
[0..1]    originalLength
[2]       '_' (0x5F)
[3..]     clientBody
...
[2+origLen..15903]  Padding
```

---

## 6. Quellen im Code

| Was                        | Datei                              | Zeile(n)    |
|----------------------------|------------------------------------|-------------|
| `data ClientMessage`       | `src/Simplex/Messaging/Protocol.hs`| 1091        |
| `data PrivHeader`          | `src/Simplex/Messaging/Protocol.hs`| 1093-1096   |
| `Encoding PrivHeader`      | `src/Simplex/Messaging/Protocol.hs`| 1098-1106   |
| `Encoding ClientMessage`   | `src/Simplex/Messaging/Protocol.hs`| 1108-1110   |
| `e2eEncConfirmationLength` | `src/Simplex/Messaging/Protocol.hs`| 312-313     |
| `pad` / `unPad`            | `src/Simplex/Messaging/Crypto.hs`  | 1059-1073   |
| `Encoding ByteString`      | `src/Simplex/Messaging/Encoding.hs`| 100-104     |
| `APublicAuthKey`           | `src/Simplex/Messaging/Crypto.hs`  | 467-470     |
| `Encoding APublicAuthKey`  | `src/Simplex/Messaging/Crypto.hs`  | 555-559     |
| `AuthAlgorithm`            | `src/Simplex/Messaging/Crypto.hs`  | 480-492     |
| `agentCbEncrypt`           | `src/Simplex/Messaging/Agent/Client.hs` | 1925-1933 |
| `cbEncrypt` / `sbEncrypt_` | `src/Simplex/Messaging/Crypto.hs`  | 1268-1284   |
| `sendConfirmation`         | `src/Simplex/Messaging/Agent/Client.hs` | 1646-1652 |
| `decryptClientMessage`     | `src/Simplex/Messaging/Agent.hs`   | 2885-2896   |
