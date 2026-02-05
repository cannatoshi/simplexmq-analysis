# DH Ratchet Step + Body Decrypt — Complete Analysis

Based on: `src/Simplex/Messaging/Crypto/Ratchet.hs` and `src/Simplex/Messaging/Crypto.hs`

## 0. Ausgangspunkt

Header-Decrypt war erfolgreich. Wir haben ein `MsgHeader`:
```
MsgHeader {
  msgMaxVersion = 3,
  msgDHRs      = <peer_new_dh_public_key>,  -- 56 bytes (X448)
  msgKEM       = Nothing | Just ...,
  msgPN        = 0,
  msgNs        = 0
}
```

Und den noch verschlüsselten Body: `EncRatchetMessage.emBody`

---

## 1. Frage: Wird bei der ersten eingehenden Nachricht erst ein DH Ratchet Step gemacht?

**JA.** Definitiv.

In `rcDecrypt` (Ratchet.hs:990-1010):

```haskell
decryptRcHeader rcRcv encHdr
```

Bei `initRcvRatchet` (Ratchet.hs:675-699) wird `rcRcv = Nothing` und `rcNHKr = sndHK` gesetzt.
Daher wird in `decryptRcHeader` (Ratchet.hs:1142-1150):
- `rcRcv = Nothing` → `decryptNextHeader` wird sofort aufgerufen
- Header wird mit `rcNHKr` (= next header key) entschlüsselt
- Ergebnis: `rcStep = AdvanceRatchet`

In `decryptRcMessage` (Ratchet.hs:1012-1033):
```haskell
case rcStep of
  AdvanceRatchet -> do
    (rc', hmks) <- liftEither $ skipMessageKeys msgPN upgradedRatchet
    (,hmks) <$> ratchetStep rc' hdr    -- ← DH Ratchet Step!
```

**Ablauf bei erster Nachricht (Ns=0, PN=0):**
1. `skipMessageKeys 0 rc` → PN=0, rcNr=0, also keine übersprungenen Keys
2. `ratchetStep` → DH Ratchet Step ausführen
3. Danach `chainKdf` für den Message Key

---

## 2. ratchetStep — Der DH Ratchet Step im Detail

Referenz: Ratchet.hs:1043-1071

```haskell
ratchetStep rc' MsgHeader{msgDHRs, msgKEM} = do
  (kemSS, kemSS', rcKEM') <- pqRatchetStep rc' msgKEM

  -- 1. Neues eigenes DH Key-Pair generieren
  (_, rcDHRs') <- generateKeyPair @a g

  -- 2. Receiving Chain: rootKdf mit ALTEM eigenem Private Key
  let (rcRK', rcCKr', rcNHKr') = rootKdf rcRK msgDHRs rcDHRs kemSS
  --   rcRK   = aktueller Root Key
  --   msgDHRs = Peer's neuer DH Public Key (aus Header)
  --   rcDHRs  = unser ALTER DH Private Key
  --   kemSS   = KEM Shared Secret (für receiving), oder Nothing

  -- 3. Sending Chain: rootKdf mit NEUEM eigenem Private Key
  let (rcRK'', rcCKs', rcNHKs') = rootKdf rcRK' msgDHRs rcDHRs' kemSS'
  --   rcRK'   = Root Key nach Schritt 2
  --   msgDHRs  = gleicher Peer DH Public Key
  --   rcDHRs'  = unser NEUER DH Private Key
  --   kemSS'   = KEM Shared Secret (für sending), oder Nothing
```

**Ergebnis nach ratchetStep:**
```
rcRcv  = Just RcvRatchet { rcCKr = rcCKr', rcHKr = rcNHKr }  -- aus Schritt 2
rcSnd  = Just SndRatchet { rcDHRr = msgDHRs, rcCKs = rcCKs', rcHKs = rcNHKs }
rcRK   = rcRK''   (Root Key nach beiden rootKdf Aufrufen)
rcDHRs = rcDHRs'  (neuer eigener DH Private Key)
rcNr   = 0
rcNs   = 0
rcPN   = alter rcNs Wert
```

---

## 3. rootKdf — Exakte Parameter und Byte-Layout

Referenz: Ratchet.hs:1159-1166

```haskell
rootKdf (RatchetKey rk) k pk kemSecret_ =
  let dhOut = dhBytes' (dh' k pk)           -- X448 DH: 56 bytes
      ss = case kemSecret_ of
        Just (KEMSharedKey s) -> dhOut <> BA.convert s  -- DH || KEM_SS
        Nothing -> dhOut                                 -- nur DH
      (rk', ck, nhk) = hkdf3 rk ss "SimpleXRootRatchet"
   in (RatchetKey rk', RatchetKey ck, Key nhk)
```

### hkdf3 (Ratchet.hs:1174-1179):
```haskell
hkdf3 salt ikm info = (s1, s2, s3)
  where
    out = hkdf salt ikm info 96        -- 96 bytes Output
    (s1, rest) = B.splitAt 32 out       -- s1 = bytes [0..31]
    (s2, s3)   = B.splitAt 32 rest      -- s2 = bytes [32..63], s3 = bytes [64..95]
```

### hkdf (Crypto.hs:1443-1447):
```haskell
hkdf salt ikm info n =
  let prk = H.extract salt ikm :: H.PRK SHA512  -- HMAC-SHA512 based
   in H.expand prk info n
```

### Exakte Parameter:
```
HKDF-SHA512(
  salt = root_key,           -- 32 bytes (aktueller Root Key)
  ikm  = DH(peer_pub, our_priv) [|| KEM_shared_secret],
                              -- 56 bytes (X448) [+ 32 bytes KEM wenn PQ]
  info = "SimpleXRootRatchet" -- 18 bytes ASCII
) → 96 bytes Output
```

### Byte-Aufteilung:
```
Output (96 bytes):
  [ 0..31]  → new_root_key      (32 bytes) → RatchetKey
  [32..63]  → new_chain_key     (32 bytes) → RatchetKey
  [64..95]  → new_next_hdr_key  (32 bytes) → Key (HeaderKey)
```

---

## 4. chainKdf — Exakte Parameter und Byte-Layout

Referenz: Ratchet.hs:1168-1172

```haskell
chainKdf (RatchetKey ck) =
  let (ck', mk, ivs) = hkdf3 "" ck "SimpleXChainRatchet"
      (iv1, iv2) = B.splitAt 16 ivs
   in (RatchetKey ck', Key mk, IV iv1, IV iv2)
```

### Exakte Parameter:
```
HKDF-SHA512(
  salt = "",                    -- LEER (0 bytes)
  ikm  = chain_key,            -- 32 bytes (aktueller Chain Key)
  info = "SimpleXChainRatchet"  -- 19 bytes ASCII
) → 96 bytes Output
```

### Byte-Aufteilung:
```
Output (96 bytes):
  [ 0..31]  → next_chain_key   (32 bytes) → RatchetKey (ck')
  [32..63]  → message_key      (32 bytes) → Key (mk) — AES-256 Key
  [64..79]  → iv_header        (16 bytes) → IV iv1 — für Header-Encrypt
  [80..95]  → iv_message       (16 bytes) → IV iv2 — für Body-Encrypt
```

**WICHTIG:** Beim Entschlüsseln wird `iv_message` (iv2) NICHT verwendet!
Der `chainKdf`-Aufruf beim Decrypt liefert `(ck', mk, iv, _)` — der vierte Wert (`_`) = iv2 wird ignoriert.
Der Header-IV und Body-IV kommen vom Sender und sind im verschlüsselten Nachrichtenformat eingebettet.

Korrektur: Beim Decrypt-Pfad (Ratchet.hs:1027):
```haskell
let (rcCKr', mk, iv, _) = chainKdf rcCKr
```
Hier wird `mk` und `iv` benutzt — aber `iv` ist `iv1` (der Header-IV aus chainKdf).
**NEIN** — schauen wir genauer:

In `decryptMessage` (Ratchet.hs:1154-1157):
```haskell
decryptMessage (MessageKey mk iv) EncRatchetMessage{emHeader, emBody, emAuthTag} =
  tryE $ decryptAEAD mk iv (rcAD <> emHeader) emBody emAuthTag
```

Und in der Decrypt-Logik (Ratchet.hs:1025-1029):
```haskell
let (rcCKr', mk, iv, _) = chainKdf rcCKr
msg <- decryptMessage (MessageKey mk iv) encMsg
```

**`MessageKey mk iv`** — wobei `mk` = Bytes [32..63] und `iv` = Bytes [64..79] (iv1)!

**ABER STOPP**: Schauen wir auf die Encrypt-Seite (Ratchet.hs:905-906):
```haskell
let (ck', mk, iv, ehIV) = chainKdf rcCKs
```
Dann:
- `ehIV` (iv2, Bytes [80..95]) → wird für Header-Verschlüsselung verwendet
- `iv` (iv1, Bytes [64..79]) → wird für Body-Verschlüsselung verwendet
- `mk` → wird für Body-Verschlüsselung verwendet

Beim **Empfänger**:
```haskell
let (rcCKr', mk, iv, _) = chainKdf rcCKr
```
- `mk` = Message Key (Bytes [32..63])
- `iv` = iv1 (Bytes [64..79]) → wird für **Body-Decrypt** verwendet
- `_` = iv2 ignoriert (der Header-IV wurde schon beim Header-Decrypt aus dem Ciphertext gelesen)

**Zusammenfassung:**
- **iv1** (Bytes [64..79]) = Message Body IV
- **iv2** (Bytes [80..95]) = Header IV (nur beim Encrypt relevant, beim Decrypt kommt er aus der Nachricht)

---

## 5. AES-GCM Body Decrypt — Exakte Parameter

Referenz: Crypto.hs:1035-1038, Ratchet.hs:1154-1157

```haskell
decryptAEAD mk iv (rcAD <> emHeader) emBody emAuthTag
```

### Entschlüsselungsparameter:
```
AES-256-GCM Decrypt:
  Key          = mk                        -- 32 bytes (aus chainKdf [32..63])
  IV           = iv1                       -- 16 bytes (aus chainKdf [64..79])
  AAD          = rcAD ‖ emHeader           -- Associated Data
  Ciphertext   = emBody                    -- verschlüsselter + gepaddeter Body
  AuthTag      = emAuthTag                 -- 16 bytes (128 bit)
```

### IV-Besonderheit: 16 Bytes, NICHT 12!

Referenz: Crypto.hs:1010, 1112-1120

```haskell
-- This function requires 16 bytes IV, it transforms IV in cryptonite_aes_gcm_init
initAEAD :: forall c. AES.BlockCipher c => Key -> IV -> ExceptT CryptoError IO (AES.AEAD c)
initAEAD (Key aesKey) (IV ivBytes) = do
  iv <- makeIV @c ivBytes                 -- makeIV erwartet blockSize = 16 bytes
  cryptoFailable $ do
    cipher <- AES.cipherInit aesKey
    AES.aeadInit AES.AEAD_GCM cipher iv
```

`ivSize @AES256 = AES.blockSize (undefined :: AES256) = 16`

**SimpleX verwendet 16-Byte IV** und lässt cryptonite/cryptonite_aes_gcm_init die Transformation machen.
Das ist NICHT Standard-GCM (12 Byte). Cryptonite transformiert den 16-Byte IV intern via GHASH
zu einem effektiven 12-Byte Counter-Block.

**Für die C-Implementierung bedeutet das:**
Der 16-Byte IV muss ERST durch GHASH(H, {}, IV_16) verarbeitet werden, bevor er als GCM-Counter
verwendet wird. OpenSSL/libsodium machen das automatisch wenn man ihnen einen nicht-12-Byte IV gibt.

---

## 6. rcAD — Associated Data Format

Referenz: Ratchet.hs:499-503

```haskell
pqX3dh (sk1, rk1) dh1 dh2 dh3 kemAccepted =
  RatchetInitParams {assocData, ...}
  where
    assocData = Str $ pubKeyBytes sk1 <> pubKeyBytes rk1
```

- `sk1` = Sender's erster öffentlicher Key (X448)
- `rk1` = Receiver's erster öffentlicher Key (X448)

### Byte-Layout:
```
rcAD = sender_identity_key ‖ receiver_identity_key
     = pubKeyBytes(alice_key1) ‖ pubKeyBytes(bob_key1)
     = 56 bytes                ‖ 56 bytes
     = 112 bytes total
```

`pubKeyBytes` für X448 (Crypto.hs:608-613):
```haskell
pubKeyBytes (PublicKeyX448 k) = BA.convert k   -- 56 raw bytes
```

**Keine ASN.1-Encoding, keine Prefixes** — reine 56-Byte X448 Public Keys.

### AAD für Body-Decrypt:
```
AAD = rcAD ‖ emHeader
    = (112 bytes) ‖ (encoded EncMessageHeader bytes)
```

Wobei `emHeader` = der rohe ByteString des verschlüsselten Headers wie er in der Nachricht vorkam
(SMP-encoded `EncMessageHeader` mit Version, IV, AuthTag, verschlüsseltem Header-Body).

---

## 7. unPad — Padding entfernen nach Body Decrypt

Referenz: Crypto.hs:1067-1073

```haskell
unPad :: ByteString -> Either CryptoError ByteString
unPad padded
  | B.length lenWrd == 2 && B.length rest >= len = Right $ B.take len rest
  | otherwise = Left CryptoInvalidMsgError
  where
    (lenWrd, rest) = B.splitAt 2 padded
    len = fromIntegral $ decodeWord16 lenWrd
```

### Byte-Layout nach Decrypt:
```
Decrypted padded message:
  [0..1]     → length (Big-Endian uint16)
  [2..2+len-1] → actual plaintext message
  [2+len..]  → padding ('#' bytes, 0x23)
```

### Pseudo-Code:
```c
uint16_t msg_len = (decrypted[0] << 8) | decrypted[1];  // Big-Endian
if (msg_len <= total_len - 2) {
    plaintext = &decrypted[2];
    plaintext_len = msg_len;
}
```

Ja, **gleiche Logik wie beim äußeren Layer** (Header Padding).

---

## 8. Vollständiger Schritt-für-Schritt Ablauf

### Voraussetzungen:
```
Gegeben:
  - rc.rcRK       = aktueller Root Key (32 bytes)
  - rc.rcDHRs     = unser aktueller DH Private Key (X448)
  - rc.rcNHKr     = Next Header Key Receive (32 bytes) [schon für Header-Decrypt benutzt]
  - rc.rcAD       = Associated Data (112 bytes)
  - MsgHeader.msgDHRs = Peer's neuer DH Public Key (56 bytes)
  - EncRatchetMessage.emHeader  = verschlüsselter Header (bytes)
  - EncRatchetMessage.emBody    = verschlüsselter Body (bytes)
  - EncRatchetMessage.emAuthTag = Body Auth Tag (16 bytes)
```

### Schritt 1: DH Ratchet Step — Receiving Chain

```c
// DH mit Peer's neuem Public Key und unserem ALTEN Private Key
dh_secret_recv = X448_DH(peer_new_pub, our_old_priv);     // 56 bytes

// rootKdf für Receiving Chain
// (bei non-PQ: kemSS = NULL, also ss = dh_secret_recv)
hkdf_output = HKDF_SHA512(
    salt = rc.root_key,              // 32 bytes
    ikm  = dh_secret_recv,           // 56 bytes
    info = "SimpleXRootRatchet",     // 18 bytes
    len  = 96
);

new_root_key_1   = hkdf_output[ 0..31];  // 32 bytes
recv_chain_key   = hkdf_output[32..63];  // 32 bytes → rcCKr
new_next_hdr_rcv = hkdf_output[64..95];  // 32 bytes → rcNHKr'
```

### Schritt 2: DH Ratchet Step — Sending Chain (für zukünftiges Senden)

```c
// Neues eigenes DH Key-Pair generieren
(our_new_priv, our_new_pub) = X448_GENERATE_KEYPAIR();

// DH mit Peer's Public Key und unserem NEUEN Private Key
dh_secret_send = X448_DH(peer_new_pub, our_new_priv);     // 56 bytes

// rootKdf für Sending Chain
hkdf_output = HKDF_SHA512(
    salt = new_root_key_1,           // 32 bytes (aus Schritt 1!)
    ikm  = dh_secret_send,           // 56 bytes
    info = "SimpleXRootRatchet",     // 18 bytes
    len  = 96
);

new_root_key_2   = hkdf_output[ 0..31];  // 32 bytes → neuer rcRK
send_chain_key   = hkdf_output[32..63];  // 32 bytes → rcCKs (für zukünftiges Senden)
new_next_hdr_snd = hkdf_output[64..95];  // 32 bytes → rcNHKs'
```

### Schritt 3: Chain KDF — Message Key ableiten

```c
// chainKdf mit dem Receiving Chain Key aus Schritt 1
hkdf_output = HKDF_SHA512(
    salt = "",                       // LEER (0 bytes)
    ikm  = recv_chain_key,           // 32 bytes
    info = "SimpleXChainRatchet",    // 19 bytes
    len  = 96
);

next_recv_chain_key = hkdf_output[ 0..31];  // 32 bytes → neuer rcCKr
message_key         = hkdf_output[32..63];  // 32 bytes → AES-256 Key
iv_body             = hkdf_output[64..79];  // 16 bytes → IV für Body Decrypt
iv_header_unused    = hkdf_output[80..95];  // 16 bytes → ignoriert beim Decrypt
```

### Schritt 4: Body Decrypt — AES-256-GCM

```c
// Associated Data zusammenbauen
aad = rc.rcAD || emHeader;
// rcAD = 112 bytes (our_key1 || peer_key1, reine X448 Public Key Bytes)
// emHeader = der SMP-encoded EncMessageHeader ByteString

// AES-256-GCM Decrypt
// ACHTUNG: 16-Byte IV! Nicht standard 12-Byte.
// Die meisten Crypto-Libraries transformieren automatisch via GHASH.
padded_plaintext = AES256_GCM_DECRYPT(
    key        = message_key,     // 32 bytes
    iv         = iv_body,         // 16 bytes (!)
    aad        = aad,             // 112 + len(emHeader) bytes
    ciphertext = emBody,          // aus EncRatchetMessage
    auth_tag   = emAuthTag        // 16 bytes (128 bit)
);
```

### Schritt 5: Padding entfernen

```c
// unPad: Big-Endian uint16 Length-Prefix
uint16_t msg_len = (padded_plaintext[0] << 8) | padded_plaintext[1];
uint8_t* plaintext = &padded_plaintext[2];
// plaintext hat msg_len Bytes
// Rest ab [2 + msg_len] ist Padding ('#' = 0x23)
```

### Schritt 6: Ratchet State Update

```c
rc.rcRK   = new_root_key_2;        // aus Schritt 2
rc.rcDHRs = our_new_priv;          // neues eigenes Keypair

rc.rcRcv  = {
    rcCKr = next_recv_chain_key,    // aus Schritt 3
    rcHKr = rc.rcNHKr               // alter Next Header Key wurde zum aktuellen
};

rc.rcSnd  = {
    rcDHRr = peer_new_pub,          // Peer's Key merken
    rcCKs  = send_chain_key,        // aus Schritt 2
    rcHKs  = rc.rcNHKs              // alter Next-Send-Header-Key wird zum aktuellen
};

rc.rcNHKr = new_next_hdr_rcv;      // aus Schritt 1
rc.rcNHKs = new_next_hdr_snd;      // aus Schritt 2
rc.rcPN   = rc.rcNs;               // alter Send-Counter wird Previous-Counter
rc.rcNs   = 0;                     // Reset
rc.rcNr   = 1;                     // War 0, nach Decrypt +1
```

---

## 9. Zusammenfassung der Antworten auf die spezifischen Fragen

### Frage 1: Wird bei Ns=0 erst ein DH Ratchet Step gemacht?
**JA.** Der `initRcvRatchet` hat `rcRcv = Nothing`, Header wird mit `rcNHKr` entschlüsselt
→ `AdvanceRatchet` → `ratchetStep` wird aufgerufen **VOR** `chainKdf`.
Die Reihenfolge ist: rootKdf (2x) → chainKdf → AES-GCM Decrypt.

### Frage 2: Was ist das exakte rcAD Format?
```
rcAD = pubKeyBytes(sender_key1) ‖ pubKeyBytes(receiver_key1)
     = 56 bytes ‖ 56 bytes = 112 bytes
```
Reine X448 Public Key Bytes, kein ASN.1 Encoding.

**Aber Achtung**: Wer "sender" und "receiver" ist, hängt von der Perspektive ab:
- `pqX3dhSnd` (Sender/Alice): `assocData = Str $ pubKeyBytes sk1 <> pubKeyBytes rk1`
  → sk1 = Alice's key1, rk1 = Bob's key1
- `pqX3dhRcv` (Receiver/Bob): `assocData = Str $ pubKeyBytes sk1 <> pubKeyBytes rk1`
  → sk1 = Alice's key1 (received), rk1 = Bob's key1 (own)

Beide Seiten verwenden die gleiche Reihenfolge: **Sender's key1 zuerst**.

### Frage 3: 12-Byte oder 16-Byte IV?
**16 Bytes.** `initAEAD @AES256` verwendet `makeIV` mit `blockSize = 16`.
Die Kommentare im Code bestätigen das explizit (Crypto.hs:1010, 1032, 1112).
Cryptonite transformiert den 16-Byte IV intern via `cryptonite_aes_gcm_init`.

---

## 10. Referenz-Tabelle: Haskell-Zeilen

| Funktion | Datei | Zeilen |
|---|---|---|
| `rcDecrypt` | Ratchet.hs | 990-1010 |
| `decryptRcMessage` | Ratchet.hs | 1012-1033 |
| `ratchetStep` | Ratchet.hs | 1043-1071 |
| `rootKdf` | Ratchet.hs | 1159-1166 |
| `chainKdf` | Ratchet.hs | 1168-1172 |
| `hkdf3` | Ratchet.hs | 1174-1179 |
| `hkdf` | Crypto.hs | 1443-1447 |
| `decryptAEAD` | Crypto.hs | 1035-1038 |
| `initAEAD` | Crypto.hs | 1115-1120 |
| `unPad` | Crypto.hs | 1067-1073 |
| `decryptMessage` | Ratchet.hs | 1154-1157 |
| `initRcvRatchet` | Ratchet.hs | 675-699 |
| `initSndRatchet` | Ratchet.hs | 643-666 |
| `pqX3dh` (rcAD) | Ratchet.hs | 499-508 |
| `ivSize` | Crypto.hs | 1137-1139 |
| `authTagSize` | Crypto.hs | 903-904 |
| `pubKeyBytes` | Crypto.hs | 608-613 |
