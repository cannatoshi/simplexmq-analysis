# SMP KEY Command Wire-Format Analysis

## 1. Exaktes Wire-Format

### Command-Tag

```
KEY_ :: CommandTag Recipient     -- Protocol.hs:905
cmdString KEY_ = "KEY"           -- Protocol.hs:966
```

KEY ist ein **Recipient-Command** -- nur der Queue-Empfaenger darf ihn senden.

### Encoding auf dem Wire

```haskell
KEY k -> e (KEY_, ' ', k)        -- Protocol.hs:1685
```

Das ergibt auf dem Wire:

```
"KEY " <length-byte> <X509-DER-encoded-key>
```

Konkret:
- `KEY ` -- 4 Bytes ASCII (0x4B 0x45 0x59 0x20)
- 1 Byte Laengenprafix (`lenEncode $ B.length encodedKey`) -- Encoding.hs:101
- N Bytes X.509 DER-kodierter Public Key

### Vollstaendige SMP-Transmission

Eine SMP-Transmission hat die Struktur (aus dem Protokoll-Spec):

```
transmission    = authorization sessionId corrId entityId command
authorization   = shortString   -- Signatur/Authenticator
```

Fuer KEY also:

```
<signature-length-byte> <signature-bytes> <sessionId> <corrId> <recipientId> "KEY " <len> <X509-DER-key>
```

## 2. Signatur-Anforderung

**Ja, KEY braucht eine Signatur -- mit dem Recipient Private Key.**

```haskell
-- Client.hs:922-923
secureSMPQueue :: SMPClient -> ... -> RcvPrivateAuthKey -> RecipientId -> SndPublicAuthKey -> ...
secureSMPQueue c nm rpKey rId senderKey = okSMPCommand (KEY senderKey) c nm rpKey rId
```

Der `rpKey` (= `RcvPrivateAuthKey`) signiert den Command. Dies stellt sicher, dass nur der legitime Queue-Empfaenger den Sender-Key setzen kann.

### Signatur-Algorithmen (Client.hs:1352-1370)

Je nach Key-Typ:

| Key-Algorithmus | Auth-Methode | Details |
|-----------------|-------------|---------|
| **Ed25519** | Signatur | `C.sign' pk t'` -> `ASignature Ed25519 sig` |
| **Ed448** | Signatur | `C.sign' pk t'` -> `ASignature Ed448 sig` |
| **X25519** | NaCl Authenticator | `C.cbAuthenticate serverPubKey pk nonce t'` |

### Server-seitige Verifikation (Server.hs:1245)

Der Server verifiziert mit den gespeicherten `recipientKeys` der Queue:

```haskell
vc SRecipient _ = verifyQueue $ \q -> verifiedWithKeys $ recipientKeys (snd q)
```

## 3. Server-Antwort

### Erfolgsfall: `OK`

```haskell
-- Server.hs:1470
KEY sKey -> withQueue $ \q _ -> either err (corrId,entId,) <$> secureQueue_ q sKey

-- Server.hs:1561-1564
secureQueue_ q sKey = do
  liftIO (secureQueue (queueStore ms) q sKey)
    $>> ... $> Right OK
```

### Fehlerfaelle

Die `secureQueue`-Implementierung (QueueStore/STM.hs:201-211):

```haskell
secure q = case senderKey q of
  Just k -> pure $ if sKey == k then Right () else Left AUTH
  Nothing -> do
    writeTVar qr $ Just q {senderKey = Just sKey}
    pure $ Right ()
```

| Szenario | Antwort |
|----------|---------|
| Queue hat noch keinen senderKey | **OK** -- Key wird gespeichert |
| Queue hat bereits denselben senderKey | **OK** -- Idempotent |
| Queue hat einen *anderen* senderKey | **ERR AUTH** |
| Signatur-Verifikation schlaegt fehl | **ERR AUTH** |
| Interner Fehler | **ERR INTERNAL** |

## 4. senderKey-Format: X.509 SPKI (nicht raw)

Der senderKey wird als **X.509 SubjectPublicKeyInfo (SPKI) in DER-Kodierung** gesendet, nicht als rohe Key-Bytes.

### Encoding-Kette

```haskell
-- Crypto.hs:555-556
instance Encoding APublicAuthKey where
  smpEncode = smpEncode . encodePubKey

-- Crypto.hs:604-605
encodePubKey :: CryptoPublicKey k => k -> ByteString
encodePubKey = toPubKey $ encodeASNObj . publicToX509

-- Crypto.hs:1459-1464  (publicToX509 fuer verschiedene Key-Typen)
publicToX509 :: PublicKey a -> X.PubKey
publicToX509 = \case
  PublicKeyEd25519 k -> X.PubKeyEd25519 k
  PublicKeyEd448   k -> X.PubKeyEd448 k
  PublicKeyX25519  k -> X.PubKeyX25519 k
  PublicKeyX448    k -> X.PubKeyX448 k

-- Crypto.hs:1473-1474
encodeASNObj :: ASN1Object a => a -> ByteString
encodeASNObj k = toStrict . encodeASN1 DER $ toASN1 k []
```

### Konkrete Wire-Bytes (Beispiel Ed25519)

Ein Ed25519 Public Key (32 Bytes raw) wird als X.509 SPKI kodiert:

```
30 2a                          -- SEQUENCE (42 bytes)
  30 05                        -- SEQUENCE (5 bytes) = AlgorithmIdentifier
    06 03 2b 65 70             -- OID 1.3.101.112 (Ed25519)
  03 21 00                     -- BIT STRING (33 bytes, 0 unused bits)
    <32 bytes raw key>
```

Das ergibt **44 Bytes** fuer einen Ed25519-Key auf dem Wire (plus 1 Byte Laengenprafix = 45 Bytes fuer den Key-Teil).

### Gesamtes KEY-Command Beispiel (Ed25519)

```
"KEY " 0x2C <44 bytes X.509 SPKI DER>
```

= 49 Bytes fuer den Command-Body (ohne Signatur/Transmission-Header).

## Zusammenfassung

| Aspekt | Wert | Quellcode |
|--------|------|-----------|
| Command-Tag | `KEY` (Recipient-Command) | Protocol.hs:905,966 |
| Wire-Format | `"KEY " <len-byte> <X509-DER>` | Protocol.hs:1685 |
| Key-Typ | `SndPublicAuthKey = C.APublicAuthKey` | Protocol.hs:1434 |
| Key-Kodierung | **X.509 SPKI DER** (nicht raw) | Crypto.hs:604-606 |
| Signatur erforderlich | **Ja**, mit `RcvPrivateAuthKey` | Client.hs:922-923 |
| Erfolgsantwort | `OK` | Server.hs:1564 |
| Fehlerantwort | `ERR AUTH` (Key-Mismatch / Auth-Fehler) | QueueStore/STM.hs:207 |
| Idempotent | Ja (gleicher Key -> OK) | QueueStore/STM.hs:207 |
| Speicherort | `QueueRec.senderKey :: Maybe SndPublicAuthKey` | QueueStore.hs:38 |
