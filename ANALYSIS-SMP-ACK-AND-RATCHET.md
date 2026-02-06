# Analyse: SMP ACK nach MSG & Double Ratchet (Chain Step vs. DH Ratchet Step)

## Teil A: ACK nach MSG auf SMP Wire Level

### 1. ACK Command-Definition

**Datei:** `src/Simplex/Messaging/Protocol.hs:555`

```haskell
ACK :: MsgId -> Command Recipient
```

ACK ist ein **Recipient-Command** (nur der Queue-Empfänger darf es senden) und trägt genau einen Parameter: die **Server-MsgId** der zu bestätigenden Nachricht.

### 2. Wire-Format

**Transmission-Struktur** (`Protocol.hs:2190-2192`):

```haskell
encodeTransmission_ v (CorrId corrId, queueId, command) =
  smpEncode (corrId, queueId) <> encodeProtocol v command
```

**ACK-Encoding** (`Protocol.hs:1692`):

```haskell
ACK msgId -> e (ACK_, ' ', msgId)
```

**Vollständiges Wire-Format eines ACK:**

```
<sessionId> <corrId> <queueId> ACK <srvMsgId>
```

Wobei:
- `sessionId` — TLS-Session-ID (nur bei impliziten Sessions weggelassen)
- `corrId` — Correlation-ID (vom Client generiert, ByteString)
- `queueId` — EntityId/RecipientId der Queue
- `ACK` — Literal-Tag
- `srvMsgId` — Die Server-Message-ID aus der empfangenen MSG

Alle Felder sind durch Leerzeichen getrennt und als `smpEncode`-Tupel serialisiert.

**Parsing** (`Protocol.hs:1787`):

```haskell
ACK_ -> ACK <$> _smpP
```

### 3. ACK wird NICHT automatisch nach jeder MSG gesendet

ACK wird **nicht sofort und nicht automatisch** vom SMP-Client gesendet. Der Fluss ist:

1. **MSG kommt an** → SMP-Client empfängt MSG vom Server
2. **Agent verarbeitet** → Agent entschlüsselt, speichert in DB, liefert an die App
3. **App ruft `ackMessage` auf** → Erst wenn die App (SimpleX Chat) explizit bestätigt
4. **Agent sendet ACK** → `ackQueueMessage` → `sendAck` → `ackSMPMessage`

**Zwei Pfade für ACK:**

**Synchroner Pfad** (`Agent.hs:1946-1960`):
```haskell
ackMessage' c connId msgId rcptInfo_ = withConnLock c connId "ackMessage" $ do
  ...
  ack = do
    (rq, srvMsgId) <- withStore c $ \db -> setMsgUserAck db connId $ InternalId msgId
    ackQueueMessage c rq srvMsgId
```

**Asynchroner Pfad** (`Agent.hs:781-797`):
```haskell
ackMessageAsync' c corrId connId msgId rcptInfo_ = do
  ...
  enqueueCommand c corrId connId (Just server) . AClientCommand $ ACK msgId rcptInfo_
```

### 4. Was passiert beim ACK auf dem Server?

**`Client.hs:1024-1029`:**

```haskell
ackSMPMessage c rpKey rId msgId =
  sendSMPCommand c NRMBackground (Just rpKey) rId (ACK msgId) >>= \case
    OK -> return ()
    cmd@MSG {} -> liftIO $ writeSMPMessage c rId cmd
    r -> throwE $ unexpectedResponse r
```

Wichtig: Der Server kann auf ein ACK mit `OK` **oder mit der nächsten MSG** antworten. Wenn eine weitere Nachricht in der Queue wartet, liefert der Server sie direkt als Antwort auf das ACK — ein Optimierungsmechanismus (Pipelining).

### 5. Zusammenfassung ACK

| Aspekt | Detail |
|--------|--------|
| **Wire-Format** | `<corrId> <queueId> ACK <srvMsgId>` |
| **Parameter** | Nur `srvMsgId` (ByteString) |
| **Authentifizierung** | Signiert mit `rcvPrivateKey` (Recipient Auth Key) |
| **Timing** | App-gesteuert, NICHT automatisch nach MSG |
| **Server-Antwort** | `OK` oder nächste `MSG` (Pipelining) |
| **Effekt** | Server löscht die bestätigte Nachricht aus der Queue |

---

## Teil B: Double Ratchet — Chain Step vs. DH Ratchet Step

### 1. Kernfrage: Wie erkennt die Implementierung den Unterschied?

**Antwort: NICHT durch direkten Vergleich `peer_pub == current_dh_peer`!**

SimplexMQ verwendet **Header-Verschlüsselung** (Signal-Variante mit verschlüsselten Headern). Die Entscheidung Chain Step vs. DH Ratchet Step basiert darauf, **welcher Header-Key den Header erfolgreich entschlüsselt**.

### 2. Der Entscheidungsmechanismus

**`Ratchet.hs:1142-1150` — `decryptRcHeader`:**

```haskell
decryptRcHeader :: Maybe RcvRatchet -> EncMessageHeader -> ExceptT CryptoError IO (RatchetStep, MsgHeader a)
decryptRcHeader Nothing hdr = decryptNextHeader hdr          -- kein RcvRatchet → muss AdvanceRatchet sein
decryptRcHeader (Just RcvRatchet {rcHKr}) hdr =
  -- Versuch 1: Header mit aktuellem Header-Key entschlüsseln
  ((SameRatchet,) <$> decryptHeader rcHKr hdr) `catchE` \case
    CERatchetHeader -> decryptNextHeader hdr                  -- fehlgeschlagen → AdvanceRatchet
    e -> throwE e                                             -- anderer Fehler → propagieren
-- Versuch 2: Header mit NÄCHSTEM Header-Key entschlüsseln
decryptNextHeader hdr = (AdvanceRatchet,) <$> decryptHeader (rcNHKr rc) hdr
```

**Logik:**

1. **Versuche `rcHKr`** (aktueller Empfangs-Header-Key) → Erfolg = `SameRatchet` (nur Chain Step)
2. **Bei Fehlschlag versuche `rcNHKr`** (nächster Header-Key) → Erfolg = `AdvanceRatchet` (DH Ratchet Step)
3. **Beide fehlschlagen** → Fehler (`CERatchetHeader`)

### 3. Datentyp für die Entscheidung

**`Ratchet.hs:982-983`:**

```haskell
data RatchetStep = AdvanceRatchet | SameRatchet
  deriving (Eq, Show)
```

### 4. Was passiert bei SameRatchet (nur Chain Step)?

**`Ratchet.hs:1015-1016`:**

```haskell
SameRatchet -> pure (upgradedRatchet, M.empty)
```

- Kein neues DH-Keypair wird generiert
- Kein `rootKdf` wird aufgerufen
- Nur der **Chain-Key wird weitergeschaltet** via `chainKdf`:

```haskell
-- Ratchet.hs:1025-1031
let (rcCKr', mk, iv, _) = chainKdf rcCKr    -- Chain-KDF: CK → (CK', MessageKey, IV)
msg <- decryptMessage (MessageKey mk iv) encMsg
pure (msg, rc'' {rcRcv = Just rr {rcCKr = rcCKr'}, rcNr = rcNr + 1}, ...)
```

**`chainKdf` (`Ratchet.hs:1168-1172`):**

```haskell
chainKdf (RatchetKey ck) =
  let (ck', mk, ivs) = hkdf3 "" ck "SimpleXChainRatchet"
      (iv1, iv2) = B.splitAt 16 ivs
   in (RatchetKey ck', Key mk, IV iv1, IV iv2)
```

### 5. Was passiert bei AdvanceRatchet (vollständiger DH Ratchet Step)?

**`Ratchet.hs:1017-1021`:**

```haskell
AdvanceRatchet -> do
  (rc', hmks) <- liftEither $ skipMessageKeys msgPN upgradedRatchet
  (,hmks) <$> ratchetStep rc' hdr
```

**`ratchetStep` (`Ratchet.hs:1043-1071`) — der vollständige DH Ratchet Step:**

```haskell
ratchetStep rc' MsgHeader {msgDHRs, msgKEM} = do
  kemSS, kemSS', rcKEM' <- pqRatchetStep rc' msgKEM
  -- 1. Neues DH-Keypair generieren
  (_, rcDHRs') <- atomically $ generateKeyPair @a g

  -- 2. Erster rootKdf: DH mit empfangenem Public Key + altem Private Key
  let (rcRK', rcCKr', rcNHKr') = rootKdf rcRK msgDHRs rcDHRs kemSS

  -- 3. Zweiter rootKdf: DH mit empfangenem Public Key + NEUEM Private Key
      (rcRK'', rcCKs', rcNHKs') = rootKdf rcRK' msgDHRs rcDHRs' kemSS'

  -- 4. Gesamten Ratchet-State aktualisieren
  pure rc'
    { rcDHRs = rcDHRs',           -- neuer eigener Private Key
      rcRK = rcRK'',              -- neuer Root Key
      rcSnd = Just SndRatchet { rcDHRr = msgDHRs, rcCKs = rcCKs', rcHKs = rcNHKs },
      rcRcv = Just RcvRatchet { rcCKr = rcCKr', rcHKr = rcNHKr },
      rcPN = rcNs rc,             -- vorherigen Send-Counter merken
      rcNs = 0,                   -- Send-Counter reset
      rcNr = 0,                   -- Receive-Counter reset
      rcNHKs = rcNHKs',           -- nächster Send-Header-Key
      rcNHKr = rcNHKr'            -- nächster Receive-Header-Key
    }
```

### 6. Message Header — Public Key wird mitgesendet

**`Ratchet.hs:703-711`:**

```haskell
data MsgHeader a = MsgHeader
  { msgMaxVersion :: VersionE2E,
    msgDHRs :: PublicKey a,        -- Ephemeral Public Key des Senders!
    msgKEM :: Maybe ARKEMParams,   -- Post-Quantum KEM (optional)
    msgPN :: Word32,               -- Previous chain message count
    msgNs :: Word32                -- Current message number
  }
```

Der Header ist **selbst verschlüsselt** mit dem Header-Key (`rcHKs`/`rcHKr`), daher der Name "Header Encryption" Variante des Double Ratchet.

### 7. rootKdf vs. chainKdf

| KDF | Eingabe | Ausgabe | Verwendung |
|-----|---------|---------|------------|
| `rootKdf` | Root Key + DH-Shared-Secret (+ optional KEM) | (RK', CK', NHK') | DH Ratchet Step |
| `chainKdf` | Chain Key | (CK', MK, IV1, IV2) | Chain Step (jede Nachricht) |

**`rootKdf` (`Ratchet.hs:1159-1166`):**

```haskell
rootKdf (RatchetKey rk) k pk kemSecret_ =
  let dhOut = dhBytes' (dh' k pk)
      ss = case kemSecret_ of
        Just (KEMSharedKey s) -> dhOut <> BA.convert s  -- Hybrid PQ: DH || KEM
        Nothing -> dhOut
      (rk', ck, nhk) = hkdf3 rk ss "SimpleXRootRatchet"
   in (RatchetKey rk', RatchetKey ck, Key nhk)
```

### 8. Warum Header-Key statt direkter Key-Vergleich?

SimplexMQ implementiert die **Header-Encrypted Double Ratchet** Variante (basierend auf Signal-Spezifikation, Abschnitt "Double Ratchet with Header Encryption"). Vorteile:

1. **Forward Secrecy für Metadaten** — Der Public Key im Header ist verschlüsselt, ein Angreifer sieht nicht, wann ein DH Ratchet Step passiert
2. **Implizite Authentifizierung** — Wenn der Header-Key funktioniert, ist der Sender authentisch
3. **Kein Klartext-Vergleich nötig** — Die Schlüssel-Rotation ist in die Verschlüsselung eingebaut

### 9. Zusammenfassung

| Aspekt | Chain Step (SameRatchet) | DH Ratchet Step (AdvanceRatchet) |
|--------|--------------------------|-----------------------------------|
| **Erkennung** | `rcHKr` entschlüsselt Header | `rcNHKr` entschlüsselt Header |
| **DH-Keypair** | Bleibt gleich | Neues Keypair generiert |
| **Root Key** | Unverändert | Zwei rootKdf-Aufrufe |
| **Chain Key** | `chainKdf(rcCKr)` | Neuer `rcCKr` aus rootKdf |
| **Counter** | `rcNr + 1` | Reset auf 0 |
| **Header Keys** | Unverändert | Neue `rcHKr`, `rcNHKr` |
| **PQ-KEM** | Nein | Optional (Hybrid Post-Quantum) |
