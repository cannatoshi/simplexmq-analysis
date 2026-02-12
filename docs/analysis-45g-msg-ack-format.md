# Auftrag 45g -- MSG/ACK Wire-Format & Server-Verhalten (Referenz-Analyse)

Repo: `simplexmq`
Basis: Quellcode-Analyse der relevanten Module

---

## 1. MSG Wire-Format: Wo steckt die `msgId`?

### Datentyp-Definition

```haskell
-- Protocol.hs:702
MSG :: RcvMessage -> BrokerMsg

-- Protocol.hs:718-722
data RcvMessage = RcvMessage
  { msgId  :: MsgId,          -- type MsgId = ByteString  (Protocol.hs:1449)
    msgBody :: EncRcvMsgBody  -- e2e-verschluesselter Body
  }
```

### Encoding (Server -> Client)

```haskell
-- Protocol.hs:1832-1833
MSG RcvMessage {msgId, msgBody = EncRcvMsgBody body} ->
  e (MSG_, ' ', msgId, Tail body)
```

### Decoding (Client <- Server)

```haskell
-- Protocol.hs:1855-1859
MSG_ -> do
  msgId <- _smpP          -- skip space, dann length-prefixed ByteString
  MSG . RcvMessage msgId <$> bodyP
  where
    bodyP = EncRcvMsgBody . unTail <$> smpP   -- Rest als Tail (kein Length-Prefix)
```

### Byte-Layout des MSG-Command-Body

```
Offset  Laenge   Inhalt
------  ------   ------
0..2    3 B      "MSG"  (ASCII-Tag)
3       1 B      0x20   (Space-Separator)
4       1 B      len    (Laenge der msgId, 1 Byte unsigned, max 255)
5..5+N  N B      msgId  (raw binary, N = Wert von len)
5+N..   Rest     EncRcvMsgBody  (Tail -- kein Length-Prefix, verbraucht alles)
```

**Encoding-Primitiv fuer ByteString** (`Encoding.hs:100-101`):
```haskell
smpEncode s = B.cons (lenEncode $ B.length s) s   -- 1 Byte Length-Prefix + Daten
```

**Encoding-Primitiv fuer Tail** (`Encoding.hs:126-129`):
```haskell
smpEncode = unTail          -- kein Prefix, raw bytes
smpP = Tail <$> takeByteString  -- verbraucht den gesamten Rest
```

### Zusammenfassung MSG

> Die `msgId` liegt im MSG-Command-Body ab **Offset 4** (1 Byte Laenge) + **Offset 5** (Daten).
> Format: Length-prefixed ByteString mit 1-Byte-Laengenfeld.
> Darauf folgt unmittelbar der verschluesselte Body ohne eigenes Laengenfeld (Tail).

---

## 2. Blockiert fehlendes ACK die naechste Delivery?

### Antwort: **Ja, definitiv.**

### Mechanismus

Jede Subscription hat ein `delivered`-Flag:

```haskell
-- Server/Env/STM.hs:420-423
data Sub = Sub
  { subThread :: ServerSub,
    delivered :: TVar (Maybe (MsgId, RoundedSystemTime))  -- DER BLOCKER
  }
```

- `Nothing` = kein MSG ausstehend, Delivery erlaubt
- `Just (msgId, ts)` = MSG wurde zugestellt, wartet auf ACK -- **blockiert**

### Blocking-Check bei neuer Delivery

```haskell
-- Server.hs:1913-1914  (in tryDeliverMessage)
readTVar delivered >>= \case
  Just _ -> pure Nothing   -- BLOCKIERT: "should not deliver more"
  Nothing -> ...           -- OK: deliver erlaubt
```

Derselbe Check nochmal in `forkDeliver` (`Server.hs:1940-1941`):
```haskell
readTVar delivered >>= \case
  Just _ -> pure ()   -- BLOCKIERT
  Nothing -> deliver sndQ' s ts
```

### Kommentar im Quellcode (Server.hs:1883-1886)

```
The condition for delivery of the message is:
- the queue was empty when the message was sent,
- there is subscribed recipient,
- no message was "delivered" that was not acknowledged.
```

### Zusammenfassung Blocking

> Solange eine ConnInfo-MSG (oder jede andere MSG) nicht geACKt wird,
> bleibt `Sub.delivered = Just (msgId, ts)` gesetzt und der Server
> liefert **keine weitere MSG** auf dieser Queue aus.
> Dies gilt fuer SUB-basierte Push-Delivery **und** fuer die
> Antwort-basierte Delivery nach GET.

---

## 3. ACK Wire-Format (Praxis-Beispiel)

### ACK Command-Definition

```haskell
-- Protocol.hs:555
ACK :: MsgId -> Command Recipient
```

### ACK Encoding

```haskell
-- Protocol.hs:1692
ACK msgId -> e (ACK_, ' ', msgId)
```

Ergibt auf dem Wire (Command-Body):
```
Offset  Laenge  Inhalt
------  ------  ------
0..2    3 B     "ACK"  (ASCII-Tag)
3       1 B     0x20   (Space)
4       1 B     len    (Laenge der msgId)
5..5+N  N B     msgId  (dieselbe msgId aus dem MSG-Frame)
```

### Vollstaendiger Transmission-Frame

Die SMP-Transmission wird so kodiert (`Protocol.hs:2190-2192`):

```haskell
encodeTransmission_ v (CorrId corrId, queueId, command) =
  smpEncode (corrId, queueId) <> encodeProtocol v command
```

Davor kommt die Autorisierung (`Protocol.hs:503-512`):

```haskell
tEncodeAuth serviceAuth = \case
  Nothing -> smpEncode B.empty           -- 1 Byte (0x00)
  Just (auth, sig) -> smpEncode (authBytes auth, ...)  -- Signatur-Bytes
```

### Konkretes Byte-Beispiel (Ed25519, 24-Byte CorrId, 24-Byte QueueId)

```
Position   Laenge  Inhalt
---------  ------  ------
0          1 B     0x40   (Signatur-Laenge = 64)
1..64      64 B    Ed25519-Signatur (ueber sessionId + corrId + queueId + command)
65         1 B     0x18   (CorrId-Laenge = 24)
66..89     24 B    CorrId (zufaellige Korrelations-ID)
90         1 B     0x18   (QueueId-Laenge = 24)
91..114    24 B    RecipientId (Queue-ID)
115..117   3 B     "ACK"
118        1 B     0x20   (Space)
119        1 B     len    (msgId-Laenge, z.B. 0x18 = 24)
120..143   24 B    msgId  (aus dem empfangenen MSG)
---------  ------  ------
Total:     144 B   Typische ACK-Transmission
```

### Client-Code (wie ACK gesendet wird)

```haskell
-- Client.hs:1024-1029
ackSMPMessage c rpKey rId msgId =
  sendSMPCommand c NRMBackground (Just rpKey) rId (ACK msgId) >>= \case
    OK      -> return ()
    cmd@MSG {} -> liftIO $ writeSMPMessage c rId cmd   -- naechste MSG direkt!
    r       -> throwE $ unexpectedResponse r
```

Der Client sendet `ACK msgId` mit:
- `rpKey` = RcvPrivateAuthKey (fuer Signatur)
- `rId` = RecipientId / QueueId
- `NRMBackground` = Network Request Mode (kein Timeout-Reset)

---

## 4. ACK Response: OK oder naechste MSG?

### Beide Faelle existieren. Die Logik steht in `acknowledgeMsg`:

```haskell
-- Server.hs:1779-1800 (gekuerzt)
acknowledgeMsg msgId q qr =
  ...
  atomically (getDelivered sub) >>= \case
    Just (st, ts) -> do
      case st of
        ProhibitSub -> do                          -- GET-Modus
          tryDelMsg ms q msgId                     -- Loesche MSG
          pure ok                                  -- -> Antwort: OK

        _ -> do                                    -- SUB-Modus (normal)
          (deletedMsg_, msg_) <- tryDelPeekMsg ms q msgId   -- Loesche + Peek
          forM_ msg_ $ \msg -> do
            ts' <- getSystemSeconds
            atomically $ setDelivered sub msg ts'  -- Markiere naechste als delivered
          pure (corrId, entId, maybe OK (MSG . encryptMsg qr) msg_)
          --                   ^^^^^    ^^^^^^^^^^^^^^^^^^^^^^^^^^^
          --                   Kein MSG -> OK    Naechste MSG -> MSG
```

### Fall 1: ACK-Response = `OK`

Tritt ein wenn:
- **Queue ist leer** nach dem Loeschen der geACKten Nachricht (`msg_ = Nothing`)
- **GET-Modus** (ProhibitSub) -- hier immer OK, unabhaengig von Queue-Inhalt

Wire-Format der OK-Response:
```
"OK"  (2 Bytes, kein weiterer Payload)
```

### Fall 2: ACK-Response = `MSG` (naechste Nachricht)

Tritt ein wenn:
- **SUB-Modus** (normale Subscription)
- Nach Loeschen der geACKten MSG ist eine **weitere MSG in der Queue** (`msg_ = Just msg`)

Der Server:
1. Loescht die geACKte MSG (`tryDelPeekMsg`)
2. Peek auf naechste MSG (atomar in derselben Operation)
3. Setzt `delivered = Just (nextMsgId, ts')` fuer die naechste MSG
4. Antwortet mit `MSG nextRcvMessage` statt `OK`

Wire-Format: Identisch mit einer normalen MSG-Delivery (siehe Abschnitt 1).

### Zusammenfassung ACK-Response

| Situation | Sub-Modus | Response |
|-----------|-----------|----------|
| Queue leer nach ACK | SUB | `OK` |
| Naechste MSG vorhanden | SUB | `MSG <nextRcvMessage>` |
| Beliebig | GET (ProhibitSub) | `OK` (immer) |

### Client-seitige Behandlung

```haskell
-- Client.hs:1026-1029
sendSMPCommand c NRMBackground (Just rpKey) rId (ACK msgId) >>= \case
  OK         -> return ()                              -- Queue leer oder GET-Modus
  cmd@MSG {} -> liftIO $ writeSMPMessage c rId cmd     -- Naechste MSG -> in Queue schreiben
  r          -> throwE $ unexpectedResponse r          -- Unerwartete Antwort
```

Bei `MSG`-Antwort wird die naechste Nachricht direkt in die interne Message-Queue
des Clients geschrieben (`writeSMPMessage`) -- ohne erneutes SUB oder GET.

---

## 5. Relevanz fuer den Bug (Kontext)

Wenn eine ConnInfo-MSG empfangen aber **nicht geACKt** wird:

1. `Sub.delivered` bleibt `Just (connInfoMsgId, ts)`
2. Server blockiert alle weiteren MSG-Deliveries auf dieser Queue
3. Neue Nachrichten stauen sich im Server-Store
4. Der Absender sieht keine Zustellungs-Bestaetigung
5. Die Connection bleibt effektiv "tot"

**Korrekte Reihenfolge:**
```
Client empfaengt MSG (mit msgId=X)
  -> Verarbeitet ConnInfo
  -> Sendet ACK X
  -> Erhaelt OK oder naechste MSG
  -> Queue ist wieder frei fuer Delivery
```

---

## Quell-Referenzen

| Datei | Zeilen | Inhalt |
|-------|--------|--------|
| `Protocol.hs` | 555 | `ACK :: MsgId -> Command Recipient` |
| `Protocol.hs` | 702, 718-722 | `MSG :: RcvMessage -> BrokerMsg`, `RcvMessage` |
| `Protocol.hs` | 1449 | `type MsgId = ByteString` |
| `Protocol.hs` | 1692 | ACK encoding |
| `Protocol.hs` | 1832-1833 | MSG encoding |
| `Protocol.hs` | 1855-1859 | MSG decoding |
| `Protocol.hs` | 2190-2192 | Transmission encoding |
| `Protocol.hs` | 503-512 | Authorization encoding |
| `Server.hs` | 1779-1808 | `acknowledgeMsg` (vollstaendig) |
| `Server.hs` | 1883-1945 | `tryDeliverMessage` + Blocking-Logik |
| `Server/Env/STM.hs` | 420-423 | `Sub` mit `delivered` TVar |
| `Client.hs` | 1024-1029 | `ackSMPMessage` Client-seitig |
| `Encoding.hs` | 100-101 | ByteString Length-Prefix Encoding |
| `Encoding.hs` | 124-129 | Tail Encoding (kein Prefix) |
