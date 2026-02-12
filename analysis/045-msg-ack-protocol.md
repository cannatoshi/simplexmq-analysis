# Auftrag 45f — SMP MSG/ACK Protocol Analysis

## 1. ACK nach MSG: Wo steckt die msgId im MSG-Frame?

### Kurzantwort

Die `msgId` ist das **erste Feld nach dem Kommando-Tag `"MSG"`**, kodiert als
length-prefixed ByteString (1 Byte Laenge + 24 Bytes Daten). Im vollstaendigen
Transmission-Frame liegt sie nach `authorization | sessionId | corrId | queueId | "MSG" SP`.

### MSG-Frame Struktur (Server -> Recipient)

Das SMP-Protokoll definiert den MSG-BrokerMsg so (Protocol.hs:1032-1033, protocol spec line 1033):

```abnf
message = %s"MSG" SP msgId encryptedRcvMsgBody
msgId   = length 24*24OCTET          ; 1 Byte Length-Prefix + 24 Bytes random
```

#### Encoding im Code

**Protocol.hs:1832-1833** — MSG encoding:
```haskell
MSG RcvMessage {msgId, msgBody = EncRcvMsgBody body} ->
    e (MSG_, ' ', msgId, Tail body)
```

**Protocol.hs:1855-1859** — MSG parsing:
```haskell
MSG_ -> do
    msgId <- _smpP          -- space + length-prefixed ByteString (24 bytes)
    MSG . RcvMessage msgId <$> bodyP
  where
    bodyP = EncRcvMsgBody . unTail <$> smpP
```

#### Vollstaendiger MSG-Transmission auf dem Wire

```
Offset  Feld                        Groesse     Kodierung
------  --------------------------  ----------  ----------------------------------
0       transmissionCount           1 Byte      = 0x01
1       originalLength              2 Bytes     Word16 big-endian
3       authenticator               1+N Bytes   length-prefixed (0 = leer, fuer Server->Client)
?       sessionId                   1+32 Bytes  length-prefixed (oder impliziert)
?       corrId                      1+N Bytes   length-prefixed ByteString (0 fuer NoCorrId bei push)
?       entityId (queueId)          1+24 Bytes  length-prefixed ByteString (RecipientId)
?       "MSG"                       3 Bytes     ASCII literal
?       SP                          1 Byte      0x20
?       msgId                       1+24 Bytes  length-prefixed: 0x18 + 24 random Bytes
?       encryptedRcvMsgBody         Rest        Tail (kein Length-Prefix)
```

**Schluessel-Offsets relativ zum Command-Body** (nach corrId + entityId):

| Offset | Laenge | Inhalt |
|--------|--------|--------|
| 0 | 3 | `"MSG"` Tag |
| 3 | 1 | Space `0x20` |
| 4 | 1 | Length-Byte `0x18` (= 24) |
| 5 | 24 | **msgId** — 24 Bytes kryptographisch zufaellig |
| 29 | 16 | Auth-Tag (msgId wird als Nonce fuer die Server-Verschluesselung genutzt) |
| 45 | Rest | encryptedRcvMsgBody (server-verschluesselter, gepaddeter rcvMsgBody) |

### MsgId Format-Details

- **Typ**: `type MsgId = ByteString` (Protocol.hs:1449)
- **Laenge**: Exakt 24 Bytes (192 Bit) kryptographisch starke Zufallsbytes
- **Generiert vom**: Server (nicht vom Client)
- **Doppelverwendung**: Dient gleichzeitig als Nonce fuer die `cbEncryptMaxLenBS`-Verschluesselung
  des `rcvMsgBody` (Protocol.hs:2024):
  ```haskell
  encrypt body = RcvMessage msgId' . EncRcvMsgBody $
      C.cbEncryptMaxLenBS (rcvDhSecret qr) (C.cbNonce msgId') body
  ```
- **Wire-Encoding**: Standard SMP `Encoding ByteString` = 1 Byte Laengenprefx (`0x18`) + 24 Bytes Payload (Encoding.hs:101)

### RcvMessage Datenstruktur

```haskell
data RcvMessage = RcvMessage        -- Protocol.hs:718-722
  { msgId   :: MsgId,               -- 24 Bytes
    msgBody :: EncRcvMsgBody        -- server-verschluesselt
  }
```

---

## 2. Blockiert fehlendes ACK die naechste MSG-Delivery?

### Kurzantwort: **Ja, definitiv.**

Ein ungeACKtes MSG blockiert die naechste MSG-Delivery auf derselben Queue. Dies ist ein fundamentales Design-Prinzip des SMP-Protokolls.

### Beweis aus dem Server-Code

#### 2a. tryDeliverMessage prueft `delivered` TVar

**Server.hs:1891-1914** — `tryDeliverMessage` (aufgerufen nach SEND):
```haskell
tryDeliverMessage :: Message -> IO ()
tryDeliverMessage msg =
    getSubscribedClient rId (queueSubscribers subscribers)
      $>>= deliverToSub
      >>= mapM_ forkDeliver
  where
    deliverToSub rcv = do
      ts <- getSystemSeconds
      atomically $
        readTVar rcv
          $>>= \rc@Client {subscriptions = subs, sndQ = sndQ'} -> TM.lookup rId subs
          $>>= \s@Sub {subThread, delivered} -> case subThread of
            ProhibitSub -> pure Nothing
            ServerSub st -> readTVar st >>= \case
              NoSub ->
                readTVar delivered >>= \case
                  Just _ -> pure Nothing   -- *** BLOCKIERT: bereits etwas "delivered" ***
                  Nothing -> ...           -- nur wenn Nothing: deliver
```

Die entscheidende Zeile ist Server.hs:1914:
```haskell
Just _ -> pure Nothing -- if a message was already delivered, should not deliver more
```

**Wenn `delivered` auf `Just (msgId, ts)` steht (d.h. eine MSG wurde zugestellt aber noch nicht geACKt), wird KEINE weitere Nachricht zugestellt.**

#### 2b. setDelivered setzt den Block

**Server.hs:2028-2031**:
```haskell
setDelivered :: Sub -> Message -> RoundedSystemTime -> STM ()
setDelivered Sub {delivered} msg !ts = do
    let !msgId = messageId msg
    writeTVar delivered $ Just (msgId, ts)
```

`setDelivered` wird aufgerufen bei:
- **SUB** (Server.hs:1629): `atomically $ setDelivered sub msg ts` — sofort nach Subscription wird die erste Nachricht delivered + `delivered`-TVar gesetzt
- **GET** (Server.hs:1686): `atomically $ setDelivered s msg ts` — bei explizitem GET
- **ACK-Response** mit naechster MSG (Server.hs:1799): `atomically $ setDelivered sub msg ts'` — nachdem ACK die alte Nachricht loescht, wird die naechste sofort delivered

#### 2c. acknowledgeMsg hebt den Block auf

**Server.hs:1779-1801** — `acknowledgeMsg`:
```haskell
acknowledgeMsg :: MsgId -> StoreQueue s -> QueueRec -> M s (Transmission BrokerMsg)
acknowledgeMsg msgId q qr =
    liftIO (TM.lookupIO entId $ subscriptions clnt) >>= \case
      Nothing -> pure $ err NO_MSG
      Just sub ->
        atomically (getDelivered sub) >>= \case
          Just (st, ts) -> do
            ...
            case st of
              ProhibitSub -> do                           -- GET-Modus
                deletedMsg_ <- tryDelMsg ms q msgId       -- Nachricht loeschen
                pure ok
              _ -> do                                     -- SUB-Modus
                (deletedMsg_, msg_) <- tryDelPeekMsg ms q msgId  -- Loeschen + Peek
                forM_ msg_ $ \msg -> do                   -- Naechste Nachricht?
                  ts' <- getSystemSeconds
                  atomically $ setDelivered sub msg ts'   -- Sofort delivered setzen
                pure (corrId, entId, maybe OK (MSG . encryptMsg qr) msg_)
          _ -> pure $ err NO_MSG
```

#### 2d. getDelivered prueft die msgId-Uebereinstimmung

**Server.hs:1803-1808**:
```haskell
getDelivered :: Sub -> STM (Maybe (ServerSub, RoundedSystemTime))
getDelivered Sub {delivered, subThread} = do
    readTVar delivered $>>= \(msgId', ts) ->
      if msgId == msgId' || B.null msgId    -- exakte ID oder leere ID (= ACK any)
        then writeTVar delivered Nothing $> Just (subThread, ts)
        else pure Nothing                   -- Mismatch -> Nothing -> ERR NO_MSG
```

### Zusammenfassung des Blockierungs-Mechanismus

```
                    ┌──────────────────────────┐
                    │   delivered = Nothing     │ ← Queue bereit
                    └────────────┬─────────────┘
                                 │
                    SUB/GET/ACK+next msg
                                 │
                    ┌────────────▼─────────────┐
                    │ delivered = Just(msgId,ts)│ ← BLOCKIERT
                    └────────────┬─────────────┘
                                 │
                    Client sendet ACK msgId
                                 │
                    ┌────────────▼─────────────┐
                    │   delivered = Nothing     │ ← Frei fuer naechste MSG
                    └──────────────────────────┘
```

**Pro Queue gilt: Maximal eine MSG ist gleichzeitig "in flight" (delivered, ungeACKt).**

### Was passiert bei ConnInfo MSG ohne ACK?

Wenn eine ConnInfo-MSG (oder jede andere MSG) delivered wird und der Client kein ACK sendet:

1. Die `delivered` TVar bleibt auf `Just (msgId, ts)`
2. Jeder folgende `tryDeliverMessage`-Aufruf (getriggert durch SEND von einem Sender) prueft `delivered` und findet `Just _` -> **keine Zustellung**
3. Die Nachrichten stauen sich im Message-Store
4. Erst nach einem ACK (oder einer neuen SUB, die `delivered` auf `Nothing` resetzt — Server.hs:1620) wird die naechste Nachricht zugestellt
5. Der Server hat ein Expiration-Timeout: nicht zugestellte/nicht geACKte Nachrichten werden nach `messageExpiration` geloescht

---

## 3. ACK Wire-Format: Konkretes Beispiel

### ACK-Command Encoding

**Protocol.hs:555, 1692** — Definition und Encoding:
```haskell
ACK :: MsgId -> Command Recipient          -- Typ-Definition
ACK msgId -> e (ACK_, ' ', msgId)          -- Encoding
```

### Vollstaendiger ACK-Frame auf dem Wire

Ein ACK vom Client an den Server hat diese Struktur:

```
┌─────────────────────────────────────────────────────────────────────┐
│                     SMP Transport Block (16384 Bytes)               │
├─────────┬───────────────────────────────────────────────────────────┤
│ Feld    │ Bytes                                                     │
├─────────┼───────────────────────────────────────────────────────────┤
│ txCount │ 0x01                                           (1 Byte)   │
│ origLen │ Word16 BE der Laenge des folgenden Inhalts     (2 Bytes)  │
│ auth    │ length-prefixed Signatur/Authenticator         (variabel) │
│ payload │ [sessionId] corrId entityId "ACK" SP msgId     (variabel) │
│ padding │ Nullbytes bis Blockgroesse 16384               (Rest)     │
└─────────┴───────────────────────────────────────────────────────────┘
```

### Konkretes Byte-Level Beispiel

Angenommen:
- **Signaturalgorithmus**: Ed25519 (64 Bytes Signatur)
- **SessionId**: 32 Bytes (impliziert bei neueren Versionen, sonst explizit)
- **CorrId**: 24 Bytes (= CbNonce, kryptographisch zufaellig)
- **QueueId** (RecipientId): 24 Bytes
- **MsgId**: 24 Bytes (die vom Server generierte ID aus der MSG)

#### Ohne Batching, mit Ed25519-Signatur

```
Byte-Offset  Laenge  Inhalt                          Beschreibung
-----------  ------  ------------------------------  ---------------------------
0            1       0x01                            Transmission-Count = 1
1            2       0x00 0x7B (= 123)              Original-Length
3            1       0x40 (= 64)                    Auth-Length-Prefix
4            64      <Ed25519-Signatur>              sign(privateKey, sessId ++ corrId ++ entityId ++ "ACK" SP msgId)
68           1       0x18 (= 24)                    CorrId-Length-Prefix
69           24      <CorrId-Bytes>                  24 Bytes kryptographisch zufaelliger CbNonce
93           1       0x18 (= 24)                    EntityId-Length-Prefix
94           24      <QueueId-Bytes>                 RecipientId (24 Bytes)
118          3       0x41 0x43 0x4B                  "ACK" (ASCII)
121          1       0x20                            Space
122          1       0x18 (= 24)                    MsgId-Length-Prefix
123          24      <MsgId-Bytes>                   Exakt die 24 Bytes aus dem MSG-Frame
147          ...     0x00 ...                        Padding bis 16384 Bytes
```

**Gesamter signierter Bereich** (was die Signatur abdeckt):
```
sessionId(32) ++ corrId(1+24) ++ entityId(1+24) ++ "ACK"(3) ++ SP(1) ++ msgId(1+24)
= 32 + 25 + 25 + 3 + 1 + 25 = 111 Bytes
```

#### Mit X25519 Authenticated Encryption (v7+)

Bei v7+ Servern wird statt Signatur ein `CbAuthenticator` verwendet (32 Bytes):

```
Byte-Offset  Laenge  Inhalt                          Beschreibung
-----------  ------  ------------------------------  ---------------------------
0            1       0x01                            Transmission-Count
1            2       0x00 0x5B (= 91)               Original-Length
3            1       0x20 (= 32)                    Auth-Length-Prefix
4            32      <CbAuthenticator>               cbAuthenticate(serverPubKey, clientPrivKey, nonce, data)
36           1       0x18 (= 24)                    CorrId-Length-Prefix
37           24      <CorrId = CbNonce>              Gleichzeitig Nonce fuer Authentifizierung
61           1       0x18 (= 24)                    EntityId-Length-Prefix
62           24      <RecipientId>                   Queue-ID des Empfaengers
86           3       0x41 0x43 0x4B                  "ACK"
89           1       0x20                            Space
90           1       0x18 (= 24)                    MsgId-Length-Prefix
91           24      <MsgId>                         24 Bytes aus empfangener MSG
115          ...     0x00 ...                        Padding bis 16384
```

### Client-Code der den ACK sendet

**Client.hs:1024-1029** — `ackSMPMessage`:
```haskell
ackSMPMessage :: SMPClient -> RcvPrivateAuthKey -> QueueId -> MsgId -> ExceptT SMPClientError IO ()
ackSMPMessage c rpKey rId msgId =
    sendSMPCommand c NRMBackground (Just rpKey) rId (ACK msgId) >>= \case
      OK -> return ()                -- Server hat geACKt, Nachricht geloescht
      cmd@MSG {} -> liftIO $         -- Server hat gleichzeitig die naechste MSG geschickt
          writeSMPMessage c rId cmd
      r -> throwE $ unexpectedResponse r
```

**Beachte**: Der ACK wird immer im `NRMBackground`-Modus gesendet (nicht blockierend).

### Transmission-Aufbau im Detail

**Client.hs:1329-1335** — `mkTransmission_`:
```haskell
mkTransmission_ c nonce_ (entityId, pKey_, command) = do
    nonce@(C.CbNonce corrId) <- maybe (atomically $ C.randomCbNonce clientCorrId) pure nonce_
    let TransmissionForAuth {tForAuth, tToSend} =
            encodeTransmissionForAuth thParams (CorrId corrId, entityId, command)
        auth = authTransmission (thAuth thParams) (useServiceAuth command) pKey_ nonce tForAuth
    r <- mkRequest (CorrId corrId)
    pure ((,tToSend) <$> auth, r)
```

**Protocol.hs:2190-2192** — `encodeTransmission_`:
```haskell
encodeTransmission_ v (CorrId corrId, queueId, command) =
    smpEncode (corrId, queueId) <> encodeProtocol v command
```

Also konkret fuer ACK:
```
tToSend = smpEncode corrId        -- 1 + 24 Bytes
       <> smpEncode queueId       -- 1 + 24 Bytes
       <> encodeProtocol v (ACK msgId)  -- "ACK" + " " + (1+24) = 28 Bytes
```

### Server-Antwort auf ACK

Zwei moegliche Antworten (Server.hs:1788-1800):

1. **OK** — Keine weiteren Nachrichten in der Queue
2. **MSG encMsg** — Die naechste Nachricht wird sofort mit der ACK-Antwort mitgeliefert
   (Piggybacking: spart einen Roundtrip)

---

## Quelldateien-Referenz

| Datei | Relevante Zeilen | Inhalt |
|-------|-----------------|--------|
| `src/Simplex/Messaging/Protocol.hs` | 555, 718-722, 1449, 1692, 1832-1833, 1855-1859, 2190-2192 | MSG/ACK Typen und Encoding |
| `src/Simplex/Messaging/Server.hs` | 1469, 1629, 1779-1828, 1891-1945, 2028-2031 | ACK-Handling, Delivery-Blocking |
| `src/Simplex/Messaging/Client.hs` | 1024-1029, 1329-1335, 1352-1370 | ACK senden, Transmission bauen |
| `src/Simplex/Messaging/Encoding.hs` | 99-104 | ByteString Length-Prefix Encoding |
| `src/Simplex/Messaging/Server/Env/STM.hs` | 503-512 | Sub/delivered TVar Initialisierung |
| `protocol/simplex-messaging.md` | 621-632, 1033-1049, 807-814 | Protokoll-Spezifikation |
