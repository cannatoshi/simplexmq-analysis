# KEY / SKEY Command Wire-Format Analysis

## 1. Wire-Format: Wie wird der KEY Command aufgebaut?

### Transmission-Frame

Das allgemeine SMP-Transmission-Format ist:

```
<signature> <corrId> <queueId> <command>
```

Für KEY konkret:

```
<rcvSignature> <corrId> <recipientId> KEY <sndPublicAuthKey>
```

Für die Sender-Variante SKEY:

```
<sndSignature> <corrId> <senderId> SKEY <sndPublicAuthKey>
```

### Encoding (Protocol.hs:1685-1696)

```haskell
KEY k  -> e (KEY_,  ' ', k)
SKEY k -> e (SKEY_, ' ', k)
```

Die Command-Tags werden als ASCII-Strings kodiert (Protocol.hs:966-967):

```haskell
KEY_  -> "KEY"
SKEY_ -> "SKEY"
```

Der `SndPublicAuthKey` ist ein `C.APublicAuthKey` (Protocol.hs:1434) und wird als X509-kodierter Public Key mit Length-Prefix serialisiert.

### Vollständiges Wire-Format (Bytes)

```
[signature_bytes] [corrId_4bytes] [recipientId_24bytes] KEY [x509_encoded_public_key]
```

### Zwei Varianten

| Command | Party     | Definition (Protocol.hs:548,560) |
|---------|-----------|----------------------------------|
| `KEY`   | Recipient | `KEY :: SndPublicAuthKey -> Command Recipient` |
| `SKEY`  | Sender    | `SKEY :: SndPublicAuthKey -> Command Sender` |

- **KEY** wird vom Empfänger über seine `recipientId` gesendet
- **SKEY** wird vom Sender über seine `senderId` gesendet (für den Fall, dass der Sender seinen eigenen Key registrieren kann, z.B. bei Queue-Wechsel)

## 2. Welcher Key wird registriert?

**Ja, es ist der `sndPublicAuthKey` aus der SMPConfirmation.**

Die `SMPConfirmation`-Datenstruktur (Agent/Protocol.hs:758-768):

```haskell
data SMPConfirmation = SMPConfirmation
  { senderKey :: Maybe SndPublicAuthKey,  -- <-- dieser Key
    e2ePubKey :: C.PublicKeyX25519,
    connInfo :: ConnInfo,
    smpReplyQueues :: [SMPQueueInfo],
    smpClientVersion :: VersionSMPC
  }
```

Der Ablauf (Agent.hs:1530-1533, 3196-3202):

1. Empfänger erhält die Confirmation mit `senderKey`
2. `AcceptedConfirmation` extrahiert den `senderKey`
3. `ICAllowSecure` wird enqueuet mit `rcvId` und `senderKey`
4. `secureSMPQueue` sendet `KEY senderKey` an den Server

Der Key-Typ ist `SndPublicAuthKey = C.APublicAuthKey` (Protocol.hs:1434) — der Public Key, mit dem der Sender zukünftige SEND-Befehle autorisiert.

**Zweck:** Nach dem KEY-Command verifiziert der Server bei jedem SEND, dass es mit dem zugehörigen Private Key signiert wurde. Vor KEY kann jeder (auch unautorisiert) SEND-Nachrichten schicken.

## 3. Signierung: Wird KEY mit rcvPrivateKey signiert?

**Ja, KEY wird mit dem `rcvPrivateKey` (RcvPrivateAuthKey) signiert — genau wie SUB.**

Client-Seite (Client.hs:919-923):

```haskell
-- | Secure the SMP queue by adding a sender public key.
secureSMPQueue :: SMPClient -> NetworkRequestMode
               -> RcvPrivateAuthKey -> RecipientId -> SndPublicAuthKey
               -> ExceptT SMPClientError IO ()
secureSMPQueue c nm rpKey rId senderKey =
    okSMPCommand (KEY senderKey) c nm rpKey rId
```

- `rpKey` = **RcvPrivateAuthKey** (Empfänger-Privatschlüssel)
- `rId` = **RecipientId** (Empfänger-Queue-ID)

Server-seitige Verifikation (Server.hs:1236-1237):

```haskell
vc SRecipient SUB = verifyQueue $ \q -> verifiedWithKeys $ recipientKeys (snd q)
vc SRecipient _   = verifyQueue $ \q -> verifiedWithKeys $ recipientKeys (snd q)
```

Alle Recipient-Commands (KEY eingeschlossen) werden gegen die `recipientKeys` der Queue verifiziert. Der Wildcard-Match `SRecipient _` fängt KEY, NKEY, OFF, DEL, ACK, GET und alle anderen Recipient-Commands ab.

### SKEY-Signierung (Sender-Variante)

Für SKEY (Client.hs:927-928):

```haskell
secureSndSMPQueue :: SMPClient -> NetworkRequestMode
                  -> SndPrivateAuthKey -> SenderId -> SndPublicAuthKey
                  -> ExceptT SMPClientError IO ()
secureSndSMPQueue c nm spKey sId senderKey =
    okSMPCommand (SKEY senderKey) c nm spKey sId
```

SKEY wird mit dem **SndPrivateAuthKey** signiert und über die **SenderId** adressiert. Die Verifikation erfolgt über `verifySecure` (Server.hs:1239).

## 4. Server-Antwort

**OK bei Erfolg.**

Server-Handler (Server.hs:1470):

```haskell
KEY sKey -> withQueue $ \q _ ->
    either err (corrId,entId,) <$> secureQueue_ q sKey
```

Die `secureQueue_`-Funktion (Server.hs:1561-1564):

```haskell
secureQueue_ :: StoreQueue s -> SndPublicAuthKey -> M s (Either ErrorType BrokerMsg)
secureQueue_ q sKey = do
  liftIO (secureQueue (queueStore ms) q sKey)
    $>> (asks serverStats >>= incStat . qSecured) $> Right OK
```

**Antwort-Transmission:** `<corrId> <recipientId> OK`

### Fehlerfälle (aus Tests, ServerTests.hs:208-221):

| Szenario | Antwort |
|----------|---------|
| Falsche Signatur | `ERR AUTH` |
| Falsche Entity-ID (senderId statt recipientId) | `ERR AUTH` |
| Zweiter KEY mit gleichem Public Key | `OK` (idempotent) |
| Zweiter KEY mit anderem Public Key | `ERR AUTH` |

## 5. KEY vor oder nach HELLO?

**KEY muss VOR HELLO gesendet werden.**

Der Code in `ICDuplexSecure` (Agent.hs:1549-1551) zeigt die Reihenfolge:

```haskell
ICDuplexSecure _rId senderKey -> ... $ \(DuplexConnection cData (rq :| _) (sq :| _)) -> do
  secure rq senderKey                                                    -- 1. KEY
  void $ enqueueMessage c cData sq SMP.MsgFlags {notification = True} HELLO  -- 2. HELLO
```

1. **Erst** `secure rq senderKey` → sendet `KEY senderKey` an den Server
2. **Dann** `enqueueMessage ... HELLO` → sendet HELLO-Nachricht

### Warum diese Reihenfolge?

- KEY sichert die Queue ab: Danach akzeptiert der Server nur noch SEND-Befehle, die mit dem zugehörigen Private Key signiert sind
- HELLO ist eine reguläre Nachricht (über SEND), die bereits mit dem Sender-Key signiert sein muss
- Würde HELLO vor KEY gesendet, wäre die Queue noch unsecured und könnte von Dritten missbraucht werden

### Bei nur-Empfänger-Verbindungen (Agent.hs:1530-1533):

```haskell
RcvConnection cData rq -> do
  mapM_ (secure rq) senderKey          -- KEY senden (falls senderKey vorhanden)
  mapM_ (connectReplyQueues ...) ...    -- Dann Reply-Queues verbinden
```

Auch hier wird KEY zuerst gesendet, bevor weitere Kommunikation stattfindet.

## Zusammenfassung

```
Ablauf:
                    Recipient                     Server                      Sender
                        |                           |                           |
                        |  KEY <sndPublicAuthKey>   |                           |
                        |  (signed with rcvPrivKey) |                           |
                        |-------------------------->|                           |
                        |         OK                |                           |
                        |<--------------------------|                           |
                        |                           |                           |
                        |  HELLO (via SEND)         |                           |
                        |  (über Sender-Queue)      |  SEND "HELLO"            |
                        |                           |<--(jetzt mit sndPrivKey)--|
                        |                           |                           |
```

| Aspekt | Detail |
|--------|--------|
| Wire-Format | `<sig> <corrId> <recipientId> KEY <x509_pubkey>` |
| Registrierter Key | `sndPublicAuthKey` aus SMPConfirmation |
| Signierung | Mit `rcvPrivateKey` (wie SUB) |
| Server-Antwort | `OK` bei Erfolg, `ERR AUTH` bei Fehler |
| Reihenfolge | KEY **vor** HELLO (zwingend) |
