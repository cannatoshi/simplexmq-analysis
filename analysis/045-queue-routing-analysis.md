# Auftrag 45 - Queue-Routing-Analyse: Auf welcher Queue sendet die App?

## Kurzantwort

**Die App (Alice) sendet auf Q_B (Bobs Reply Queue).** Es gibt keine dritte Queue.

Alices `SndQueue` ist lediglich ein lokaler Datensatz mit Credentials/Adresse, der auf **dieselbe physische SMP-Queue** zeigt, die Bob als seine `RcvQueue` (Q_B) erstellt hat. Auf dem SMP-Server existiert nur eine einzige Queue - Alice sieht sie als "Send Queue" (via `sndId`), Bob sieht sie als "Receive Queue" (via `rcvId`).

---

## 1. ConnInfo Tag 'I' - Was steckt drin?

### Typdefinition

```haskell
-- src/Simplex/Messaging/Agent/Protocol.hs:374
type ConnInfo = ByteString   -- komplett opak!
```

### Die zwei AgentMessage-Varianten

```haskell
-- src/Simplex/Messaging/Agent/Protocol.hs:826-841
data AgentMessage
  = AgentConnInfo ConnInfo                              -- Tag 'I'
  | AgentConnInfoReply (NonEmpty SMPQueueInfo) ConnInfo  -- Tag 'D'
  | AgentRatchetInfo ByteString                         -- Tag 'R'
  | AgentMessage APrivHeader AMessage                   -- Tag 'M'

-- Serialisierung:
AgentConnInfo cInfo        -> smpEncode ('I', Tail cInfo)
AgentConnInfoReply qs cInfo -> smpEncode ('D', qs, Tail cInfo)
```

### Ergebnis: Tag 'I' enthaelt NUR Profildaten

| Tag | Typ | Inhalt |
|-----|-----|--------|
| `'I'` | `AgentConnInfo` | **Nur** opakes ByteString (Profil/Name). **Keine** Queue-Adresse. |
| `'D'` | `AgentConnInfoReply` | Queue-Adressen (`NonEmpty SMPQueueInfo`) **UND** ConnInfo. |

**Tag 'I'** wird von der initiierenden Partei (Alice) beim Bestaetigen verwendet (`enqueueConfirmation`, `Agent.hs:3290-3293`). Es enthaelt **ausschliesslich** das, was die Client-Applikation als ConnInfo mitgibt - typischerweise Profilname/Identitaet.

**Tag 'D'** wird von der akzeptierenden Partei (Bob) im Duplex-Handshake (v2) verwendet (`mkAgentConfirmation`, `Agent.hs:3283-3288`). Hier stecken die Queue-Adressen drin, auf denen Alice spaeter senden soll.

### Wo Tag 'I' vs 'D' erzeugt wird

```haskell
-- Tag 'D': Bob sendet Queue-Info + ConnInfo
-- Agent.hs:3283-3288
mkAgentConfirmation c nm cData rq_ sq srv connInfo subMode = do
  (qInfo, service) <- case rq_ of
    Nothing -> createReplyQueue c nm cData sq subMode srv
    Just rq  -> pure (SMPQueueInfo v $ rcvSMPQueueAddress rq, ...)
  pure (AgentConnInfoReply (qInfo :| []) connInfo, service)
  --     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  --     Tag 'D' mit Queue-Adresse UND ConnInfo

-- Tag 'I': Alice sendet NUR ConnInfo
-- Agent.hs:3290-3293
enqueueConfirmation c cData sq connInfo e2eEncryption_ = do
  storeConfirmation c cData sq e2eEncryption_ $ AgentConnInfo connInfo
  --                                             ^^^^^^^^^^^^^^^^^
  --                                             Tag 'I' - NUR ConnInfo, keine Queue
```

---

## 2. DuplexConnection Architektur

### Typdefinition

```haskell
-- src/Simplex/Messaging/Agent/Store.hs:290-295
data Connection (d :: ConnType) where
  DuplexConnection :: ConnData -> NonEmpty RcvQueue -> NonEmpty SndQueue -> Connection CDuplex
  --                               ^^^^^^^^^^^^^^^^    ^^^^^^^^^^^^^^^^
  --                               Empfangs-Queues     Sende-Queues
```

### Was ist ein SndQueue?

```haskell
-- Store.hs:163-196
data StoredSndQueue = SndQueue
  { server      :: SMPServer,          -- Ziel-SMP-Server
    sndId       :: SMP.SenderId,       -- Sender-ID auf dem SMP-Server
    sndPrivateKey :: SndPrivateAuthKey, -- Authentifizierungs-Key
    e2eDhSecret :: C.DhSecretX25519,   -- E2E-Verschluesselung
    ... }
```

### Was ist ein RcvQueue?

```haskell
-- Store.hs:68-105
data StoredRcvQueue = RcvQueue
  { server      :: SMPServer,
    rcvId       :: SMP.RecipientId,    -- Empfaenger-ID (zum Subscriben/GET)
    sndId       :: SMP.SenderId,       -- Sender-ID (wird an Sender weitergegeben)
    rcvPrivateKey :: RcvPrivateAuthKey,
    e2ePrivKey  :: C.PrivateKeyX25519,
    ... }
```

### Entscheidende Erkenntnis: SndQueue und RcvQueue sind DIESELBE Queue

Auf dem SMP-Server existiert **eine** Queue mit zwei IDs:
- `rcvId` (RecipientId) - fuer den Empfaenger zum Subscriben/GET
- `sndId` (SenderId) - fuer den Sender zum SEND

```
SMP-Server Queue
+------------------+
| rcvId = "abc123" |  <-- Bob nutzt diese ID zum Subscriben (SUB/GET)
| sndId = "xyz789" |  <-- Alice nutzt diese ID zum Senden (SEND)
+------------------+
         |
Bob sieht: RcvQueue { rcvId="abc123", sndId="xyz789" }
Alice sieht: SndQueue { sndId="xyz789" }
```

Die Funktion `rcvSMPQueueAddress` exportiert genau die Sender-Sicht:

```haskell
-- Store.hs:123-125
rcvSMPQueueAddress :: RcvQueue -> SMPQueueAddress
rcvSMPQueueAddress RcvQueue {server, sndId, e2ePrivKey, queueMode} =
  SMPQueueAddress server sndId (C.publicKey e2ePrivKey) queueMode
--                       ^^^^^
--                       Bobs sndId wird zu Alices senderId
```

---

## 3. Wo sendet Alice A_MSG hin?

### Vollstaendige Send-Kette

```
Alice: sendAgentMessage(sq)
  |
  v
Client.hs:1799-1803  sendAgentMessage
  SndQueue { server, sndId, sndPrivateKey }
  |
  +--> agentCbEncrypt sq msg
  +--> sendOrProxySMPMessage c ... server ... sndId ... msg
         |
         v
  Client.hs:1076-1086  sendOrProxySMPMessage
         |
         +--> sendSMPMessage smp nm spKey sndId flags msg
                |
                v
         Client.hs:1011-1015  sendSMPMessage
                sendSMPCommand c nm spKey sndId (SEND flags msg)
                --                        ^^^^^  ^^^^
                --                        Entity-ID = Bobs sndId
                --                        Command = SMP SEND
```

### Der entscheidende Code

```haskell
-- Client.hs:1799-1803
sendAgentMessage :: AgentClient -> SndQueue -> MsgFlags -> ByteString -> AM (Maybe SMPServer)
sendAgentMessage c sq@SndQueue {userId, server, connId, sndId, sndPrivateKey} msgFlags agentMsg = do
  let clientMsg = SMP.ClientMessage SMP.PHEmpty agentMsg
  msg <- agentCbEncrypt sq Nothing $ smpEncode clientMsg
  sendOrProxySMPMessage c NRMBackground userId server connId "<MSG>" (Just sndPrivateKey) sndId msgFlags msg
  --                                          ^^^^^^                                      ^^^^^
  --                                          Bobs Server                                  Bobs sndId
```

**Alice sendet an `sq.server` mit `sq.sndId`** - das ist exakt die Adresse von Bobs RcvQueue (Q_B).

### Wie Alice an diese Adresse kommt

1. **Bob erstellt Q_B** (seine RcvQueue): Der SMP-Server gibt ihm `rcvId` + `sndId` zurueck
2. **Bob sendet Tag 'D'** an Alice: `AgentConnInfoReply (SMPQueueInfo { SMPQueueAddress { smpServer, senderId=sndId } }) connInfo`
3. **Alice erstellt SndQueue** aus Bobs Adresse:

```haskell
-- Agent.hs:3366-3391
newSndQueue userId connId
  (Compatible (SMPQueueInfo smpClientVersion
    SMPQueueAddress {smpServer, senderId, queueMode, dhPublicKey}))
  sndKeys_ = do
  ...
  let sq = SndQueue
        { server = smpServer,
          sndId = senderId,   -- <== Bobs sndId wird Alices sndId!
          ... }
```

---

## 4. Zusammenfassung: Die Queue-Topologie

```
ALICE (App/Initiator)                          BOB (ESP32/Joiner)
=====================                          ===================

DuplexConnection {                             DuplexConnection {
  rcvQueues = [Q_A]                              rcvQueues = [Q_B]
  sndQueues = [Q_B_snd]                          sndQueues = [Q_A_snd]
}                                              }

Q_A (Alices RcvQueue):                         Q_A_snd (Bobs SndQueue):
  rcvId = "aaa_rcv"  (Alice SUB)                 sndId = "aaa_snd"  (Bob SEND)
  sndId = "aaa_snd"  (fuer Bob)                  server = Alices SMP-Server

Q_B_snd (Alices SndQueue):                    Q_B (Bobs RcvQueue):
  sndId = "bbb_snd"  (Alice SEND)               rcvId = "bbb_rcv"  (Bob SUB)
  server = Bobs SMP-Server                       sndId = "bbb_snd"  (fuer Alice)


SMP-Server(s):
+-----------------------+     +-----------------------+
| Queue Q_A             |     | Queue Q_B             |
| rcvId="aaa_rcv" (GET) |     | rcvId="bbb_rcv" (GET) |
| sndId="aaa_snd" (SEND)|     | sndId="bbb_snd" (SEND)|
+-----------------------+     +-----------------------+
  Bob SEND --> hier rein        Alice SEND --> hier rein
  Alice SUB <-- hier raus       Bob SUB <-- hier raus
```

### Antwort auf die drei Fragen

**Frage 1: Sendet die App auf Q_B (Reply Queue)?**
> **Ja.** Alices `SndQueue` (Q_B_snd) zeigt mit `sndId` auf exakt dieselbe physische SMP-Queue wie Bobs `RcvQueue` (Q_B). Alice sendet `SMP SEND` mit Bobs `sndId` an Bobs Server. Es gibt keine dritte Queue.

**Frage 2: Enthaelt ConnInfo Tag 'I' eine Queue-Adresse?**
> **Nein.** Tag 'I' (`AgentConnInfo`) enthaelt ausschliesslich das opake ConnInfo-ByteString (Profildaten). Queue-Adressen werden nur im Tag 'D' (`AgentConnInfoReply`) transportiert, der von der akzeptierenden Partei im Duplex-Handshake gesendet wird.

**Frage 3: Hat Alice nach CONNECTED eine eigene Send-Queue die NICHT Q_B ist?**
> **Nein.** Alices `SndQueue` ist ein lokaler Datensatz (mit Auth-Keys, E2E-Secret etc.), der auf dieselbe physische SMP-Queue zeigt wie Bobs `RcvQueue` (Q_B). Auf dem SMP-Server existiert nur eine Queue pro Richtung. Die Trennung in `SndQueue`/`RcvQueue` ist eine Client-seitige Abstraktion fuer unterschiedliche Credentials (Sender-Auth vs. Empfaenger-Auth).

---

## 5. Quellcode-Referenzen

| Aspekt | Datei | Zeilen |
|--------|-------|--------|
| `ConnInfo` Typ | `Agent/Protocol.hs` | 374 |
| `AgentMessage` (Tags I/D/R/M) | `Agent/Protocol.hs` | 826-848 |
| `DuplexConnection` Typ | `Agent/Store.hs` | 290-295 |
| `RcvQueue` Typ | `Agent/Store.hs` | 68-105 |
| `SndQueue` Typ | `Agent/Store.hs` | 163-196 |
| `rcvSMPQueueAddress` | `Agent/Store.hs` | 123-125 |
| `SMPQueueAddress` Typ | `Agent/Protocol.hs` | 1310-1316 |
| `sendAgentMessage` | `Agent/Client.hs` | 1799-1803 |
| `sendSMPMessage` (SEND Command) | `Client.hs` | 1011-1015 |
| `mkAgentConfirmation` (Tag 'D') | `Agent.hs` | 3283-3288 |
| `enqueueConfirmation` (Tag 'I') | `Agent.hs` | 3290-3293 |
| `newSndQueue` (aus Peer-Adresse) | `Agent.hs` | 3366-3391 |
| `SEND` Command Definition | `Protocol.hs` | 563 |
