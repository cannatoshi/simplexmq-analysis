# Auftrag 36a: Reply Queue Details

> Wie ist die Reply Queue Info in der AgentConfirmation codiert und wie sendet Alice darauf?

## 1. Wie ist AgentConnInfoReply strukturiert? Was genau steht in smpQueues?

### AgentMessage-Typ (Protocol.hs:826-834)

```haskell
data AgentMessage
  = AgentConnInfo ConnInfo                              -- 'I': einfache ConnInfo
  | AgentConnInfoReply (NonEmpty SMPQueueInfo) ConnInfo  -- 'D': mit Reply Queues
  | AgentRatchetInfo ByteString
  | AgentMessage APrivHeader AMessage
```

`AgentConnInfoReply` hat zwei Felder:
- **`NonEmpty SMPQueueInfo`** — mindestens eine Reply Queue
- **`ConnInfo`** — das User-Profil (ByteString)

### SMPQueueInfo (Protocol.hs:1270-1271)

```haskell
data SMPQueueInfo = SMPQueueInfo
  { clientVersion :: VersionSMPC
  , queueAddress  :: SMPQueueAddress
  }
```

### SMPQueueAddress (Protocol.hs:1310-1316)

```haskell
data SMPQueueAddress = SMPQueueAddress
  { smpServer   :: SMPServer           -- SMP-Server (Host, Port, Key-Hash)
  , senderId    :: SMP.SenderId        -- Queue-ID für Sender
  , dhPublicKey :: C.PublicKeyX25519   -- Bob's E2E DH Public Key
  , queueMode   :: Maybe QueueMode     -- QMMessaging oder QMContact
  }
```

### Serialisierung (Protocol.hs:836-841)

```haskell
smpEncode = \case
  AgentConnInfo cInfo       -> smpEncode ('I', Tail cInfo)
  AgentConnInfoReply qs ci  -> smpEncode ('D', qs, Tail ci)   -- 'D' = duplex
```

Wire-Format: `'D'` | length-prefixed list of `SMPQueueInfo` | ConnInfo-Bytes.

**Konstruktion** geschieht in `mkAgentConfirmation` (Agent.hs:3283-3288):

```haskell
mkAgentConfirmation c nm cData rq_ sq srv connInfo subMode = do
  (qInfo, service) <- case rq_ of
    Nothing -> createReplyQueue c nm cData sq subMode srv   -- neue Queue erzeugen
    Just rq -> pure (SMPQueueInfo v $ rcvSMPQueueAddress rq, ...)
  pure (AgentConnInfoReply (qInfo :| []) connInfo, service)
```

Aktuell wird immer genau **eine** Reply Queue in die NonEmpty-Liste gepackt (`qInfo :| []`).

---

## 2. Wie erstellt Alice (connectReplyQueues) ihre SndQueue aus der Reply Queue Info?

### connectReplyQueues (Agent.hs:3227-3240)

```haskell
connectReplyQueues c cData@ConnData {userId, connId} ownConnInfo sq_ (qInfo :| _) = do
  clientVRange <- asks $ smpClientVRange . config
  case qInfo `proveCompatible` clientVRange of
    Nothing -> throwE $ AGENT A_VERSION
    Just qInfo' -> do
      sq' <- maybe upgradeConn pure sq_              -- neues SndQueue oder bestehendes
      void $ agentSecureSndQueue c NRMBackground cData sq'   -- SKEY senden
      enqueueConfirmation c cData sq' ownConnInfo Nothing     -- SEND vorbereiten
      where
        upgradeConn = do
          (sq, _) <- lift $ newSndQueue userId connId qInfo' Nothing
          withStore c $ \db -> upgradeRcvConnToDuplex db connId sq
```

### newSndQueue (Agent.hs:3366-3391) — Kern der SndQueue-Erstellung

```haskell
newSndQueue userId connId
  (Compatible (SMPQueueInfo smpClientVersion
    SMPQueueAddress {smpServer, senderId, queueMode, dhPublicKey = rcvE2ePubDhKey}))
  sndKeys_ = do
    (sndPublicKey, sndPrivateKey) <- generateAuthKeyPair    -- Auth-Schlüsselpaar
    (e2ePubKey, e2ePrivKey)       <- generateKeyPair        -- E2E DH-Schlüsselpaar
    let sq = SndQueue
          { server        = smpServer        -- aus SMPQueueAddress
          , sndId         = senderId         -- aus SMPQueueAddress
          , sndPublicKey                     -- neu generiert
          , sndPrivateKey                    -- neu generiert
          , e2eDhSecret   = C.dh' rcvE2ePubDhKey e2ePrivKey  -- DH(Bob_pub, Alice_priv)
          , e2ePubKey     = Just e2ePubKey   -- Alice's E2E Public Key
          , status        = New              -- bereit für SKEY
          , queueMode                        -- aus SMPQueueAddress (QMMessaging)
          , ...
          }
    pure (sq, e2ePubKey)
```

**Ablauf zusammengefasst:**

1. Version-Kompatibilität prüfen (`proveCompatible`)
2. Auth-Key-Pair generieren (Ed25519/Ed448 für SKEY-Authentifizierung)
3. E2E DH-Key-Pair generieren (X25519)
4. DH Shared Secret berechnen: `dh'(Bob_DH_pub, Alice_DH_priv)`
5. `SndQueue` mit Status `New` erstellen
6. Connection von `RcvConnection` zu `DuplexConnection` upgraden

---

## 3. Was genau wird als AgentConnInfo gesendet? Nur ConnInfo oder mehr?

Es gibt **zwei verschiedene Kontexte**:

### A. Bob (Accepting Party) → sendet AgentConnInfoReply

Verwendet in `mkAgentConfirmation` / `secureConfirmQueue` (Agent.hs:3250-3257):

```haskell
AgentConnInfoReply (qInfo :| []) connInfo
```

Enthält:
- **Reply Queue Info** (`NonEmpty SMPQueueInfo`) — damit Alice die SndQueue aufbauen kann
- **ConnInfo** — Bob's User-Profil

### B. Alice (Initiating Party) → sendet AgentConnInfo

Verwendet in `enqueueConfirmation` (Agent.hs:3290-3293):

```haskell
enqueueConfirmation c cData sq connInfo e2eEncryption_ = do
  storeConfirmation c cData sq e2eEncryption_ $ AgentConnInfo connInfo
```

Enthält:
- **Nur ConnInfo** — Alice's User-Profil (keine Queue-Info nötig, Bob hat die Reply Queue selbst erstellt)

**Wichtig:** `ConnInfo` ist `type ConnInfo = ByteString` (Protocol.hs:374) — ein opaker ByteString mit dem Profil des Senders.

---

## 4. Wird AgentConnInfo als AgentConfirmation-Envelope verpackt (mit crypto_box) oder anders?

Ja — **doppelte Verschlüsselung** mit zwei Schichten:

### Encryption Pipeline (storeConfirmation, Agent.hs:3295-3309)

```
Schicht 1: AgentMessage (Klartext)
   │  smpEncode → ByteString
   ▼
Schicht 2: Double-Ratchet-Verschlüsselung
   │  agentRatchetEncrypt(agentMsgStr, e2eEncConnInfoLength)
   │  → encConnInfo (verschlüsselter ByteString, gepaddet auf feste Länge)
   ▼
Schicht 3: AgentConfirmation-Envelope
   │  AgentConfirmation { agentVersion, e2eEncryption_, encConnInfo }
   │  smpEncode → Wire-Format: version | 'C' | e2eEncryption_ | encConnInfo
   ▼
Schicht 4: Per-Queue E2E (crypto_box / ChaCha20-Poly1305)
   │  agentCbEncrypt(sq, e2ePubKey, clientMessage)
   │  → verschlüsselt mit DH Shared Secret der Queue
   ▼
SMP SEND command
```

### Code der Schichten im Detail

**Schicht 2+3** — in `storeConfirmation` (Agent.hs:3295-3309):

```haskell
storeConfirmation c cData sq e2eEncryption_ agentMsg = do
  let agentMsgStr = smpEncode agentMsg                -- Schicht 1: serialize
  (encConnInfo, pqEncryption) <-
    agentRatchetEncrypt db cData agentMsgStr           -- Schicht 2: Double Ratchet
      e2eEncConnInfoLength (Just pqEnc) currentE2EVersion
  let msgBody = smpEncode $
        AgentConfirmation                              -- Schicht 3: Envelope
          { agentVersion = v
          , e2eEncryption_
          , encConnInfo
          }
```

**Schicht 4** — in `sendConfirmation` (Client.hs:1646-1651):

```haskell
sendConfirmation c nm sq agentConfirmation = do
  let clientMsg = SMP.ClientMessage privHdr agentConfirmation
  msg <- agentCbEncrypt sq e2ePubKey $ smpEncode clientMsg  -- Schicht 4: crypto_box
  sendOrProxySMPMessage c nm ... msg
```

### Envelope-Marker

- `AgentConfirmation` → Byte `'C'` (Protocol.hs:797)
- `AgentMsgEnvelope` → Byte `'M'` (reguläre Nachrichten)
- `AgentInvitation` → Byte `'I'`

---

## 5. Wie sieht der SMP SEND auf der Reply Queue aus? Gleich wie auf der Contact Queue?

**Nein — es gibt einen wesentlichen Unterschied im Privacy Header und der Authentifizierung.**

### Reply Queue (QMMessaging)

```haskell
-- sendConfirmation, Client.hs:1648
senderCanSecure (Just QMMessaging) == True
→ privHdr = SMP.PHEmpty                    -- kein Public Key im Header
→ spKey   = Just sndPrivateKey             -- signiert mit Private Key
```

- SEND ist mit `sndPrivateKey` authentifiziert (SKEY wurde vorher gesendet)
- Privacy Header ist leer — Server kennt den Public Key bereits durch SKEY

### Contact Queue (QMContact)

```haskell
senderCanSecure Nothing == False   -- Contact Queues haben queueMode Nothing/QMContact
→ privHdr = SMP.PHConfirmation sndPublicKey   -- Public Key mitgeliefert
→ spKey   = Nothing                            -- keine Signatur
```

- SEND ist **nicht authentifiziert** (kein Private Key)
- Public Key wird im `PHConfirmation` Privacy Header mitgesendet
- Server akzeptiert den SEND ohne vorherige Authentifizierung

### Zusammenfassung der Unterschiede

| Eigenschaft          | Contact Queue        | Reply Queue          |
|---------------------|---------------------|---------------------|
| Queue Mode          | `QMContact` / None  | `QMMessaging`       |
| SKEY vorher         | Nein                | **Ja (Pflicht)**    |
| Privacy Header      | `PHConfirmation pk` | `PHEmpty`           |
| SEND authentifiziert| Nein                | **Ja (signiert)**   |
| Nachrichteninhalt   | AgentConfirmation   | AgentConfirmation   |
| E2E Verschlüsselung| crypto_box          | crypto_box          |

---

## 6. Braucht Alice KEY/SKEY auf der Reply Queue, oder reicht SEND?

### Antwort: Alice braucht SKEY vor SEND. KEY ist nicht nötig.

**SKEY** (Sender Key) — Agent.hs:3270-3281, Client.hs:1693-1699:

```haskell
agentSecureSndQueue c nm ConnData {connAgentVersion} sq@SndQueue {queueMode, status}
  | sndSecure && status == New = do
      secureSndQueue c nm sq              -- ← sendet SKEY-Befehl
      setSndQueueStatus db sq Secured     -- Status: New → Secured
      pure initiatorRatchetOnConf
  | sndSecure && status == Secured = pure initiatorRatchetOnConf  -- bereits gesichert
  | otherwise = pure False                -- Contact Queue: kein SKEY
  where
    sndSecure = senderCanSecure queueMode  -- True für QMMessaging
```

`secureSndQueue` sendet den SMP-Befehl `SKEY sndPublicKey` an den Server.

### KEY vs SKEY — verschiedene Rollen

| Befehl | Partei     | Richtung    | Zweck                                      |
|--------|-----------|-------------|---------------------------------------------|
| **KEY**  | Empfänger | Recv Queue  | Empfänger teilt dem Server den Sender-Key mit |
| **SKEY** | Sender    | Send Queue  | Sender authentifiziert sich selbst           |

- **KEY** wird von Bob (Empfänger) auf seiner RcvQueue verwendet — `secureQueue` (Client.hs:1688-1691)
- **SKEY** wird von Alice (Sender) auf Bob's Reply Queue verwendet — `secureSndQueue` (Client.hs:1693-1699)
- Alice braucht **kein KEY** — das ist Bob's Aufgabe auf seiner eigenen Queue

### Vollständiger Ablauf: Alice → Reply Queue

```
Alice                                 SMP Server (Bob's Reply Queue)
  │                                        │
  │  1. SKEY sndPublicKey                  │
  │──────────────────────────────────────→ │  Server speichert Alice's Auth Key
  │                                        │  Queue Status: Secured
  │                                        │
  │  2. SEND flags encryptedMsg            │
  │  (signiert mit sndPrivateKey)          │
  │──────────────────────────────────────→ │  Server prüft Signatur
  │                                        │  Nachricht wird eingereiht
  │                                        │
  │                               Bob ←────│  MSG (an Bob ausgeliefert)
```

---

## Zusammenfassung: Gesamtbild

```
Bob erstellt Reply Queue (createReplyQueue)
  └→ NEW-Befehl an SMP Server → erhält rcvId, sndId, DH keys
  └→ SMPQueueInfo { server, senderId, dhPublicKey, QMMessaging }

Bob sendet Confirmation auf Contact Queue
  └→ SMPConfirmation { senderKey, e2ePubKey, connInfo, smpReplyQueues=[SMPQueueInfo] }
  └→ Verschlüsselt als AgentConfirmation-Envelope + crypto_box

Alice empfängt CONF auf Contact Queue
  └→ Entschlüsselt → extrahiert SMPQueueInfo aus smpReplyQueues
  └→ connectReplyQueues aufgerufen

Alice baut SndQueue auf (newSndQueue)
  └→ Auth Keys generieren, DH Secret berechnen
  └→ upgradeRcvConnToDuplex → DuplexConnection

Alice sendet SKEY auf Reply Queue (agentSecureSndQueue)
  └→ SKEY sndPublicKey → Queue gesichert

Alice sendet Confirmation auf Reply Queue (enqueueConfirmation/sendConfirmation)
  └→ AgentConnInfo connInfo (nur Profil, keine Queue-Info)
  └→ Double-Ratchet verschlüsselt → AgentConfirmation-Envelope → crypto_box
  └→ SEND mit sndPrivateKey-Signatur (PHEmpty Header)

Bob empfängt MSG auf Reply Queue
  └→ Entschlüsselt → AgentConnInfo → Alice's Profil
  └→ Duplex-Verbindung steht
```
