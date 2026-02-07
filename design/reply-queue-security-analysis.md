# Reply Queue Security Analysis: createReplyQueue und Sender-Authentifizierung

## Zusammenfassung

Reply Queues werden **unsecured** erstellt (`senderKey = Nothing` auf dem Server). Die Queue wird erst nachträglich durch den Sender via **SKEY**-Kommando gesichert. Zwischen Erstellung und SKEY-Sicherung kann jeder Client mit Kenntnis der `SenderId` unautorisierte SEND-Kommandos senden. Nach der Sicherung authentifiziert der Sender seine SEND-Kommandos mit dem lokal generierten `sndPrivateKey`, dessen zugehöriger `sndPublicKey` via SKEY auf dem Server hinterlegt wurde.

---

## 1. Wird die Reply Queue pre-secured oder unsecured erstellt?

**Antwort: Unsecured.** Alle SMP-Queues werden mit `senderKey = Nothing` auf dem Server erstellt.

### Server-seitige Queue-Erstellung

```haskell
-- src/Simplex/Messaging/Server.hs, Zeile ~1519-1532
let queueMode = queueReqMode <$> queueReqData
    qr = QueueRec
      { senderId = sndId,
        recipientKeys = [rcvAuthKey],
        rcvDhSecret = C.dh' rcvDhKey privDhKey,
        senderKey = Nothing,    -- ← IMMER Nothing bei Erstellung
        queueMode,              -- QMMessaging für Reply Queues
        ...
      }
```

### Reply Queue Erstellung im Agent

```haskell
-- src/Simplex/Messaging/Agent.hs:1212-1221
createReplyQueue c nm ConnData{..} SndQueue{smpClientVersion} subMode srv = do
  ...
  (rq, qUri, tSess, sessId) <- newRcvQueue c nm userId connId srv
                                  (versionToRange smpClientVersion)
                                  SCMInvitation        -- ← bestimmt QMMessaging
                                  (isJust ntfServer_) subMode
  ...
```

`SCMInvitation` wird zu `CQRMessaging` konvertiert (`Agent/Client.hs:1359`), was auf dem Server `QueueMode = QMMessaging` ergibt. Dies erlaubt spätere Sicherung via SKEY.

---

## 2. Kann die Gegenseite SEND ohne Authentifizierung? Braucht KEY dann gar nicht?

**Ja, vor SKEY/KEY-Sicherung kann JEDER mit der SenderId unautorisiert SEND-Kommandos senden.**

### Server-seitige SEND-Verifikation

```haskell
-- src/Simplex/Messaging/Server.hs:1240-1241
-- SEND will be accepted without authorization before the queue
-- is secured with KEY, SKEY or LSKEY command
vc SSender SEND {} = verifyQueue $ \q ->
  if maybe (isNothing tAuth) verify (senderKey $ snd q)
     then VRVerified q_
     else VRFailed AUTH
```

Die Logik im Detail:
- `senderKey` ist `Nothing` (unsecured) → Bedingung wird `isNothing tAuth`
- Wenn der Sender **keine** Autorisierung mitschickt (`tAuth = Nothing`), gibt `isNothing Nothing = True` → **SEND erlaubt**
- Wenn der Sender Autorisierung mitschickt, gibt `isNothing (Just _) = False` → SEND verweigert (!)

**Das bedeutet: Auf einer unsecured Queue muss der Sender explizit OHNE Autorisierung senden, damit es akzeptiert wird.**

### Aber: SKEY/KEY wird trotzdem gebraucht

Obwohl SEND vor der Sicherung funktioniert, wird die Queue im normalen Flow **sofort gesichert**, bevor reguläre Nachrichten gesendet werden. Die Sicherung mit SKEY ist notwendig, weil:

1. **Ohne SKEY** kann jeder Client mit Kenntnis der `SenderId` Nachrichten in die Queue einschleusen
2. **Nach SKEY** authentifiziert der Server jedes SEND-Kommando gegen den hinterlegten `sndPublicKey`
3. Das Zeitfenster zwischen Queue-Erstellung und SKEY ist minimal, da `connectReplyQueues` beides sequentiell ausführt

---

## 3. Woher kommt der sndPrivateKey und wie wird er der Gegenseite mitgeteilt?

**Der `sndPrivateKey` wird lokal generiert und NIEMALS der Gegenseite mitgeteilt.**

### Key-Generierung in newSndQueue

```haskell
-- src/Simplex/Messaging/Agent.hs:3366-3391
newSndQueue userId connId (Compatible (SMPQueueInfo smpClientVersion
    SMPQueueAddress {smpServer, senderId, queueMode,
                     dhPublicKey = rcvE2ePubDhKey})) sndKeys_ = do
  C.AuthAlg a <- asks $ sndAuthAlg . config
  g <- asks random
  -- Schlüsselpaar wird LOKAL generiert:
  (sndPublicKey, sndPrivateKey) <- maybe
    (atomically $ C.generateAuthKeyPair a g)  -- ← Frische Generierung
    pure sndKeys_
  ...
  let sq = SndQueue
        { sndPublicKey,     -- Öffentlicher Key (wird via SKEY an Server gesendet)
          sndPrivateKey,    -- Privater Key (bleibt lokal, signiert SEND-Kommandos)
          status = if isJust sndKeys_ then Secured else New,
          ...
        }
```

### Ablauf:
1. Die **Initiating Party** (App) empfängt `SMPQueueInfo` (enthält `SenderId`, `dhPublicKey`, `queueMode`) aus der Confirmation
2. Sie ruft `newSndQueue` auf → generiert frisches `(sndPublicKey, sndPrivateKey)` Keypair **lokal**
3. `sndPublicKey` wird via **SKEY-Kommando** direkt an den **SMP-Server** gesendet (nicht an die Gegenseite)
4. `sndPrivateKey` verbleibt im lokalen Speicher der Initiating Party

**Fazit: Die Gegenseite (Accepting Party) kennt den `sndPrivateKey` nie. Sie braucht ihn auch nicht - der SMP-Server verifiziert die Sender-Autorisierung.**

---

## 4. Wie authentifiziert die Initiating Party ihre SEND-Commands auf der Reply Queue?

### Schritt 1: Queue wird via SKEY gesichert

```haskell
-- src/Simplex/Messaging/Agent.hs:3270-3280
agentSecureSndQueue c nm ConnData{connAgentVersion} sq@SndQueue{queueMode, status}
  | sndSecure && status == New = do
      secureSndQueue c nm sq           -- ← Sendet SKEY an Server
      withStore' c $ \db -> setSndQueueStatus db sq Secured
      pure initiatorRatchetOnConf
  where
    sndSecure = senderCanSecure queueMode  -- True für QMMessaging
```

```haskell
-- src/Simplex/Messaging/Agent/Client.hs:1693-1699
secureSndQueue c nm SndQueue{..sndId, sndPrivateKey, sndPublicKey} =
  void $ sendOrProxySMPCommand c nm userId server connId "SKEY <key>" sndId
    secureViaProxy secureDirectly
  where
    secureDirectly smp = secureSndSMPQueue smp nm sndPrivateKey sndId sndPublicKey
```

### Schritt 2: SEND-Kommandos werden mit sndPrivateKey signiert

```haskell
-- src/Simplex/Messaging/Client.hs:1011-1015
sendSMPMessage c nm spKey sId flags msg =
  sendSMPCommand c nm spKey sId (SEND flags msg) >>= ...
```

Wobei `spKey = Just sndPrivateKey`. In der Transmission-Erstellung (`Client.hs:1329`):

```haskell
let auth = authTransmission (thAuth thParams) (useServiceAuth command) pKey_ nonce tForAuth
```

`authTransmission` erstellt eine Signatur oder HMAC-basierte Authentifizierung:
- **Ed25519/Ed448**: Signatur über die Transmission mit `C.sign' pk t'`
- **X25519 (DH-basiert)**: Authenticated encryption mit `C.cbAuthenticate`

### Schritt 3: Server verifiziert bei jedem SEND

Der Server prüft bei jedem eingehenden SEND-Kommando die Autorisierung gegen den via SKEY hinterlegten `sndPublicKey`.

---

## 5. Was genau wird in smpReplyQueues (in der Confirmation) übermittelt?

### SMPConfirmation-Datentyp

```haskell
-- src/Simplex/Messaging/Agent/Protocol.hs:758-770
data SMPConfirmation = SMPConfirmation
  { senderKey :: Maybe SndPublicAuthKey,    -- Sender's Auth-Key für die Invitation Queue
    e2ePubKey :: C.PublicKeyX25519,          -- DH Public Key für Per-Queue E2E
    connInfo :: ConnInfo,                    -- Profilinformationen etc.
    smpReplyQueues :: [SMPQueueInfo],        -- ← Reply Queue Adressen
    smpClientVersion :: VersionSMPC
  }
```

### SMPQueueInfo enthält:

```haskell
-- src/Simplex/Messaging/Agent/Protocol.hs:1270
data SMPQueueInfo = SMPQueueInfo
  { clientVersion :: VersionSMPC
  , queueAddress :: SMPQueueAddress
  }

data SMPQueueAddress = SMPQueueAddress
  { smpServer :: SMPServer,         -- Server-Adresse
    senderId :: SMP.SenderId,       -- SenderId (zum Adressieren der Queue)
    dhPublicKey :: C.PublicKeyX25519,-- DH Public Key für Per-Queue E2E-Verschlüsselung
    queueMode :: Maybe QueueMode    -- QMMessaging (erlaubt SKEY-Sicherung)
  }
```

### Was wird NICHT übermittelt:
- **Kein `sndPrivateKey`** - wird lokal vom Sender generiert
- **Kein `sndPublicKey`** für die Reply Queue - der Sender generiert seinen eigenen und registriert ihn via SKEY
- **Kein `rcvPrivateKey`** - verbleibt beim Empfänger (Ersteller der Reply Queue)

### Wie es im AgentMessage kodiert wird:

```haskell
-- src/Simplex/Messaging/Agent/Protocol.hs:826-830
AgentConnInfoReply (NonEmpty SMPQueueInfo) ConnInfo
-- Kodiert als: 'D' (für "duplex") + smpQueues + connInfo
```

---

## 6. Sonderfälle: Erste Confirmation (Accepting → Initiating)

Ein wichtiges Detail in `sendConfirmation` (`Agent/Client.hs:1647-1651`):

```haskell
sendConfirmation c nm sq@SndQueue{..sndPublicKey, sndPrivateKey, e2ePubKey..} agentConfirmation = do
  let (privHdr, spKey) =
        if senderCanSecure queueMode
           then (SMP.PHEmpty, Just sndPrivateKey)           -- QMMessaging: SKEY war schon
           else (SMP.PHConfirmation sndPublicKey, Nothing)  -- Sonst: Key im Header
  let clientMsg = SMP.ClientMessage privHdr agentConfirmation
  msg <- agentCbEncrypt sq e2ePubKey $ smpEncode clientMsg
  sendOrProxySMPMessage c nm userId server connId "<CONF>" spKey sndId ...
```

**Zwei Modi:**
- **QMMessaging** (Reply Queues): Queue wurde bereits via SKEY gesichert → `sndPrivateKey` wird zur Signierung des SEND-Kommandos benutzt, kein Key im SMP-Message-Header nötig
- **Andere Queues**: `sndPublicKey` wird im `PHConfirmation`-Header der SMP-Nachricht mitgesendet (damit der Empfänger die Queue via KEY sichern kann)

---

## 7. Gesamtablauf: Reply Queue Security Flow

```
Accepting Party (Bob)                SMP Server              Initiating Party (Alice)
       |                                  |                           |
  1.   |--- NEW (QMMessaging) ----------->|                           |
       |<-- IDS (rcvId, sndId, dhKey) ----|                           |
       |                                  |  senderKey = Nothing      |
       |                                  |  (Queue ist UNSECURED)    |
  2.   |--- SEND (Confirmation) --------->|                           |
       |    (enthält smpReplyQueues)      |--- MSG ------------------>|
       |                                  |                           |
  3.   |                                  |    Alice empfängt Conf.   |
       |                                  |    mit SMPQueueInfo:      |
       |                                  |    {sndId, dhKey, QMMsg}  |
       |                                  |                           |
  4.   |                                  |    newSndQueue():         |
       |                                  |    generiert sndPub/Priv  |
       |                                  |                           |
  5.   |                                  |<-- SKEY (sndPublicKey) ---|
       |                                  |    (signiert mit sndPriv) |
       |                                  |  senderKey = sndPublicKey |
       |                                  |  (Queue ist SECURED)      |
       |                                  |                           |
  6.   |                                  |<-- SEND (Confirmation) ---|
       |<-- MSG ------------------------- |    (signiert mit sndPriv) |
       |                                  |                           |
       |    Bidirektionale Kommunikation   |                           |
```

### Zeitfenster-Analyse (Schritt 1-5):

Zwischen Schritt 1 (Queue-Erstellung) und Schritt 5 (SKEY) ist die Reply Queue **unsecured**. In dieser Phase:
- Jeder Client mit Kenntnis der `SenderId` könnte theoretisch SEND-Kommandos senden
- Die `SenderId` wird allerdings nur in der verschlüsselten Confirmation übermittelt (E2E + Per-Queue-Verschlüsselung)
- Das Zeitfenster ist minimal, da die Initiating Party SKEY sofort nach Empfang der Confirmation sendet

### Risikobewertung:
- **Geringes Risiko**: Die `SenderId` ist kryptografisch zufällig und wird verschlüsselt übertragen
- **Minimales Zeitfenster**: `connectReplyQueues` ruft `agentSecureSndQueue` direkt vor `enqueueConfirmation` auf
- **Defense in Depth**: Nachrichten sind zusätzlich mit Double-Ratchet-Verschlüsselung geschützt
