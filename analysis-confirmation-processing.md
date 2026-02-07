# Analyse: Wie die Initiating Party unsere AgentConfirmation verarbeitet

## 1. Entschlüsselung von `encConnInfo` aus der AgentConfirmation

### Datenstruktur der AgentConfirmation

Die `AgentConfirmation` ist ein Konstruktor von `AgentMsgEnvelope` (`Protocol.hs:772-777`):

```haskell
data AgentMsgEnvelope
  = AgentConfirmation
      { agentVersion :: VersionSMPA,
        e2eEncryption_ :: Maybe (SndE2ERatchetParams 'C.X448),
        encConnInfo :: ByteString
      }
```

Drei Felder:
- `agentVersion` — Protokoll-Version des Senders
- `e2eEncryption_` — Ratchet-Parameter (X3DH + optional PQ-KEM) des Senders
- `encConnInfo` — **verschlüsselter** ByteString mit den eigentlichen Connection-Infos

### Entschlüsselungs-Flow (Initiating Party = RcvConnection)

Die gesamte Verarbeitung erfolgt in `smpConfirmation` (`Agent.hs:2901-2973`).

**Schritt 1 — Empfang und Pattern-Match** (`Agent.hs:2714-2717`):

```haskell
(SMP.PHConfirmation senderKey, AgentConfirmation {e2eEncryption_, encConnInfo, agentVersion}) ->
  smpConfirmation srvMsgId conn (Just senderKey) e2ePubKey e2eEncryption_ encConnInfo phVer agentVersion >> ack
```

**Schritt 2 — Status-Check + Ratchet-Initialisierung** (`Agent.hs:2911-2920`):

Der Status muss `New` sein, die Connection ein `RcvConnection`, und `e2eEncryption` muss vorhanden sein:

```haskell
case status of
  New -> case (conn', e2eEncryption) of
    (RcvConnection _ _, Just (CR.AE2ERatchetParams _ e2eSndParams@(...))) -> do
      (pk1, rcDHRs, pKem) <- withStore c (`getRatchetX3dhKeys` connId)
      rcParams <- liftError cryptoError $ CR.pqX3dhRcv pk1 rcDHRs pKem e2eSndParams
      rc = CR.initRcvRatchet rcVs rcDHRs rcParams pqSupport'
```

Die Initiating Party holt ihre gespeicherten X3DH-Keys (`pk1`, `rcDHRs`, `pKem`) aus der DB und berechnet daraus mit den empfangenen Sender-Parametern (`e2eSndParams`) die Ratchet-Parameter. Damit wird der Empfangs-Ratchet initialisiert.

**Schritt 3 — Entschlüsselung** (`Agent.hs:2921-2925`):

```haskell
g <- asks random
(agentMsgBody_, rc', skipped) <- liftError cryptoError $ CR.rcDecrypt g rc M.empty encConnInfo
```

`CR.rcDecrypt` ist die Double-Ratchet-Entschlüsselung:
- `g` — Zufallsgenerator
- `rc` — frisch initialisierter Empfangs-Ratchet
- `M.empty` — keine übersprungenen Nachrichtenschlüssel (erste Nachricht)
- `encConnInfo` — der verschlüsselte Blob

Ergebnis: `agentMsgBody_` ist `Either CryptoError ByteString`.

**Schritt 4 — Parsing des entschlüsselten Inhalts** (`Agent.hs:2926-2932`):

```haskell
case agentMsgBody_ of
  Right agentMsgBody ->
    parseMessage agentMsgBody >>= \case
      AgentConnInfoReply smpQueues connInfo -> processConf connInfo ...
      _ -> prohibited "conf: not AgentConnInfoReply"
  _ -> prohibited "conf: decrypt error"
```

Der entschlüsselte ByteString wird als `AgentMessage` geparst. Er **muss** vom Typ `AgentConnInfoReply` sein (v2-Protokoll). Dieses enthält:
- `smpQueues :: NonEmpty SMPQueueInfo` — Reply-Queues des Senders
- `connInfo :: ConnInfo` — die eigentlichen Verbindungsinformationen

Das Encoding ist (`Protocol.hs:839`):
```haskell
AgentConnInfoReply smpQueues cInfo -> smpEncode ('D', smpQueues, Tail cInfo)
```

D.h. ein Byte `'D'`, dann SMP-serialisierte Queue-Infos, dann der Rest als `connInfo`.

---

## 2. Was muss in ConnInfo stehen?

### Typ-Definition

```haskell
type ConnInfo = ByteString   -- Protocol.hs:374
```

`ConnInfo` ist **ein reiner ByteString-Alias** — auf Agent-Ebene gibt es keinerlei Schema, kein JSON-Parsing, keine Pflichtfelder.

### Semantik laut Quellcode

Der Kommentar in `SMPConfirmation` (`Protocol.hs:763`) sagt:
> "sender's information to be associated with the connection, e.g. sender's profile information"

### Verantwortung liegt bei der App-Schicht

Der SMP-Agent behandelt `ConnInfo` als **opaken Blob**:
- Er speichert ihn in der DB als `BLOB` (`sender_conn_info` in `conn_confirmations`)
- Er reicht ihn unverändert als `CONF`-Event an die Client-App weiter
- Er parst oder validiert den Inhalt **niemals**

In **SimpleX Chat** (der App-Schicht, nicht in diesem Repo) wird ConnInfo typischerweise als JSON-kodiertes Profil verwendet mit Feldern wie `displayName`, `fullName`, `image`, etc. Aber aus Sicht des Agents ist jeder beliebige ByteString gültig — auch ein leerer.

### Größenbeschränkung

Die einzige implizite Beschränkung ist die maximale Länge des verschlüsselten Payloads (`Protocol.hs:316-320`):

```haskell
e2eEncConnInfoLength :: VersionSMPA -> PQSupport -> Int
e2eEncConnInfoLength v = \case
  PQSupportOn | v >= pqdrSMPAgentVersion -> 11106
  _ -> 14832
```

ConnInfo + serialisierte SMP-Queue-Infos + Ratchet-Header müssen zusammen in diesen Puffer passen.

---

## 3. Status-Übergang von New → Confirmed → Accepted

### Queue-Status (nicht Connection-Status)

SimpleXMQ arbeitet mit **Queue-Status**, nicht mit einem übergeordneten Connection-Status (`Protocol.hs:1775-1785`):

```haskell
data QueueStatus = New | Confirmed | Secured | Active | Disabled
```

### Übergang New → Confirmed

Geschieht in `processConf` innerhalb von `smpConfirmation` (`Agent.hs:2944-2949`):

```haskell
liftIO $ do
  createRatchet db connId rc'                                     -- Ratchet-State speichern
  let dhSecret = C.dh' e2ePubKey' e2ePrivKey'
  setRcvQueueConfirmedE2E db rq dhSecret $ min v v'              -- RcvQueue: New → Confirmed
```

`setRcvQueueConfirmedE2E` (`AgentStore.hs:545-556`) führt aus:
```sql
UPDATE rcv_queues SET e2e_dh_secret = ?, status = 'confirmed', smp_client_version = ?
WHERE host = ? AND port = ? AND rcv_id = ?
```

Danach wird das `CONF`-Event an die App gesendet (`Agent.hs:2953`):
```haskell
notify $ CONF confId pqSupport' srvs connInfo
```

### Übergang durch LET-Befehl (App akzeptiert Confirmation)

Die App antwortet mit `LET confId ownConnInfo` (`Protocol.hs:435`):

```haskell
LET ConfirmationId ConnInfo
```

Verarbeitung in `allowConnection'` (`Agent.hs:1224-1231`):

```haskell
allowConnection' c connId confId ownConnInfo = withConnLock c connId "allowConnection" $ do
  withStore c (`getConn` connId) >>= \case
    SomeConn _ (RcvConnection _ RcvQueue {server, rcvId}) -> do
      AcceptedConfirmation {senderConf = SMPConfirmation {senderKey}} <-
        withStore c $ \db -> acceptConfirmation db confId ownConnInfo
      enqueueCommand c "" connId (Just server) . AInternalCommand $ ICAllowSecure rcvId senderKey
```

`acceptConfirmation` (`AgentStore.hs:663-691`) markiert die Confirmation in der DB:
```sql
UPDATE conn_confirmations SET accepted = 1, own_conn_info = ? WHERE confirmation_id = ?
```

### Übergang durch ICAllowSecure (Connection wird Duplex)

Der interne Befehl `ICAllowSecure` (`Agent.hs:1527-1548`) führt den finalen Aufbau durch:

```haskell
ICAllowSecure _rId senderKey -> do
  (SomeConn _ conn, AcceptedConfirmation {senderConf, ownConnInfo}) <- ...
  case conn of
    RcvConnection cData rq -> do
      mapM_ (secure rq) senderKey                                  -- Queue absichern
      mapM_ (connectReplyQueues c cData ownConnInfo Nothing)        -- SndQueue anlegen, Confirmation senden
            (L.nonEmpty $ smpReplyQueues senderConf)
```

`connectReplyQueues` (`Agent.hs:3227-3240`):
1. Erstellt eine neue SndQueue über `newSndQueue`
2. Upgraded die RcvConnection → DuplexConnection via `upgradeRcvConnToDuplex`
3. Sichert die SndQueue via `agentSecureSndQueue`
4. Sendet unsere eigene ConnInfo als `AgentConnInfo` zurück

### Vollständige Status-Kette

```
RcvQueue:  New → Confirmed (bei CONF-Empfang) → Secured (bei ICAllowSecure/secure)
SndQueue:  (existiert nicht) → New (bei connectReplyQueues) → Confirmed (nach sendConfirmation)
Connection: RcvConnection → DuplexConnection (bei upgradeRcvConnToDuplex)
App-Event:  CONF → (LET) → OK → ... → CON (wenn bidirektional aktiv)
```

---

## 4. Validierung von ConnInfo — Stille Fehler

### Agent-Ebene: Keine inhaltliche Validierung

Der Agent führt **keine** Validierung des ConnInfo-Inhalts durch. Die einzigen Fehler-Pfade sind:

| Stelle | Fehler | Verhalten |
|--------|--------|-----------|
| `Agent.hs:2922` | `rcDecrypt` scheitert | `prohibited "conf: decrypt error"` — **stillschweigend verworfen** |
| `Agent.hs:2928` | `parseMessage` scheitert | Exception `AGENT A_MESSAGE` — **stillschweigend verworfen** |
| `Agent.hs:2932` | Nicht `AgentConnInfoReply` | `prohibited "conf: not AgentConnInfoReply"` — **stillschweigend verworfen** |
| `Agent.hs:2910` | Version inkompatibel | `throwE $ AGENT A_VERSION` |
| `Agent.hs:2973` | Status ≠ New | `prohibited "conf: status /= new"` — **stillschweigend verworfen** |

### Was "prohibited" bedeutet

`prohibited` loggt eine Warnung und verwirft die Nachricht still:

```haskell
prohibited reason = logWarn ("prohibited: " <> reason)   -- nur Log, kein Event an App
```

D.h. bei folgenden Fehlern erhält die App **kein CONF-Event** und weiß nicht, dass ein Confirmation-Versuch stattfand:
- Entschlüsselungsfehler (falscher Ratchet-State, korrupte Daten)
- Falsches Nachrichtenformat (nicht `AgentConnInfoReply`)
- Connection nicht im Status `New`
- Connection-Typ nicht `RcvConnection`

### ConnInfo-Inhalt selbst

Da `ConnInfo = ByteString` als opaker Blob behandelt wird:
- **Leerer ByteString**: Wird akzeptiert und an die App weitergeleitet
- **Beliebiger Müll**: Wird akzeptiert und an die App weitergeleitet
- **Fehlende JSON-Felder**: Der Agent merkt nichts — die App-Schicht muss das selbst prüfen

### Potentielle stille Fehlerpunkte

1. **Padding/Länge**: `e2eEncConnInfoLength` definiert die Puffergröße. Wenn ConnInfo + Queue-Infos zu groß sind, wird die Nachricht beim **Sender** schon nicht korrekt erstellt. Beim Empfänger gibt es keine explizite Längenprüfung.

2. **SMP-Encoding**: Die `Tail`-Kodierung von ConnInfo (`smpEncode ('D', smpQueues, Tail cInfo)`) bedeutet, dass ConnInfo der **gesamte Rest** nach den Queue-Infos ist. Wenn die Queue-Infos fehlerhaft kodiert sind, wird ein Teil davon fälschlicherweise als ConnInfo interpretiert — ohne Fehler.

3. **App-seitig**: Wenn die App (SimpleX Chat) JSON erwartet aber etwas anderes bekommt, muss sie selbst damit umgehen. Der Agent liefert nur den rohen ByteString.

---

## Zusammenfassung

| Frage | Antwort |
|-------|---------|
| Wie wird `encConnInfo` entschlüsselt? | Double-Ratchet via `CR.rcDecrypt` nach X3DH-Schlüsselaustausch (`Agent.hs:2922`) |
| Was muss in ConnInfo stehen? | Agent-seitig: beliebiger ByteString. App-seitig: von der Chat-App definiert (typisch JSON-Profil). Keine Pflichtfelder auf Agent-Ebene. |
| Wo wird Status geändert? | RcvQueue: `New→Confirmed` in `setRcvQueueConfirmedE2E` bei CONF-Empfang. Connection: `RcvConnection→DuplexConnection` bei `ICAllowSecure`. |
| Stille Validierungsfehler? | Ja — Entschlüsselungsfehler, Parse-Fehler und falsche Nachrichtentypen werden per `prohibited` nur geloggt und die Nachricht verworfen. Die App erhält kein Event. |
