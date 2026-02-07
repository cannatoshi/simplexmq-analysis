# Agent-Level Connection Flow: Vollständige Analyse

## Übersicht: Parteien und Queues

| Begriff | Beschreibung |
|---------|-------------|
| **Initiating Party (Alice)** | Erstellt die Einladung via `createConnection` → besitzt anfangs `RcvConnection` mit einer RcvQueue |
| **Joining Party (Bob)** | Tritt bei via `joinConnection` → erstellt SndQueue aus Alices Invitation-URI |
| **Alice's RcvQueue** | Die ursprüngliche Queue, auf der Alice Nachrichten empfängt (in der Invitation codiert) |
| **Bob's Reply-RcvQueue** | Eine neue Queue, die Bob während `createReplyQueue` anlegt und Alice mitteilt |
| **SndQueue** | Die Sende-Queue jeder Partei, die auf die RcvQueue der Gegenpartei zeigt |

---

## Vollständiger Handshake-Ablauf (modernes v2-Protokoll mit `senderCanSecure`)

Das moderne Protokoll (`QMMessaging`, `senderCanSecure = True`) benötigt **kein HELLO** mehr.

### Schritt 1: Alice erstellt Einladung

```
Alice: createConnection → newRcvQueue
       Connection = RcvConnection (cData, rcvQueue)
       RcvQueue.status = New
```

Alice generiert eine `ConnectionRequestUri` (Invitation), die ihre RcvQueue-Adresse, den DH-Public-Key und E2E-Ratchet-Parameter enthält.

### Schritt 2: Bob tritt bei (JOIN)

```
Bob: joinConnection → joinConn → joinConnSrv → startJoinInvitation + secureConfirmQueue
```

Detailliert (`src/Simplex/Messaging/Agent.hs:1140-1155`):

1. **`startJoinInvitation`**: Bob erstellt seine SndQueue (aus Alices Invitation) und generiert E2E-Ratchet-Parameter
2. **`secureConfirmQueue`** (`Agent.hs:3250-3257`):
   - `agentSecureSndQueue`: Sendet `SKEY` an Alices Server → Bob's SndQueue: **Secured**
   - `mkAgentConfirmation` (`Agent.hs:3283-3288`): Erstellt `AgentConnInfoReply` mit:
     - Bob's Reply-Queue-Info (eine neue RcvQueue via `createReplyQueue`)
     - Bob's ConnInfo (App-Profildaten)
   - `mkConfirmation` (`Agent.hs:3259-3268`): **Double-Ratchet-verschlüsselt** den Payload (`CR.rcEncryptMsg`), verpackt in `AgentConfirmation`-Envelope
   - `sendConfirmation` (`Agent/Client.hs:1646-1651`): **crypto_box-verschlüsselt** das Ganze (`C.cbEncrypt`) und sendet via SMP SEND
   - Bob's SndQueue: **Confirmed**

3. **`createReplyQueue`** (`Agent.hs:1212-1221`): Bob erstellt eine neue RcvQueue und upgradet seine Connection zu `DuplexConnection`

**Bob's Zustand nach Schritt 2:**
```
DuplexConnection {
  rcvQueues = [Reply-RcvQueue (status: New)],
  sndQueues = [SndQueue → Alice's RcvQueue (status: Confirmed)]
}
```

### Schritt 3: Alice empfängt CONF

Alices RcvQueue empfängt Bobs `AgentConfirmation`. Verarbeitung in `smpConfirmation` (`Agent.hs:2901-2953`):

```
Alice's RcvQueue ← AgentConfirmation { encConnInfo (ratchet-encrypted), e2eEncryption = Just e2eSndParams }
```

1. Pfad: `RcvConnection + e2eEncryption = Just` → **Initiating-Party-Branch** (Zeile 2914)
2. Ratchet wird initialisiert: `pqX3dhRcv` → `initRcvRatchet` → `rcDecrypt`
3. Payload entschlüsselt → `AgentConnInfoReply smpQueues connInfo`
4. Confirmation wird in DB gespeichert, Ratchet-State persistiert
5. **App-Notification:** `CONF confId pqSupport' srvs connInfo`

### Schritt 4: App akzeptiert (LET / allowConnection)

App ruft `allowConnection` → `allowConnection'` (`Agent.hs:1224-1231`) auf, was `ICAllowSecure` einreiht.

**`ICAllowSecure`-Handler** (`Agent.hs:1527-1548`):

1. **`secure rq senderKey`** (`Agent.hs:1602-1606`):
   - Sendet SMP `KEY`-Befehl an den Server
   - Alice's RcvQueue: **Secured**
2. **`connectReplyQueues`** (`Agent.hs:3226-3240`):
   - Erstellt SndQueue aus Bobs Reply-Queue-Info
   - `upgradeRcvConnToDuplex`: Alice wird zur `DuplexConnection`
   - `enqueueConfirmation` (`Agent.hs:3290-3293`): Sendet `AgentConnInfo` (nur Alice's ConnInfo, keine Reply-Queue) auf der neuen SndQueue

**Alice's Zustand nach Schritt 4:**
```
DuplexConnection {
  rcvQueues = [Original RcvQueue (status: Secured)],
  sndQueues = [SndQueue → Bob's Reply-RcvQueue (status: New)]
}
```

### Schritt 5: Alice's AgentConnInfo wird zugestellt

Der Delivery-Worker sendet `AgentConnInfo` (Typ `AM_CONN_INFO`). Bei erfolgreicher Zustellung (`Agent.hs:1850-1854`):

```haskell
AM_CONN_INFO
  | senderCanSecure queueMode -> notify (CON pqEncryption) >> setStatus Active
  | otherwise -> setStatus Confirmed
```

Da `senderCanSecure = True`:
- **Alice erhält CON** ← Connection ist aus Alice's Sicht hergestellt
- Alice's SndQueue: **Active**

### Schritt 6: Bob empfängt AgentConnInfo (INFO)

Bobs Reply-RcvQueue empfängt Alice's `AgentConfirmation` mit `AgentConnInfo`. Verarbeitung in `smpConfirmation` (`Agent.hs:2955-2971`):

```
Bob's Reply-RcvQueue ← AgentConfirmation { encConnInfo (ratchet-encrypted), e2eEncryption = Nothing }
```

1. Pfad: `DuplexConnection + e2eEncryption = Nothing` → **Accepting-Party-Branch** (Zeile 2956)
2. **Ratchet-Entschlüsselung:** `agentRatchetDecrypt` → Payload
3. Parsed als `AgentConnInfo connInfo`
4. **App-Notification:** `INFO pqSupport connInfo`
5. Prüfung von `senderKey`:
   - Da `senderCanSecure = True`: Alice hat `PHEmpty` gesendet → **`senderKey = Nothing`**
   - → **Bob erhält CON** sofort (`Agent.hs:2968-2970`)
   - Bob's Reply-RcvQueue: **Active**

### Endergebnis (v2 mit senderCanSecure)

```
Alice: CON bei Zustellung von AgentConnInfo (Schritt 5)
Bob:   CON bei Empfang von AgentConnInfo   (Schritt 6)
Kein HELLO notwendig!
```

---

## Älterer Handshake (ohne senderCanSecure)

Wenn `senderCanSecure = False` (z.B. `QMContact` oder ältere Protokollversionen):

### Schritte 1-4: Identisch bis auf

- `sendConfirmation` verwendet `PHConfirmation sndPublicKey` statt `PHEmpty`
- Bei Zustellung von Alice's `AgentConnInfo` (AM_CONN_INFO): SndQueue → **Confirmed** (kein CON!)

### Schritt 5-alt: Bob empfängt AgentConnInfo mit senderKey

```haskell
case senderKey of
  Just k -> enqueueCmd $ ICDuplexSecure rId k  -- ← dieser Pfad
  Nothing -> notify $ CON pqEncryption
```

**`ICDuplexSecure`-Handler** (`Agent.hs:1549-1551`):
```haskell
ICDuplexSecure _rId senderKey -> ... do
  secure rq senderKey           -- Bob's Reply-RcvQueue: Secured
  enqueueMessage ... HELLO      -- HELLO auf Bobs Original-SndQueue eingereiht
```

Bob's HELLO wird auf **Bobs SndQueue** gesendet → kommt auf **Alices Original-RcvQueue** an.

### Schritt 6-alt: Alice empfängt Bob's HELLO

Verarbeitung in `helloMsg` (`Agent.hs:2975-2995`):

```haskell
helloMsg srvMsgId MsgMeta {pqEncryption} conn' = do
  case status of       -- RcvQueue status (alter Wert vor DB-Update)
    Active -> prohibited
    _ -> case conn' of
      DuplexConnection _ _ (sq@SndQueue {status = sndStatus} :| _)
        | sndStatus == Active -> notify $ CON pqEncryption     -- Alice's SndQueue schon Active?
        | otherwise -> enqueueDuplexHello sq                   -- Nein → Alice sendet HELLO zurück
```

**Wichtig:** Vor `helloMsg` wird Alice's RcvQueue in der DB auf **Active** gesetzt (`Agent.hs:2731`):
```haskell
unless (status == Active) . withStore' c $ \db -> setRcvQueueStatus db rq Active
```

Alice's SndQueue ist **Confirmed** (nicht Active) → `enqueueDuplexHello`:
- Alice reiht HELLO auf ihrer SndQueue ein (→ Bob's Reply-RcvQueue)

### Schritt 7-alt: Alice's HELLO wird zugestellt

`AM_HELLO_`-Sent-Handler (`Agent.hs:1857-1874`):
```haskell
AM_HELLO_ -> do
  setSndQueueStatus db sq Active                          -- Alice's SndQueue: Active
  case rq_ of
    Just rq@RcvQueue {status} ->
      when (status == Active) $                           -- RcvQueue Active? (Ja, seit Schritt 6)
        notify $ CON pqEncryption                         -- ← Alice erhält CON
```

**Alice erhält CON**, weil:
- SndQueue gerade auf Active gesetzt
- RcvQueue bereits Active (seit Empfang von Bobs HELLO, Zeile 2731)

### Schritt 8-alt: Bob empfängt Alice's HELLO

Bobs Reply-RcvQueue empfängt Alice's HELLO → `helloMsg`:

```haskell
DuplexConnection _ _ (sq@SndQueue {status = sndStatus} :| _)
  | sndStatus == Active -> notify $ CON pqEncryption     -- ← Bob erhält CON
```

Bobs SndQueue ist **Active** (seit Zustellung seines eigenen HELLO) → **Bob erhält CON**.

---

## Antworten auf die 6 Fragen

### Q1: Ist die Reply-Confirmation (Accepting → Joining) ratchet-verschlüsselt oder crypto_box?

**Beides — zwei Verschlüsselungsschichten:**

| Schicht | Methode | Funktion | Datei:Zeile |
|---------|---------|----------|-------------|
| **Inner** | Double Ratchet | `CR.rcEncryptMsg` via `agentRatchetEncrypt` | `Agent.hs:3267` / `Agent.hs:3304` |
| **Outer** | NaCl crypto_box | `C.cbEncrypt` via `agentCbEncrypt` | `Agent/Client.hs:1930-1932` |

Der `encConnInfo`-Payload innerhalb des `AgentConfirmation`-Envelopes ist ratchet-verschlüsselt.
Das gesamte `ClientMsgEnvelope` (inklusive `AgentConfirmation`) wird dann mit crypto_box verschlüsselt.

Dies gilt für **beide Richtungen**:
- Bob → Alice: `secureConfirmQueue` → `mkConfirmation` (ratchet) → `sendConfirmation` (crypto_box)
- Alice → Bob: `enqueueConfirmation` → `storeConfirmation` (ratchet) → Delivery-Worker → `sendConfirmation` (crypto_box)

### Q2: Wann genau sendet die Accepting Party HELLO? Vor oder nach dem Empfang einer Antwort?

**Im modernen v2-Protokoll (`senderCanSecure = True`): Gar nicht.**

Die Accepting Party (Alice, die die Einladung erstellt hat) sendet kein HELLO. Sie sendet `AgentConnInfo` (AM_CONN_INFO) und erhält CON bei dessen Zustellung (`Agent.hs:1853`).

**Im älteren Protokoll (`senderCanSecure = False`):**

Alice sendet HELLO **nach** Empfang von Bobs HELLO. Die Reihenfolge ist:
1. Alice sendet `AgentConnInfo` → SndQueue: Confirmed
2. Bob empfängt `AgentConnInfo` → `ICDuplexSecure` → Bob sendet HELLO
3. Alice empfängt Bobs HELLO → `enqueueDuplexHello` → Alice sendet HELLO zurück (`Agent.hs:2989-2995`)

### Q3: Wann sendet die Joining Party (Bob) HELLO? Auf welcher Queue?

**Im modernen v2-Protokoll: Bob sendet kein HELLO.**

Bob empfängt Alice's `AgentConnInfo` mit `senderKey = Nothing` und erhält CON sofort (`Agent.hs:2968-2970`).

**Im älteren Protokoll:**

Bob sendet HELLO **unmittelbar** nach Empfang von Alice's `AgentConnInfo`, ausgelöst durch `ICDuplexSecure` (`Agent.hs:1549-1551`):

```haskell
ICDuplexSecure _rId senderKey -> ... do
  secure rq senderKey
  void $ enqueueMessage c cData sq SMP.MsgFlags {notification = True} HELLO
```

HELLO wird auf **Bobs Original-SndQueue** gesendet, die auf **Alices Original-RcvQueue** zeigt.

### Q4: Sendet die App INFO und HELLO als separate Nachrichten? Oder nur HELLO?

**INFO ist kein gesendetes Protokoll-Paket, sondern ein App-Event.**

Die Begriffe:
- **`AgentConnInfo`** = Agent-Protokollnachricht (Alice's ConnInfo als Antwort auf CONF)
- **`INFO`** = Event, das der Agent an die App meldet, wenn `AgentConnInfo` empfangen wird
- **`HELLO`** = Agent-Protokollnachricht (`AMessage`-Typ), die Queue-Validierung signalisiert

**Im modernen v2-Protokoll:**
- Nur `AgentConnInfo` wird gesendet (kein HELLO)
- Bob empfängt `AgentConnInfo` → App erhält `INFO` + `CON`

**Im älteren Protokoll:**
- `AgentConnInfo` und HELLO sind **separate Nachrichten** auf unterschiedlichen Queues:
  - `AgentConnInfo`: gesendet als `AgentConfirmation`-Envelope (Typ AM_CONN_INFO)
  - `HELLO`: gesendet als `AgentMsgEnvelope` → `AMessage HELLO` (Typ AM_HELLO_)

### Q5: Was muss passieren, damit die App den Status auf "Connected" setzt?

Es gibt **drei Code-Pfade**, die `CON` auslösen:

| # | Pfad | Bedingung | Datei:Zeile |
|---|------|-----------|-------------|
| 1 | AM_CONN_INFO Zustellung | `senderCanSecure queueMode` = True | `Agent.hs:1853` |
| 2 | AgentConnInfo Empfang | `senderKey = Nothing` | `Agent.hs:2968-2969` |
| 3 | HELLO Empfang | SndQueue `status == Active` | `Agent.hs:2986-2988` |
| 4 | HELLO Zustellung | RcvQueue `status == Active` | `Agent.hs:1870-1872` |

**Modernes v2-Protokoll:**
- Alice: Pfad 1 — CON bei Zustellung von `AgentConnInfo`
- Bob: Pfad 2 — CON bei Empfang von `AgentConnInfo`

**Älteres Protokoll (mit HELLO-Exchange):**
- Alice: Pfad 4 — CON bei Zustellung ihres HELLO (nachdem RcvQueue Active ist durch Bobs HELLO)
- Bob: Pfad 3 — CON bei Empfang von Alice's HELLO (nachdem seine SndQueue Active ist durch eigenes HELLO)

**Wichtig:** Weder das Empfangen einer Confirmation allein noch das Senden einer Confirmation allein reicht für CON. Es braucht entweder die erfolgreiche Zustellung der Reply-Confirmation (v2) oder den vollständigen HELLO-Austausch (älteres Protokoll).

### Q6: Kommt das HELLO auf der gleichen Queue wie die INFO, oder auf einer anderen?

**Aus Bobs Sicht (Joining Party): Auf verschiedenen Queues.**

| Nachricht | Queue | Richtung |
|-----------|-------|----------|
| Bob's `AgentConfirmation` (löst CONF bei Alice aus) | Alice's Original-RcvQueue | Bob → Alice |
| Alice's `AgentConnInfo` (löst INFO bei Bob aus) | **Bob's Reply-RcvQueue** | Alice → Bob |
| Bob's HELLO (älteres Protokoll) | **Alice's Original-RcvQueue** | Bob → Alice |
| Alice's HELLO (älteres Protokoll) | **Bob's Reply-RcvQueue** | Alice → Bob |

**Ergebnis:**
- Für Bob: `INFO` (= Empfang von Alice's `AgentConnInfo`) und Alice's HELLO kommen **auf der gleichen Queue** an: Bobs Reply-RcvQueue
- Für Alice: `CONF` (= Empfang von Bobs `AgentConfirmation`) und Bobs HELLO kommen **auf der gleichen Queue** an: Alices Original-RcvQueue
- Aber: Alice's ausgehende `AgentConnInfo` und Bobs ausgehendes HELLO gehen auf **verschiedene Queues** (verschiedene Richtungen)

---

## Sequenzdiagramm: Modernes v2-Protokoll

```
    Alice (Initiating)                    SMP Server(s)                   Bob (Joining)
         |                                     |                              |
    [1]  |--- createConnection (NEW) --------->|                              |
         |<-- RcvQueue created (IDS) ----------|                              |
         |                                     |                              |
         |    Invitation URI ─────────────────────────────────────────────>   |
         |                                     |                              |
         |                                     |<-- joinConnection (SKEY) --- | [2]
         |                                     |--- OK ---------------------->|
         |                                     |                              |
         |                                     |<-- AgentConfirmation -------| [2]
         |                                     |    (SEND on Alice's RcvQ)    |
         |                                     |    [ratchet + crypto_box]    |
         |                                     |                              |
         |                                     |    Bob creates Reply-RcvQ    |
         |                                     |<-- NEW (Reply Queue) --------| [2]
         |                                     |--- IDS ---------------------->|
         |                                     |                              |
    [3]  |<-- MSG (AgentConfirmation) ---------|                              |
         |    [crypto_box decrypt]             |                              |
         |    [ratchet decrypt]                |                              |
         |    → AgentConnInfoReply             |                              |
         |      (Bob's reply queues +          |                              |
         |       Bob's ConnInfo)               |                              |
         |                                     |                              |
         |  App ← CONF confId connInfo         |                              |
         |                                     |                              |
    [4]  |  App → LET (allowConnection)        |                              |
         |--- SKEY (secure own RcvQueue) ----->|                              |
         |                                     |                              |
         |--- AgentConnInfo ------------------>|                              | [6]
         |    (SEND on Bob's Reply-RcvQ)       |                              |
         |    [ratchet + crypto_box]           |                              |
         |                                     |--- MSG (AgentConnInfo) ----->|
         |                                     |    [crypto_box decrypt]      |
    [5]  | ← CON (delivery confirmed)         |    [ratchet decrypt]         |
         |                                     |    → AgentConnInfo           |
         |                                     |      (Alice's ConnInfo)      |
         |                                     |                              |
         |                                     |    App ← INFO connInfo       |
         |                                     |    App ← CON                 | [6]
         |                                     |                              |
    ═══════════════════  CONNECTED  ═══════════════════════════════════════════
```

## Sequenzdiagramm: Älteres Protokoll (mit HELLO)

```
    Alice (Initiating)                    SMP Server(s)                   Bob (Joining)
         |                                     |                              |
    [1-4] ... identisch bis LET ...            |                              |
         |                                     |                              |
         |--- AgentConnInfo ------------------>|                              |
         |    (SEND on Bob's Reply-RcvQ)       |                              |
         |    SndQueue → Confirmed             |--- MSG (AgentConnInfo) ----->|
         |                                     |                              |
         |                                     |    App ← INFO connInfo       | [5]
         |                                     |                              |
         |                                     |    ICDuplexSecure:           | [5]
         |                                     |    secure Reply-RcvQ         |
         |                                     |<-- HELLO --------------------| [5]
         |                                     |    (SEND on Alice's RcvQ)    |
         |                                     |    Bob SndQueue → Active     |
         |                                     |                              |
    [6]  |<-- MSG (HELLO) --------------------|                              |
         |    RcvQueue → Active (DB update)    |                              |
         |    SndQueue = Confirmed             |                              |
         |    → enqueueDuplexHello             |                              |
         |                                     |                              |
         |--- HELLO -------------------------->|                              | [8]
         |    (SEND on Bob's Reply-RcvQ)       |                              |
    [7]  |    SndQueue → Active                |--- MSG (HELLO) ------------>|
         |    RcvQueue = Active ✓              |    SndQueue = Active         |
         |  ← CON                              |  ← CON                       |
         |                                     |                              |
    ═══════════════════  CONNECTED  ═══════════════════════════════════════════
```

## Schlüssel-Referenzen

| Funktion | Datei | Zeile | Beschreibung |
|----------|-------|-------|-------------|
| `joinConnSrv` | Agent.hs | 1140 | Einstieg Join-Flow |
| `secureConfirmQueue` | Agent.hs | 3250 | Bob's Confirmation senden |
| `mkConfirmation` | Agent.hs | 3259 | Ratchet-Verschlüsselung der Confirmation |
| `sendConfirmation` | Agent/Client.hs | 1646 | crypto_box-Verschlüsselung + SMP SEND |
| `agentCbEncrypt` | Agent/Client.hs | 1925 | NaCl crypto_box Wrapper |
| `smpConfirmation` | Agent.hs | 2901 | Empfang und Verarbeitung von Confirmations |
| `allowConnection'` | Agent.hs | 1224 | LET-Befehl (Alice akzeptiert) |
| `ICAllowSecure` | Agent.hs | 1527 | Async Handler für Queue-Sicherung + Reply |
| `connectReplyQueues` | Agent.hs | 3226 | Erstellt SndQueue aus Reply-Info |
| `enqueueConfirmation` | Agent.hs | 3290 | Alice's AgentConnInfo einreihen |
| `ICDuplexSecure` | Agent.hs | 1549 | Async Handler für Queue-Sicherung + HELLO |
| `helloMsg` | Agent.hs | 2975 | HELLO-Empfang verarbeiten |
| `AM_HELLO_` sent | Agent.hs | 1857 | HELLO-Zustellung verarbeiten |
| `createReplyQueue` | Agent.hs | 1212 | Bob's Reply-Queue erstellen |
| `processSMP` | Agent.hs | 2686 | Haupt-Nachrichtenverarbeitung |
| `QueueStatus` | Protocol.hs | 1775 | New → Confirmed → Secured → Active |
| `AgentMessage` | Protocol.hs | 826 | AgentConnInfo / AgentConnInfoReply / HELLO |
| `senderCanSecure` | Protocol.hs | 611 | Prüft ob Queue-Modus = QMMessaging |
