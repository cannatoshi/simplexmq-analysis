# Auftrag 21a: NOT_AVAILABLE Deep Dive

## 1. Welche Bedingung loest NOT_AVAILABLE aus? Welcher Connection-State wird geprueft?

NOT_AVAILABLE wird **nicht** durch einen Connection-State-Check ausgeloest, sondern durch **SMP-Server-Fehler beim Senden**. Es gibt exakt zwei Server-Fehler-Pfade:

### Pfad A: SMP AUTH-Fehler (`src/Simplex/Messaging/Agent.hs:1811-1823`)

Wenn der SMP-Server `AUTH` zurueckgibt (= Sender hat keinen gueltigen Key fuer die Queue), wird NOT_AVAILABLE fuer folgende Nachrichtentypen ausgeloest:

| Nachrichtentyp     | Fehler         | Bedingung          |
|--------------------|----------------|--------------------|
| `AM_CONN_INFO`     | NOT_AVAILABLE  | immer              |
| `AM_CONN_INFO_REPLY` | NOT_AVAILABLE | immer              |
| `AM_RATCHET_INFO`  | NOT_AVAILABLE  | immer              |
| `AM_HELLO_`        | NOT_AVAILABLE  | nur initiating party (`rq_ = Just _`) |
| `AM_HELLO_`        | NOT_ACCEPTED   | nur joining party (`rq_ = Nothing`)    |

### Pfad B: SMP QUOTA-Fehler (`src/Simplex/Messaging/Agent.hs:1799-1810`)

Wenn der SMP-Server `QUOTA` zurueckgibt (Queue-Quota ueberschritten):

| Nachrichtentyp     | Fehler        |
|--------------------|---------------|
| `AM_CONN_INFO`     | NOT_AVAILABLE |
| `AM_CONN_INFO_REPLY` | NOT_AVAILABLE |

**Wichtig**: Es wird kein `ConnStatus` oder `QueueStatus` geprueft. Der Ausloeser ist rein der SMP-Server-Fehler waehrend der Zustellung der Nachricht.

### connError-Implementation (`src/Simplex/Messaging/Agent.hs:1934`)

```haskell
connError msgId = notifyDel msgId . ERR . (`CONN` "")
```

`notifyDel` sendet den Fehler als Event an die App und loescht die Nachricht aus der Delivery-Queue.

---

## 2. In welchem Handler wird eingehende HELLO verarbeitet? Welcher State muss die Connection haben?

### Handler: `helloMsg` (`src/Simplex/Messaging/Agent.hs:2975-2995`)

```haskell
helloMsg :: SMP.MsgId -> MsgMeta -> Connection c -> AM ()
helloMsg srvMsgId MsgMeta {pqEncryption} conn' = do
    case status of
      Active -> prohibited "hello: active"   -- HELLO bei Active = Fehler
      _ ->                                    -- Alles ausser Active wird akzeptiert
        case conn' of
          DuplexConnection _ _ (sq@SndQueue {status = sndStatus} :| _)
            | sndStatus == Active -> do       -- SndQueue Active = Reply-HELLO
                notify $ CON pqEncryption     -- -> Connection fertig!
            | otherwise -> enqueueDuplexHello sq  -- -> Antwort-HELLO senden
          _ -> pure ()
```

**Bedingungen:**
- Die **RcvQueue** (ueber die HELLO empfangen wird) darf **NICHT** `Active` sein — sonst `prohibited "hello: active"`
- Es muss eine **DuplexConnection** sein (also Snd+Rcv Queue vorhanden)
- Der **SndQueue-Status** entscheidet die Logik:
  - `sndStatus == Active` → Die eigene HELLO wurde schon erfolgreich gesendet → `CON` (Connection fertig)
  - `sndStatus != Active` → Eigene HELLO wurde noch nicht gesendet → `enqueueDuplexHello` sendet HELLO als Antwort

---

## 3. Muss die App unsere Confirmation erst verarbeitet haben bevor HELLO akzeptiert wird?

**Ja, indirekt — aber nicht durch die App, sondern durch den Protokoll-Ablauf.**

### Initiating Party (Ersteller der Einladung):

1. Empfaengt CONF (Confirmation) vom Joining Party → `smpConfirmation` Handler (`Agent.hs:2901`)
2. CONF-Handler prueft: `status == New` (`Agent.hs:2912`)
3. Bei `senderKey = Just k` → enqueued `ICDuplexSecure` (`Agent.hs:2967`)
4. `ICDuplexSecure` (`Agent.hs:1549-1551`):
   - Fuehrt `secure rq senderKey` aus (SKEY-Kommando an Server)
   - Sendet dann `HELLO` an den Joining Party

**HELLO wird also erst gesendet NACHDEM die Confirmation verarbeitet UND die Queue gesichert wurde.**

### Accepting Party (Joiner):

1. Empfaengt CONF → `smpConfirmation` (anderer Branch, `Agent.hs:2956`)
2. Bei `senderKey = Just k` → `ICDuplexSecure` → `secure` + HELLO senden
3. Bei `senderKey = Nothing` → `CON` sofort, Queue auf Active

**HELLO wird bei beiden Parteien erst durch CONF-Verarbeitung ausgeloest.**

### Was empfangen wird ohne CONF:

Wenn HELLO auf der Queue ankommt **bevor** die CONF empfangen/verarbeitet wurde, kann die Queue noch im Zustand `New` sein. Allerdings:
- HELLO kommt ueber die **RcvQueue** als normales SMP MSG
- Es wird erst decrypted und dann `helloMsg` aufgerufen
- `helloMsg` prueft nur `status /= Active` — es prueft NICHT auf `Confirmed` oder `Secured`

**Theoretisch koennte HELLO ankommen bevor CONF verarbeitet ist**, weil HELLO auf der RcvQueue liegt und CONF als initialer SMP-Message-Typ anders verarbeitet wird.

---

## 4. Spielt SKEY eine Rolle beim Connection-State?

**Ja, SKEY ist zentral fuer den Connection-Aufbau.**

### Was SKEY macht:

`secureQueue` (`src/Simplex/Messaging/Agent/Client.hs:1688-1691`):

```haskell
secureQueue :: AgentClient -> NetworkRequestMode -> RcvQueue -> SndPublicAuthKey -> AM ()
secureQueue c nm rq@RcvQueue {rcvId, rcvPrivateKey} senderKey =
  withSMPClient c nm rq "KEY <key>" $ \smp ->
    secureSMPQueue smp nm rcvPrivateKey rcvId senderKey
```

Sendet `KEY` (SKEY) an den SMP-Server, um die Queue mit dem `senderKey` zu sichern. Ab diesem Zeitpunkt kann nur der Sender mit dem passenden Key Nachrichten in die Queue einliefern.

### State-Aenderungen durch SKEY:

In `secure` (`Agent.hs:1602-1606`):

```haskell
secure rq@RcvQueue {server} senderKey = do
    secureQueue c NRMBackground rq senderKey
    -- ... stats ...
    withStore' c $ \db -> setRcvQueueStatus db rq Secured
```

Die RcvQueue geht von `New`/`Confirmed` → **`Secured`**.

### Auswirkung auf HELLO:

Im `ICDuplexSecure`-Handler (`Agent.hs:1549-1551`):

```haskell
ICDuplexSecure _rId senderKey -> ... do
    secure rq senderKey          -- Queue sichern (SKEY)
    enqueueMessage ... HELLO     -- Dann HELLO senden
```

HELLO wird **nach** SKEY gesendet. Wenn SKEY fehlschlaegt (z.B. AUTH-Fehler), wird HELLO nie gesendet.

### SKEY und NOT_AVAILABLE-Zusammenhang:

Wenn der Sender HELLO an eine Queue schickt, **bevor der Empfaenger SKEY ausgefuehrt hat**, hat der Sender noch keinen gueltigen Auth-Key fuer die Queue (oder der alte Key ist noch gueltig). Da HELLO ueber eine **andere** Queue laeuft (die SndQueue des Senders), betrifft SKEY die Queue, auf der die Gegenseite empfaengt.

**SKEY sichert die RcvQueue des Empfaengers.** Wenn der Sender eine HELLO an seine SndQueue schickt und AUTH zurueckbekommt, bedeutet das: der Empfaenger hat die Queue bereits mit SKEY gesichert, aber der Sender hat den falschen Key. Dies tritt bei NOT_AVAILABLE auf.

---

## 5. Koennen CONF + HELLO zu schnell hintereinander kommen?

**Ja, und zwar ist dies ein reales Szenario. Hier die Analyse:**

### Timing-Kritischer Ablauf (Accepting/Joining Party):

```
Joining Party                    SMP Server                 Initiating Party
     |                               |                           |
     |---JOIN (Confirmation)-------->|                           |
     |   [CONF wird an Initiator     |                           |
     |    zugestellt]                 |                           |
     |                               |---MSG <CONF>------------>|
     |                               |                           |
     |                               |    [Initiator verarbeitet |
     |                               |     CONF -> ICDuplexSecure|
     |                               |     -> secure(SKEY)       |
     |                               |     -> enqueue HELLO]     |
     |                               |                           |
     |                               |<--SKEY(senderKey)---------|
     |                               |<--HELLO-------------------|
     |                               |                           |
```

### Race-Condition-Szenario:

Das Problem entsteht beim `senderCanSecure`-Modus (QMMessaging):

Bei `senderCanSecure` (`Agent/Client.hs:1648`):
```haskell
let (privHdr, spKey) = if senderCanSecure queueMode
    then (SMP.PHEmpty, Just sndPrivateKey)
    else (SMP.PHConfirmation sndPublicKey, Nothing)
```

In diesem Modus sichert der **Sender die SndQueue** direkt beim Senden der Confirmation. Das bedeutet:
- Die Confirmation wird mit SKEY zusammen gesendet
- Der Empfaenger kann CON sofort senden (ohne HELLO abzuwarten)
- HELLO wird uebersprungen (`Agent.hs:1852-1853`): `AM_CONN_INFO | senderCanSecure queueMode -> notify (CON pqEncryption) >> setStatus Active`

### Problematisches Szenario (ohne senderCanSecure):

1. **Initiator** erstellt Einladung (RcvQueue, Status: New)
2. **Joiner** sendet Confirmation (CONF) → wird auf der RcvQueue zugestellt
3. **Joiner** sendet auch sofort seine Queue-Info (SndQueue fuer Initiator)
4. **Initiator** empfaengt CONF:
   - Enqueued `ICDuplexSecure` (async!)
   - `ICDuplexSecure` laeuft als **Async Command** in einem Worker-Thread
5. **Zwischen** CONF-Empfang und SKEY-Ausfuehrung:
   - Wenn der Joiner bereits seine eigene HELLO sendet **bevor** der Initiator SKEY ausgefuehrt hat
   - ... dann koennte der Joiner HELLO an die Queue des Initiators schicken
   - ... aber die Queue ist noch nicht gesichert

**Allerdings:** Im normalen Ablauf sendet der Joiner HELLO erst, **nachdem** er selbst eine CONF empfangen hat (`helloMsg` wird nur fuer DuplexConnections aufgerufen). Die Reihenfolge ist:

1. Initiator: `createConnection` → Einladung
2. Joiner: `joinConnection` → sendet Confirmation an Initiator
3. Initiator: empfaengt CONF → `ICDuplexSecure` → SKEY + HELLO an Joiner
4. Joiner: empfaengt HELLO → `helloMsg` → sendet HELLO zurueck an Initiator
5. Initiator: empfaengt Reply-HELLO → CON

**Das HELLO des Joiners kann also nicht vor der CONF des Initiators ankommen**, weil der Joiner erst HELLO sendet, nachdem er die HELLO des Initiators empfangen hat.

### Reales Race-Risiko: Netzwerk-Timing

Was **kann** schiefgehen:

- **SKEY-Verzoegerung**: `ICDuplexSecure` wird async ausgefuehrt. Wenn SKEY fehlschlaegt (Netzwerkproblem, Timeout), wird es wiederholt. Waehrenddessen hat der Initiator keine gesicherte Queue.
- **Wenn der Joiner parallel eine senderCanSecure-Confirmation schickt** und der Server die Queue bereits sichert, koennte eine spaetere HELLO des Initiators AUTH bekommen → NOT_AVAILABLE.
- **Queue-Deletion-Race**: Wenn die Gegenseite die Queue loescht bevor HELLO zugestellt wird → AUTH → NOT_AVAILABLE.

### helloTimeout

HELLO hat einen eigenen Timeout von **2 Tagen** (`Agent/Env/SQLite.hs:221`):
```haskell
helloTimeout = 2 * nominalDay
```

Bei temporaeren Fehlern wird HELLO bis zu 2 Tage lang erneut versucht, bevor es als fehlgeschlagen gilt.

---

## Zusammenfassung

| Frage | Antwort |
|-------|---------|
| Was loest NOT_AVAILABLE aus? | SMP AUTH oder QUOTA Fehler beim **Senden** von CONN_INFO, CONN_INFO_REPLY, RATCHET_INFO, oder HELLO (initiating party) |
| Welcher State wird geprueft? | **Kein Connection-State** — rein der SMP-Server-Fehler |
| HELLO-Handler? | `helloMsg` in `Agent.hs:2975` |
| HELLO: Welcher State noetig? | RcvQueue Status != Active; DuplexConnection muss existieren |
| Confirmation vor HELLO? | Ja — HELLO wird erst durch CONF-Verarbeitung ausgeloest (ICDuplexSecure → secure → HELLO) |
| SKEY-Rolle? | SKEY sichert die RcvQueue (New→Secured); HELLO wird erst nach SKEY gesendet |
| CONF+HELLO Race? | Im Normalfall nein, da HELLO kausal von CONF abhaengt. Aber bei SKEY-Failure oder senderCanSecure-Interaktion moeglich |
