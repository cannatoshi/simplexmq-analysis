# ICDuplexSecure Flow Analysis

## Overview

`ICDuplexSecure` is an internal agent command that secures the receiving queue
after the accepting party receives the initiator's confirmation (tag 'I' /
`AgentConnInfo`) in a duplex connection handshake.

**Key files:**
- `src/Simplex/Messaging/Agent.hs` — main handler (lines 1549-1551, 2956-2970)
- `src/Simplex/Messaging/Agent/Client.hs` — `secureQueue` / `secureSndQueue` (lines 1688-1699)
- `src/Simplex/Messaging/Client.hs` — `secureSMPQueue` / SMP KEY command (lines 922-923)
- `src/Simplex/Messaging/Protocol.hs` — `PHConfirmation` / `senderCanSecure` (lines 611-614)

---

## Q1: Was macht ICDuplexSecure genau?

`ICDuplexSecure` (Agent.hs:1549-1551) performs two sequential steps:

```haskell
ICDuplexSecure _rId senderKey -> withServer' . tryWithLock "ICDuplexSecure" . withDuplexConn $
  \(DuplexConnection cData (rq :| _) (sq :| _)) -> do
    secure rq senderKey
    void $ enqueueMessage c cData sq SMP.MsgFlags {notification = True} HELLO
```

### Step 1: `secure rq senderKey` (Agent.hs:1602-1606)

Sends the SMP `KEY` command to the SMP server **on our own receive queue**:

```haskell
secure :: RcvQueue -> SMP.SndPublicAuthKey -> AM ()
secure rq@RcvQueue {server} senderKey = do
  secureQueue c NRMBackground rq senderKey        -- sends KEY to server
  atomically $ incSMPServerStat c userId server connSecured
  withStore' c $ \db -> setRcvQueueStatus db rq Secured
```

This registers the peer's public sender key with the server. After this, the
server only accepts messages on this queue that are signed with the matching
private key.

**Important:** KEY is sent on our **receive queue**, not on the reply/send queue.

### Step 2: Enqueue HELLO

Enqueues a HELLO message to be sent to the peer via our send queue. This signals
that our receive queue is now secured and ready.

---

## Q2: Welcher senderKey wird verwendet?

There are two protocol paths depending on `senderCanSecure queueMode`:

### Legacy path (senderCanSecure = False)

The `senderKey` comes from `PHConfirmation` in the private header of the
confirmation message (Agent.hs:2714):

```haskell
(SMP.PHConfirmation senderKey, AgentConfirmation {...}) ->
  smpConfirmation srvMsgId conn (Just senderKey) ...
```

On the sending side (Client.hs:1648):
```haskell
let (privHdr, spKey) = if senderCanSecure queueMode
      then (SMP.PHEmpty, Just sndPrivateKey)
      else (SMP.PHConfirmation sndPublicKey, Nothing)
```

So the key is the peer's `sndPublicKey` — their public sender authentication key.

### Modern path (senderCanSecure = True, queueMode == QMMessaging)

- `sendConfirmation` sends `SMP.PHEmpty` (no key in private header)
- Instead, `sndPrivateKey` is passed as `spKey` to `sendOrProxySMPMessage`
- The sender authenticates directly when sending via SKEY at the server level
- On the receiver side, `senderKey = Nothing` arrives (Agent.hs:2716-2717)
- **No ICDuplexSecure is enqueued** — CON is sent immediately (Agent.hs:2968-2970)

---

## Q3: Was passiert nach KEY? Wann bekommt die App CON?

### Legacy path (ICDuplexSecure used)

The accepting party does NOT get CON immediately after KEY. The sequence is:

```
Receive tag 'I' (AgentConnInfo)
  → ICDuplexSecure enqueued with senderKey
  → KEY sent to server (receive queue secured)
  → HELLO enqueued to peer via send queue
  → Wait for reply HELLO from initiator
  → Receive reply HELLO → CON sent to app
```

CON is sent in `helloMsg` (Agent.hs:2982-2988):
```haskell
DuplexConnection _ _ (sq@SndQueue {status = sndStatus} :| _)
  | sndStatus == Active -> do   -- Active = we already sent HELLO
      atomically $ incSMPServerStat c userId srv connCompleted
      notify $ CON pqEncryption  -- CON to app
  | otherwise -> enqueueDuplexHello sq
```

### Modern path (senderCanSecure = True)

CON is sent when the confirmation message delivery is acknowledged
(Agent.hs:1852-1853):

```haskell
AM_CONN_INFO
  | senderCanSecure queueMode -> notify (CON pqEncryption) >> setStatus Active
```

---

## Q4: Gibt es noch einen ACK?

**Message-level ACK:** Yes. After receiving the confirmation, the SMP message is
acknowledged to the server (Agent.hs:2715):

```haskell
smpConfirmation srvMsgId conn (Just senderKey) ... >> ack
```

This `ack` is the standard SMP ACK for message delivery — it tells the server
to delete the message from the queue.

**KEY-level ACK:** No additional ACK is needed after KEY. The server responds
directly with OK to the KEY command, handled by the SMP protocol layer.

---

## Q5: Muss die Queue mit SKEY gesichert sein BEVOR wir KEY senden?

**No.** The two operations are independent:

- **KEY** (`secureSMPQueue`): Executed by the **receiver** on their **own receive queue**.
  Tells the server which sender key to accept.
- **SKEY** (`secureSndSMPQueue`): Executed by the **sender** on their **send queue**.
  A newer mechanism for the `senderCanSecure` path.

In the modern `senderCanSecure` path:
- The sender authenticates directly when sending the confirmation (via `spKey`)
- The receiver does NOT need to send KEY at all (`senderKey = Nothing`)
- `ICDuplexSecure` is not enqueued

In the legacy path:
- There is no SKEY — the sender puts their public key in `PHConfirmation`
- The receiver registers this key via KEY on the server
- No ordering dependency between these operations

**Summary:** When `senderCanSecure = True`, the sender secures the queue itself
(SKEY implicit during send), and ICDuplexSecure/KEY is skipped entirely.

---

## Flow Diagram (Legacy Path — Accepting Party Perspective)

```
Initiator                    SMP Server              Accepting Party (us)
    |                            |                          |
    |-- SEND Confirmation ------>|                          |
    |   (PHConfirmation sKey)    |                          |
    |                            |-- MSG (tag 'I') -------->|
    |                            |                          |
    |                            |                  parse AgentConnInfo
    |                            |                  extract senderKey from PHConfirmation
    |                            |                  enqueue ICDuplexSecure rId senderKey
    |                            |                          |
    |                            |<--- KEY senderKey -------|  (secure our rcv queue)
    |                            |---- OK ----------------->|  (queue now Secured)
    |                            |                          |
    |                            |<--- SEND HELLO ----------|  (via our snd queue)
    |<--- MSG HELLO -------------|                          |
    |                            |                          |
    |--- SEND HELLO ------------>|                          |
    |                            |--- MSG HELLO ----------->|
    |                            |                  sndStatus == Active?
    |                            |                  Yes → notify CON to app
```

## Flow Diagram (Modern Path — senderCanSecure)

```
Initiator                    SMP Server              Accepting Party (us)
    |                            |                          |
    |-- SEND Confirmation ------>|                          |
    |   (PHEmpty + SKEY auth)    |                          |
    |                            |-- MSG (tag 'I') -------->|
    |                            |                          |
    |                            |                  parse AgentConnInfo
    |                            |                  senderKey = Nothing
    |                            |                  notify CON immediately
    |                            |                  set queue Active
```
