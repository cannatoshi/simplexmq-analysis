# Agent Connection Handshake: Tag 'I' (AgentConnInfo) Analysis

## Overview

This document analyzes how the SimplexMQ agent protocol handles connection
establishment, specifically focusing on the Tag 'I' (`AgentConnInfo`) path
and how the accepting party sends its confirmation reply.

### Roles

- **Initiator (Alice)**: Creates the connection with `NEW`, generates Invitation URI
- **Acceptor (Bob)**: Receives the invitation, accepts with `ACPT` or `JOIN`

## Question 1: What does processConf do when smpReplyQueues = []? (Tag 'I' path)

Tag 'I' (`AgentConnInfo`) is **not** processed in the `RcvConnection`/`New` branch.
That branch explicitly expects `AgentConnInfoReply` (Tag 'D') and rejects
`AgentConnInfo` as prohibited (`Agent.hs:2932`).

Tag 'I' is processed in the **DuplexConnection branch** (`Agent.hs:2956-2971`):

```haskell
-- party accepting connection
(DuplexConnection _ (rq'@RcvQueue {smpClientVersion = v'} :| _) _, Nothing) -> do
  (agentMsgBody, pqEncryption) <- agentRatchetDecrypt ...
  parseMessage agentMsgBody >>= \case
    AgentConnInfo connInfo -> do
      notify $ INFO pqSupport connInfo           -- Notifies client with INFO event
      setRcvQueueConfirmedE2E db rq dhSecret     -- Sets per-queue E2E DH secret
      case senderKey of
        Just k -> enqueueCmd $ ICDuplexSecure rId k  -- Secures queue if senderKey present
        Nothing -> do
          notify $ CON pqEncryption               -- Or directly signals CON
          setRcvQueueStatus db rq' Active
```

At this point the connection is already Duplex (the acceptor has already created
their reply queue). The code:
1. Decrypts with Double Ratchet
2. Sends `INFO` event to the client (with the initiator's ConnInfo)
3. Sets per-queue E2E encryption
4. Either secures the queue (`ICDuplexSecure`) or signals `CON` directly

## Question 2: When the user accepts the confirmation (ACPT command) -- what happens?

`acceptContact'` (`Agent.hs:1233-1239`) retrieves the invitation, then calls
`joinConn` -> `joinConnSrv` -> `secureConfirmQueue`.

`secureConfirmQueue` (`Agent.hs:3250-3257`) is the core:

```haskell
secureConfirmQueue c nm cData rq_ sq srv connInfo e2eEncryption_ subMode = do
  sqSecured <- agentSecureSndQueue c nm cData sq        -- SKEY: Secures send queue
  (qInfo, service) <- mkAgentConfirmation c nm cData rq_ sq srv connInfo subMode
  msg <- mkConfirmation qInfo                           -- Encrypts with ratchet
  void $ sendConfirmation c nm sq msg                   -- Sends SMP CONF message
  withStore' c $ \db -> setSndQueueStatus db sq Confirmed
```

## Question 3: Where/how does the accepting party send its reply ('D' with reply queue)?

The accepting party sends `AgentConnInfoReply` (Tag 'D') via the **SMP CONF
message** on the initiator's queue.

1. `mkAgentConfirmation` (`Agent.hs:3283-3288`) creates a NEW reply queue:

```haskell
mkAgentConfirmation c nm cData rq_ sq srv connInfo subMode = do
  (qInfo, service) <- case rq_ of
    Nothing -> createReplyQueue c nm cData sq subMode srv  -- Creates new reply queue
    Just rq -> pure (SMPQueueInfo v $ rcvSMPQueueAddress rq, ...)
  pure (AgentConnInfoReply (qInfo :| []) connInfo, service)  -- Tag 'D'
```

2. `createReplyQueue` (`Agent.hs:1212-1221`) creates a new SMP queue and
   upgrades the connection to duplex.

3. `sendConfirmation` (`Client.hs:1646-1651`) sends it as an SMP CONF message.

## Question 4: Same contact queue or new channel?

The reply goes over the **existing send queue** (the initiator's queue from the
invitation URI). But the reply queue is a **brand new channel**:

- The acceptor (Bob) sends Tag 'D' as an SMP CONF message on Alice's receive
  queue (from the invitation)
- Tag 'D' contains a **brand new reply queue** that Bob just created
- Alice then connects to this new queue via `connectReplyQueues` (`Agent.hs:3227-3240`)

**Result: Duplex connection over two separate unidirectional queues:**
- Alice -> Bob: Bob's new reply queue (from Tag 'D')
- Bob -> Alice: Alice's original queue (from the invitation)

The invitation queue **becomes** the permanent receive queue for the initiator.

## Question 5: SMP-level mechanisms (CONF/INFO notification)

Yes, there is an important SMP-level mechanism. The SMP CONF message is a special
message type:

- `sendConfirmation` (`Client.hs:1646-1651`) uses `sendOrProxySMPMessage` with
  the `<CONF>` tag
- Two queue-securing variants exist (`Client.hs:1648`):
  - SKEY mode: Queue already secured, empty private header
  - Legacy: Public key in confirmation header
- The CONF is E2E-encrypted at the SMP level (per-queue DH), and additionally
  encrypted with the Double Ratchet

The initiator's `ICAllowSecure` processing (`Agent.hs:1527-1548`):

```haskell
ICAllowSecure _rId senderKey -> do
  ...
  RcvConnection cData rq -> do
    mapM_ (secure rq) senderKey              -- SMP KEY command: secures receive queue
    mapM_ (connectReplyQueues c cData ownConnInfo Nothing)
          (L.nonEmpty $ smpReplyQueues senderConf)  -- Connects to Bob's reply queue
```

`connectReplyQueues` sends Tag 'I' (`AgentConnInfo`) back to the acceptor on the
new reply queue:

```haskell
connectReplyQueues c cData ownConnInfo sq_ (qInfo :| _) = do
  sq' <- maybe upgradeConn pure sq_
  void $ agentSecureSndQueue c NRMBackground cData sq'  -- SKEY on Bob's queue
  enqueueConfirmation c cData sq' ownConnInfo Nothing    -- Sends AgentConnInfo (Tag 'I')
```

## Complete Handshake Flow (v2 Duplex)

```
Alice (Initiator)                          Bob (Acceptor)
     |                                          |
  1. NEW -> creates RcvQueue Q_A                |
     |    -> generates Invitation URI           |
     |       (contains Q_A address)             |
     |                                          |
     |  -------- Invitation URI --------->      |
     |                                          |
     |                                   2. ACPT/JOIN
     |                                      -> SKEY on Q_A (secures send queue)
     |                                      -> createReplyQueue -> new Q_B
     |                                      -> sendConfirmation: SMP CONF on Q_A
     |                                        with AgentConnInfoReply (Tag 'D')
     |                                        contains: Q_B address + Bob's ConnInfo
     |                                          |
     |  <---- SMP CONF (Tag 'D') -------       |
     |                                          |
  3. processConf (RcvConnection branch)         |
     -> Parses AgentConnInfoReply               |
     -> Stores NewConfirmation                  |
     -> Notify: CONF event to client            |
     |                                          |
  4. LET (allowConnection)                      |
     -> acceptConfirmation in DB                |
     -> Enqueue ICAllowSecure                   |
     |                                          |
  5. ICAllowSecure executed:                    |
     -> secure rq (SMP KEY on Q_A)              |
     -> connectReplyQueues:                     |
       -> newSndQueue for Q_B                   |
       -> upgradeRcvConnToDuplex                |
       -> agentSecureSndQueue (SKEY on Q_B)     |
       -> enqueueConfirmation:                  |
         AgentConnInfo (Tag 'I')                |
         sent via Q_B                           |
     |                                          |
     |  ---- SMP MSG (Tag 'I') on Q_B --->      |
     |                                          |
     |                                   6. processConf (DuplexConnection branch)
     |                                      -> Parses AgentConnInfo
     |                                      -> Notify: INFO event
     |                                      -> ICDuplexSecure or direct CON
     |                                          |
  7. CON event                            7. CON event
     Connection established!                 Connection established!
```

## Key Takeaways

- Tag 'D' (`AgentConnInfoReply`) is sent **from acceptor to initiator** as SMP
  CONF on the initiator's queue -- contains the new reply queue address
- Tag 'I' (`AgentConnInfo`) is sent **from initiator back to acceptor** as a
  regular SMP MSG on the new reply queue -- no reply queues included (hence
  `smpReplyQueues = []` in context)
- The connection uses **two separate unidirectional SMP queues** for
  bidirectional communication
- The invitation queue **becomes** the initiator's permanent receive queue --
  no queue rotation happens during handshake
- There is no separate `CONF`/`INFO` SMP notification beyond what's described --
  the SMP CONF message type is the mechanism that delivers the agent-level
  confirmation payload
