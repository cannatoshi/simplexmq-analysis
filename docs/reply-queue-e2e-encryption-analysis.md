# Reply Queue E2E Encryption: Which Key Does the Joiner Use?

## Executive Summary

When the Joiner sends a message to the Creator's Reply Queue, there are **two different encryption paths** depending on whether it's the first message (confirmation) or subsequent messages. Both use a **per-queue E2E shared secret** derived from DH key exchange with the Creator's public key from the **original invitation** (the `dhPublicKey` in `SMPQueueAddress`). The Joiner never uses a key from the Creator's `AgentConfirmation`—the Creator doesn't send an `AgentConfirmation` to the Joiner on this queue.

---

## Question 1: Which Public Key Does the Joiner Use?

**Answer: The Creator's `dhPublicKey` from the original invitation's `SMPQueueAddress`.**

When the Creator creates the invitation, it generates an E2E key pair and embeds the public half (`e2eDhKey`) in the `SMPQueueAddress` of the Reply Queue URI:

```haskell
-- Client.hs:1416
qUri = SMPQueueUri vRange $ SMPQueueAddress srv sndId e2eDhKey queueMode
```

The Joiner extracts this key when creating a `SndQueue` to talk to the Creator:

```haskell
-- Agent.hs:3367
newSndQueue userId connId
  (Compatible (SMPQueueInfo smpClientVersion
    SMPQueueAddress {smpServer, senderId, queueMode, dhPublicKey = rcvE2ePubDhKey}))
  sndKeys_ = do
```

The variable `rcvE2ePubDhKey` is the Creator's public key. It is used to compute the shared E2E secret:

```haskell
-- Agent.hs:3381
e2eDhSecret = C.dh' rcvE2ePubDhKey e2ePrivKey
```

This shared secret (`e2eDhSecret`) is stored in the `SndQueue` and used for **all** per-queue E2E encryption on this queue.

### Not from the Creator's AgentConfirmation

The Creator's `AgentConfirmation` flows in the **opposite direction**: the Creator sends it to the Joiner's receive queue, not on the Reply Queue. The Reply Queue is Creator-receives, Joiner-sends—so the Joiner never receives an `AgentConfirmation` on this queue.

---

## Question 2: Exact Code Path — Joiner Sends Message to Creator

### Step 1: Joiner joins the connection

```
joinConn (Agent.hs:1060)
  → joinConnSrv (Agent.hs:1065)
    → startJoinInvitation
      → newSndQueue (Agent.hs:3366)   -- Creates SndQueue with e2eDhSecret
    → secureConfirmQueue (Agent.hs:3250)
      → sendConfirmation (Client.hs:1646)  -- First message (CONF)
```

### Step 2: `newSndQueue` computes the shared secret

File: `Agent.hs:3366-3391`

```haskell
newSndQueue userId connId
  (Compatible (SMPQueueInfo smpClientVersion
    SMPQueueAddress {dhPublicKey = rcvE2ePubDhKey, ...})) sndKeys_ = do
  (e2ePubKey, e2ePrivKey) <- atomically $ C.generateKeyPair g
  let sq = SndQueue
        { e2eDhSecret = C.dh' rcvE2ePubDhKey e2ePrivKey,  -- Shared secret from Creator's pub key
          e2ePubKey = Just e2ePubKey,                       -- Joiner's pub key (sent in header)
          ... }
  pure (sq, e2ePubKey)
```

### Step 3a: First message — `sendConfirmation` → `agentCbEncrypt`

File: `Client.hs:1646-1651`

```haskell
sendConfirmation c nm sq@SndQueue {e2ePubKey = e2ePubKey@Just {}, ...} agentConfirmation = do
  let clientMsg = SMP.ClientMessage privHdr agentConfirmation
  msg <- agentCbEncrypt sq e2ePubKey $ smpEncode clientMsg  -- e2ePubKey = Just (Joiner's pub key)
  sendOrProxySMPMessage ...
```

`agentCbEncrypt` at `Client.hs:1925`:

```haskell
agentCbEncrypt SndQueue {e2eDhSecret, smpClientVersion} e2ePubKey msg = do
  cmNonce <- atomically . C.randomCbNonce =<< asks random
  let paddedLen = maybe SMP.e2eEncMessageLength (const SMP.e2eEncConfirmationLength) e2ePubKey
  cmEncBody <- liftEither . first cryptoError $
    C.cbEncrypt e2eDhSecret cmNonce msg paddedLen
  let cmHeader = SMP.PubHeader smpClientVersion e2ePubKey
  pure $ smpEncode SMP.ClientMsgEnvelope {cmHeader, cmNonce, cmEncBody}
```

Key points for the **confirmation** call:
- `e2ePubKey = Just joinerPubKey` → included in the `PubHeader` so the Creator can compute the same shared secret
- `paddedLen = SMP.e2eEncConfirmationLength` (longer padding for confirmation)
- Encryption uses `e2eDhSecret` from the `SndQueue` (computed in `newSndQueue`)

### Step 3b: Subsequent messages — `sendAgentMessage` → `agentCbEncrypt`

File: `Client.hs:1799-1803`

```haskell
sendAgentMessage c sq@SndQueue {sndPrivateKey, ...} msgFlags agentMsg = do
  let clientMsg = SMP.ClientMessage SMP.PHEmpty agentMsg
  msg <- agentCbEncrypt sq Nothing $ smpEncode clientMsg  -- e2ePubKey = Nothing
  sendOrProxySMPMessage ...
```

Key points for **subsequent messages**:
- `e2ePubKey = Nothing` → no public key in header (Creator already has it from the confirmation)
- `paddedLen = SMP.e2eEncMessageLength` (standard message padding)
- Same `e2eDhSecret` is used — the shared secret doesn't change

---

## Question 3: `agentCbEncryptOnce` and `dhRcvPubKey`

File: `Client.hs:1936-1946`

```haskell
agentCbEncryptOnce :: VersionSMPC -> C.PublicKeyX25519 -> ByteString -> AM ByteString
agentCbEncryptOnce clientVersion dhRcvPubKey msg = do
  g <- asks random
  (dhSndPubKey, dhSndPrivKey) <- atomically $ C.generateKeyPair g
  let e2eDhSecret = C.dh' dhRcvPubKey dhSndPrivKey
  cmNonce <- atomically $ C.randomCbNonce g
  cmEncBody <- liftEither . first cryptoError $
    C.cbEncrypt e2eDhSecret cmNonce msg SMP.e2eEncConfirmationLength
  let cmHeader = SMP.PubHeader clientVersion (Just dhSndPubKey)
  pure $ smpEncode SMP.ClientMsgEnvelope {cmHeader, cmNonce, cmEncBody}
```

### What is `dhRcvPubKey`?

`dhRcvPubKey` is the **receiver's (Creator's) E2E public DH key** — the same key embedded in the `SMPQueueAddress.dhPublicKey` field of the queue URI.

### Where does it come from for Reply Queue messages?

`agentCbEncryptOnce` is **NOT used for Reply Queue messages**. It is only used for the **invitation** message (`sendInvitation` at `Client.hs:1654`):

```haskell
sendInvitation c nm userId connId
  (Compatible (SMPQueueInfo v SMPQueueAddress {smpServer, senderId, dhPublicKey}))
  (Compatible agentVersion) connReq connInfo = do
  msg <- mkInvitation
  sendOrProxySMPMessage ...
  where
    mkInvitation = do
      let agentEnvelope = AgentInvitation {agentVersion, connReq, connInfo}
      agentCbEncryptOnce v dhPublicKey . smpEncode $   -- <-- Creator's queue dhPublicKey
        SMP.ClientMessage SMP.PHEmpty (smpEncode agentEnvelope)
```

The "once" variant generates an **ephemeral one-time key pair** for each invocation. This is used because when sending an invitation, the sender doesn't yet have a persistent `SndQueue` with a stored `e2eDhSecret`.

### Reply Queue messages use `agentCbEncrypt` instead

For the Reply Queue, the Joiner has already computed a persistent `e2eDhSecret` in `newSndQueue`, so it uses `agentCbEncrypt` (the non-once version) which reads `e2eDhSecret` directly from the `SndQueue` record.

---

## Question 4: First Message vs. Subsequent Messages to Reply Queue

| Aspect | First Message (Confirmation) | Subsequent Messages |
|---|---|---|
| **Function** | `sendConfirmation` (Client.hs:1646) | `sendAgentMessage` (Client.hs:1799) |
| **Encryption** | `agentCbEncrypt sq (Just e2ePubKey)` | `agentCbEncrypt sq Nothing` |
| **e2ePubKey in header** | Yes — Joiner's public key included in `PubHeader` | No — `Nothing` in `PubHeader` |
| **Padding length** | `e2eEncConfirmationLength` (larger) | `e2eEncMessageLength` (standard) |
| **Shared secret** | `sq.e2eDhSecret` | Same `sq.e2eDhSecret` |
| **Purpose of pub key** | Creator needs it to compute the matching DH shared secret | Creator already computed it from the first message |
| **SMP private header** | `PHConfirmation sndPublicKey` or `PHEmpty` (if queue secured) | `PHEmpty` |
| **Auth key** | May or may not use `sndPrivateKey` depending on `queueMode` | Always uses `sndPrivateKey` |

### Critical difference explained

The **first message** includes the Joiner's `e2ePubKey` in the `ClientMsgEnvelope` header. The Creator needs this key to compute the shared secret:

```haskell
-- Creator side, Agent.hs:2946-2949 (processing confirmation)
let RcvQueue {e2ePrivKey = e2ePrivKey'} = rq
    SMPConfirmation {e2ePubKey = e2ePubKey'} = senderConf  -- Joiner's pub key from header
    dhSecret = C.dh' e2ePubKey' e2ePrivKey'                -- Creator computes same shared secret
setRcvQueueConfirmedE2E db rq dhSecret ...
```

After this, the Creator stores `dhSecret` in `RcvQueue.e2eDhSecret` and uses it to decrypt all subsequent messages. The Joiner's public key is no longer needed in subsequent message headers.

---

## Complete Key Flow Diagram

```
CREATOR                                    JOINER
═══════                                    ══════

1. newRcvQueue (Client.hs:1378)
   generates (e2eDhKey, e2ePrivKey)
   stores e2ePrivKey in RcvQueue
   publishes e2eDhKey in SMPQueueAddress
          ──── invitation URI ────→

2.                                    newSndQueue (Agent.hs:3366)
                                      extracts dhPublicKey as rcvE2ePubDhKey
                                      generates (e2ePubKey, e2ePrivKey)
                                      computes: e2eDhSecret = DH(rcvE2ePubDhKey, e2ePrivKey)
                                      stores in SndQueue: {e2eDhSecret, e2ePubKey=Just e2ePubKey}

3.                                    sendConfirmation (Client.hs:1646)
                                      agentCbEncrypt sq (Just e2ePubKey)
                                      → encrypts with e2eDhSecret
                                      → includes e2ePubKey in PubHeader
          ←── CONF message ─────

4. Receives CONF (Agent.hs:2946)
   extracts e2ePubKey from header
   computes: dhSecret = DH(e2ePubKey, e2ePrivKey)
   (This equals the Joiner's e2eDhSecret!)
   stores in RcvQueue.e2eDhSecret

5.                                    sendAgentMessage (Client.hs:1799)
                                      agentCbEncrypt sq Nothing
                                      → encrypts with same e2eDhSecret
                                      → no pub key in header (not needed)
          ←── MSG messages ─────

6. Decrypts with stored e2eDhSecret
   (same shared secret, from step 4)
```

---

## Summary

- The Joiner uses the **Creator's `dhPublicKey` from the original invitation** (embedded in `SMPQueueAddress`) to compute a shared E2E DH secret.
- `agentCbEncryptOnce` is for **invitations only**, not for Reply Queue messages.
- `agentCbEncrypt` is used for both the **confirmation** and **subsequent messages** to the Reply Queue.
- The only difference: the confirmation includes the Joiner's public key in the header so the Creator can compute the matching shared secret. Subsequent messages omit it.
- The per-queue E2E shared secret (`e2eDhSecret`) remains **constant** for the lifetime of the queue — it's a simple DH exchange, not a ratchet. The double-ratchet encryption happens at a **higher layer** (inside the encrypted payload).
