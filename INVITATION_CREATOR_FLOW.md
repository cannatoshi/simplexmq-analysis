# Invitation Creator (QR Code Generator) — Complete Ratchet Flow

## Overview

This document traces the **exact code path** for the party that **creates** the
invitation (generates the QR code / invitation link) in the SimpleX Messaging
Protocol. It covers: receiving the joiner's confirmation, initializing the
ratchet, and encrypting the first outgoing message.

Key files:
- `src/Simplex/Messaging/Agent.hs` — Agent protocol logic
- `src/Simplex/Messaging/Crypto/Ratchet.hs` — Double ratchet implementation

---

## 1. Receiving the AgentConfirmation from the Joiner

### Entry point: Agent.hs:2710-2714

The joiner's confirmation message arrives as an SMP message. The raw SMP
envelope is decrypted with the queue-level e2e DH key, yielding:

```haskell
-- Agent.hs:2714
(SMP.PHConfirmation senderKey, AgentConfirmation {e2eEncryption_, encConnInfo, agentVersion})
```

This dispatches to **`smpConfirmation`** (Agent.hs:2901).

### Processing: smpConfirmation (Agent.hs:2901-2953)

The connection status is `New` and connection type is `RcvConnection` (the
creator only has a receive queue at this point). This triggers the
invitation-creator branch at line 2912:

```haskell
-- Agent.hs:2914-2922
(RcvConnection _ _, Just (CR.AE2ERatchetParams _ e2eSndParams@(CR.E2ERatchetParams e2eVersion _ _ _))) -> do
  (pk1, rcDHRs, pKem) <- withStore c (`getRatchetX3dhKeys` connId)             -- line 2916
  rcParams <- liftError cryptoError $ CR.pqX3dhRcv pk1 rcDHRs pKem e2eSndParams -- line 2917
  let rcVs = CR.RatchetVersions {current = e2eVersion, maxSupported = maxVersion e2eEncryptVRange}
      pqSupport' = pqSupport `CR.pqSupportAnd` versionPQSupport_ agentVersion (Just e2eVersion)
      rc = CR.initRcvRatchet rcVs rcDHRs rcParams pqSupport'                    -- line 2920
  g <- asks random
  (agentMsgBody_, rc', skipped) <- liftError cryptoError $
    CR.rcDecrypt g rc M.empty encConnInfo                                        -- line 2922
```

### Step A: pqX3dhRcv (Ratchet.hs:483-488)

```haskell
-- Ratchet.hs:482-488
-- this is used by the peer that created new connection, after receiving the reply
pqX3dhRcv rpk1 rpk2 rpKem_ (E2ERatchetParams v sk1 sk2 sKem_) = do
  kem_ <- rcvPq
  let initParams = pqX3dh (sk1, publicKey rpk1) (dh' sk2 rpk1) (dh' sk1 rpk2) (dh' sk2 rpk2) (snd <$> kem_)
  pure (initParams, fst <$> kem_)
```

Parameters:
- `rpk1` = creator's first private key (key #1, originally sent in invitation)
- `rpk2` = creator's second private key / rcDHRs (key #2, sent in invitation)
- `sk1` = joiner's first public key (received in the confirmation)
- `sk2` = joiner's second public key (received in the confirmation)

This calls `pqX3dh` (Ratchet.hs:499-508) which computes:
- `assocData` (see Section 4 below)
- `ratchetKey` via HKDF from the three DH outputs + optional KEM shared secret
- `sndHK`, `rcvNextHK` header keys

### Step B: initRcvRatchet (Ratchet.hs:674-699)

```haskell
-- Ratchet.hs:674-699
initRcvRatchet rcVersion rcDHRs (RatchetInitParams {assocData, ratchetKey, sndHK, rcvNextHK, kemAccepted}, rcPQRs_) pqSupport =
  Ratchet
    { rcVersion,
      rcAD = assocData,
      rcDHRs,
      rcRK = ratchetKey,
      rcSnd = Nothing,    -- *** CANNOT SEND YET ***
      rcRcv = Nothing,    -- *** NO RECEIVE RATCHET YET ***
      rcNHKs = rcvNextHK,
      rcNHKr = sndHK,
      ...
    }
```

**Critical**: After `initRcvRatchet`, both `rcSnd` and `rcRcv` are `Nothing`.
The creator cannot encrypt yet. The ratchet is in "Bob's initial state" per the
Double Ratchet spec — it needs the first incoming message to perform the DH
ratchet step.

### Step C: rcDecrypt advances the ratchet (Ratchet.hs:998-1071)

`rcDecrypt` is called at Agent.hs:2922 to decrypt the joiner's confirmation
body (`encConnInfo`). Since `rcRcv = Nothing`:

1. **Ratchet.hs:1143** — `decryptRcHeader Nothing hdr` falls through to
   `decryptNextHeader` which tries `rcNHKr`
2. Returns `AdvanceRatchet`
3. **Ratchet.hs:1043-1071** — `ratchetStep` performs the full DH ratchet step:

```haskell
-- Ratchet.hs:1046-1064
(_, rcDHRs') <- atomically $ generateKeyPair @a g              -- new DH key pair
let (rcRK', rcCKr', rcNHKr') = rootKdf rcRK msgDHRs rcDHRs kemSS   -- recv chain
    (rcRK'', rcCKs', rcNHKs') = rootKdf rcRK' msgDHRs rcDHRs' kemSS' -- send chain
pure rc'
  { rcDHRs = rcDHRs',
    rcSnd = Just SndRatchet {rcDHRr = msgDHRs, rcCKs = rcCKs', rcHKs = rcNHKs},  -- *** NOW CAN SEND ***
    rcRcv = Just RcvRatchet {rcCKr = rcCKr', rcHKr = rcNHKr},
    ...
  }
```

**After `rcDecrypt`, the returned `rc'` has `rcSnd = Just ...` — the creator
can now encrypt messages.**

### Storage and notification (Agent.hs:2935-2953)

```haskell
-- Agent.hs:2944-2953
liftIO $ do
  createRatchet db connId rc'                                  -- line 2945: store the advanced ratchet
  let dhSecret = C.dh' e2ePubKey' e2ePrivKey'
  setRcvQueueConfirmedE2E db rq dhSecret $ min v v'           -- line 2949
createConfirmation db g newConfirmation                        -- line 2951
notify $ CONF confId pqSupport' srvs connInfo                 -- line 2953: user sees CONF
```

---

## 2. Between Receiving Confirmation and Being Able to Send

### User calls allowConnection (LET) — Agent.hs:1224-1231

```haskell
allowConnection' c connId confId ownConnInfo = withConnLock c connId "allowConnection" $ do
  withStore c (`getConn` connId) >>= \case
    SomeConn _ (RcvConnection _ RcvQueue {server, rcvId}) -> do
      AcceptedConfirmation {senderConf = SMPConfirmation {senderKey}} <-
        withStore c $ \db -> acceptConfirmation db confId ownConnInfo
      enqueueCommand c "" connId (Just server) . AInternalCommand $ ICAllowSecure rcvId senderKey
```

This enqueues an async `ICAllowSecure` command.

### ICAllowSecure handler — Agent.hs:1527-1548

```haskell
ICAllowSecure _rId senderKey -> ...
  case conn of
    RcvConnection cData rq -> do
      mapM_ (secure rq) senderKey                               -- secure the receive queue
      mapM_ (connectReplyQueues c cData ownConnInfo Nothing)
            (L.nonEmpty $ smpReplyQueues senderConf)             -- create SndQueue + send reply
```

### connectReplyQueues — Agent.hs:3227-3240

```haskell
connectReplyQueues c cData@ConnData {userId, connId} ownConnInfo sq_ (qInfo :| _) = do
  sq' <- maybe upgradeConn pure sq_       -- creates SndQueue, upgrades to DuplexConnection
  void $ agentSecureSndQueue c NRMBackground cData sq'
  enqueueConfirmation c cData sq' ownConnInfo Nothing  -- encrypts + enqueues the reply
```

---

## 3. First Message Encryption by the Creator

### enqueueConfirmation -> storeConfirmation (Agent.hs:3290-3309)

```haskell
-- Agent.hs:3303-3305
let pqEnc = CR.pqSupportToEnc pqSupport
(encConnInfo, pqEncryption) <- agentRatchetEncrypt db cData agentMsgStr e2eEncConnInfoLength (Just pqEnc) currentE2EVersion
let msgBody = smpEncode $ AgentConfirmation {agentVersion = v, e2eEncryption_, encConnInfo}
```

### agentRatchetEncrypt (Agent.hs:3339-3343)

```haskell
agentRatchetEncrypt db cData msg getPaddedLen pqEnc_ currentE2EVersion = do
  (mek, paddedLen, pqEnc) <- agentRatchetEncryptHeader db cData getPaddedLen pqEnc_ currentE2EVersion  -- line 3341
  encMsg <- ... $ CR.rcEncryptMsg mek paddedLen msg                                                     -- line 3342
  pure (encMsg, pqEnc)
```

### agentRatchetEncryptHeader (Agent.hs:3345-3351)

```haskell
agentRatchetEncryptHeader db ConnData {connId, ...} getPaddedLen pqEnc_ currentE2EVersion = do
  rc <- ExceptT $ getRatchet db connId                                       -- line 3347: load ratchet from DB
  (mek, rc') <- ... $ CR.rcEncryptHeader rc pqEnc_ currentE2EVersion         -- line 3349
  liftIO $ updateRatchet db connId rc' CR.SMDNoChange                        -- line 3350: save updated ratchet
```

### rcEncryptHeader (Ratchet.hs:902-937)

```haskell
rcEncryptHeader rc@Ratchet {rcSnd = Just sr@SndRatchet {rcCKs, rcHKs}, ..., rcAD = Str rcAD, ...} pqEnc_ supportedE2EVersion = do
  let (ck', mk, iv, ehIV) = chainKdf rcCKs                                    -- line 906: derive message key
  -- Encrypt the header using header key, with rcAD as additional authenticated data
  (ehAuthTag, ehBody) <- encryptAEAD rcHKs ehIV (paddedHeaderLen ...) rcAD (msgHeader ...)  -- line 918
  let msgEncryptKey = MsgEncryptKey
        { msgRcAD = rcAD,          -- associated data carried forward to message encryption
          msgKey = MessageKey mk iv,
          msgEncHeader = emHeader,  -- the encrypted header
          ...
        }
  pure (msgEncryptKey, rc')
```

### rcEncryptMsg (Ratchet.hs:970-975)

```haskell
rcEncryptMsg MsgEncryptKey {msgKey = MessageKey mk iv, msgRcAD, msgEncHeader, ...} paddedMsgLen msg = do
  -- AEAD additional data = rcAD || encrypted_header
  (emAuthTag, emBody) <- encryptAEAD mk iv paddedMsgLen (msgRcAD <> msgEncHeader) msg  -- line 973
```

---

## 4. The rcAD Value — Exact Byte Order

### Computation in pqX3dh (Ratchet.hs:499-503)

```haskell
pqX3dh (sk1, rk1) dh1 dh2 dh3 kemAccepted =
  RatchetInitParams {assocData, ...}
  where
    assocData = Str $ pubKeyBytes sk1 <> pubKeyBytes rk1
```

### For the creator (pqX3dhRcv, Ratchet.hs:487):

```haskell
pqX3dh (sk1, publicKey rpk1) ...
-- sk1          = joiner's first public key (from received E2ERatchetParams)
-- publicKey rpk1 = creator's first public key (own key)
```

### For the joiner (pqX3dhSnd, Ratchet.hs:471):

```haskell
pqX3dh (publicKey spk1, rk1) ...
-- publicKey spk1 = joiner's first public key (own key)
-- rk1            = creator's first public key (from received E2ERatchetParams)
```

### Result — both parties compute the same value:

```
rcAD = pubKeyBytes(joiner_public_key_1) || pubKeyBytes(creator_public_key_1)
```

**Byte order: JOINER's key FIRST, CREATOR's key SECOND.**

In X3DH terminology:
- Joiner = Alice (initiator/sender) — first
- Creator = Bob (responder/receiver) — second

The comment at Ratchet.hs:438 confirms: `"used by party initiating connection,
Bob in double-ratchet spec"` — the creator is Bob. The comment at Ratchet.hs:466
confirms: `"this is used by the peer joining the connection"` — the joiner is
Alice.

`rcAD` is set once during ratchet initialization (Ratchet.hs:679) and **never
changes** for the lifetime of the ratchet.

### How rcAD is used in encryption:

1. **Header AEAD** (Ratchet.hs:918): `encryptAEAD rcHKs ehIV paddedLen rcAD header`
2. **Message AEAD** (Ratchet.hs:973): `encryptAEAD mk iv paddedLen (rcAD <> encHeader) msg`

---

## 5. Summary: Complete Code Path

| Step | Location | What Happens |
|------|----------|-------------|
| 1 | Agent.hs:2714 | Receive `AgentConfirmation` with `PHConfirmation` header |
| 2 | Agent.hs:2916 | Load creator's X3DH private keys from DB (`getRatchetX3dhKeys`) |
| 3 | Agent.hs:2917 / Ratchet.hs:485 | `pqX3dhRcv` computes shared secrets + `assocData = joiner_key \|\| creator_key` |
| 4 | Agent.hs:2920 / Ratchet.hs:676 | `initRcvRatchet` creates ratchet with `rcSnd=Nothing`, `rcRcv=Nothing` |
| 5 | Agent.hs:2922 / Ratchet.hs:998,1044 | `rcDecrypt` → `ratchetStep` performs DH ratchet, sets `rcSnd=Just(...)` |
| 6 | Agent.hs:2945 | Store advanced ratchet `rc'` to database |
| 7 | Agent.hs:2953 | Notify user with `CONF confId pqSupport' srvs connInfo` |
| 8 | Agent.hs:1224 | User calls `allowConnection` (LET command) |
| 9 | Agent.hs:1230 | Enqueue `ICAllowSecure` async command |
| 10 | Agent.hs:1527 | `ICAllowSecure` handler: secure receive queue |
| 11 | Agent.hs:3227-3236 | `connectReplyQueues`: create SndQueue, upgrade to duplex, call `enqueueConfirmation` |
| 12 | Agent.hs:3304 / 3341 | `agentRatchetEncrypt` → `agentRatchetEncryptHeader` |
| 13 | Agent.hs:3349 / Ratchet.hs:904 | `rcEncryptHeader`: derive message key from chain key, encrypt header with rcAD |
| 14 | Agent.hs:3342 / Ratchet.hs:971 | `rcEncryptMsg`: encrypt message body with `rcAD \|\| encHeader` as AEAD AD |
