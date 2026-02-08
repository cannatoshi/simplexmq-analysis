# Analysis 39d: AM_CONN_INFO Trigger Verification

**Question:** Is AM_CONN_INFO triggered by our SMP ACK or by a Delivery Receipt?

**Answer:** Neither. AM_CONN_INFO is triggered by receiving an **SMP.MSG** containing an `AgentConnInfo` payload.

## Flow

### 1. Initiator sends AgentConnInfo (Agent.hs:3290-3293)

```haskell
enqueueConfirmation c cData sq connInfo e2eEncryption_ = do
  storeConfirmation c cData sq e2eEncryption_ $ AgentConnInfo connInfo
  lift $ submitPendingMsg c cData sq
```

Message type dispatched at Agent.hs:1784-1802:

```haskell
AM_CONN_INFO -> sendConfirmation c NRMBackground sq msgBody
```

### 2. Receiver processes SMP.MSG → emits INFO (Agent.hs:2956-2972)

```haskell
AgentConnInfo connInfo -> do
  notify $ INFO pqSupport connInfo      -- AM_CONN_INFO event to app
  let dhSecret = C.dh' e2ePubKey e2ePrivKey
  ...
  case senderKey of
    Just k  -> enqueueCmd $ ICDuplexSecure rId k
    Nothing -> notify $ CON pqEncryption  -- CON follows immediately if !senderCanSecure
```

### 3. SMP ACK does NOT trigger AM_CONN_INFO (Agent.hs:2640-2643)

```haskell
SMP.ACK _ -> case respOrErr of
  Right msg@SMP.MSG {} -> runProcessSMP rq conn (toConnData conn) msg
  _ -> pure ()  -- no AM_CONN_INFO here
```

ACK only acknowledges message receipt to the SMP server.

### 4. Delivery Receipts produce RCVD, not INFO (Agent.hs:3008-3031)

```haskell
A_RCVD rcpts -> qDuplex conn'' "RCVD" $ messagesRcvd rcpts msgMeta
```

## Wire Format

- `AM_CONN_INFO` → wire tag `"C"` (Protocol.hs:868)
- `AM_CONN_INFO_REPLY` → wire tag `"D"` (Protocol.hs:869)

## senderCanSecure (Protocol.hs:611-614)

```haskell
senderCanSecure :: Maybe QueueMode -> Bool
senderCanSecure = \case
  Just QMMessaging -> True
  _ -> False
```

Determines whether CON follows immediately after INFO, or whether ICDuplexSecure runs first.

## Summary

| Mechanism        | Triggers AM_CONN_INFO? | What it does instead              |
|------------------|------------------------|-----------------------------------|
| SMP.MSG          | **Yes**                | Contains AgentConnInfo → INFO     |
| SMP ACK          | No                     | Acknowledges to server            |
| Delivery Receipt | No                     | Emits RCVD event                  |
