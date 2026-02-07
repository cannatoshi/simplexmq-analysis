# Auftrag 38a: SMP-Level Confirmation Struktur

## Zusammenfassung

**Die `smpReplyQueues` stecken NICHT im SMP-Level Confirmation Body und NICHT im `AgentMsgEnvelope`. Sie sind im ratchet-verschlüsselten `AgentMessage` (Typ `AgentConnInfoReply`), also NACH Ratchet-Decrypt.**

---

## Frage 1: Was empfängt Alice bei CONF auf ihrer RcvQueue?

Die Nachricht durchläuft folgende Entschlüsselungsschichten:

### Schicht 1: SMP-Server-Entschlüsselung (rcvDhSecret)
```
SMP.RcvMessage { msgId, msgBody = EncRcvMsgBody body }
  → agentCbDecrypt (rcvDhSecret rq) (cbNonce msgId) body
  → ClientRcvMsgBody { msgTs, msgFlags, msgBody }
```
Referenz: `src/Simplex/Messaging/Agent/Client.hs:1682-1686`

### Schicht 2: Parse ClientMsgEnvelope (unverschlüsselt im msgBody)
```
msgBody → parse → ClientMsgEnvelope { cmHeader = PubHeader phVer e2ePubKey_, cmNonce, cmEncBody }
```
Der `PubHeader` enthält die SMP-Client-Version und den **ephemeren DH-Public-Key** des Senders für die per-Queue E2E-Verschlüsselung.

Referenz: `src/Simplex/Messaging/Protocol.hs:1067-1078`

### Schicht 3: Per-Queue E2E Entschlüsselung (crypto_box)
```haskell
-- Agent.hs:2711-2713
let e2eDh = C.dh' e2ePubKey e2ePrivKey
decryptClientMessage e2eDh clientMsg
```

`decryptClientMessage` (Zeile 2885-2896):
```haskell
decryptClientMessage e2eDh SMP.ClientMsgEnvelope {cmNonce, cmEncBody} = do
  clientMsg <- liftEither $ agentCbDecrypt e2eDh cmNonce cmEncBody
  SMP.ClientMessage privHeader clientBody <- parseMessage clientMsg
  agentEnvelope <- parseMessage clientBody
  pure (privHeader, agentEnvelope)
```

**Nach crypto_box-Decrypt hat man:**
- `PrivHeader`: Entweder `PHConfirmation senderKey` (Buchstabe `'K'`) oder `PHEmpty` (`'_'`)
- `AgentMsgEnvelope`: Im Confirmation-Fall ein `AgentConfirmation`

### Schicht 3 Ergebnis — `AgentConfirmation`:
```haskell
-- Protocol.hs:772-777
data AgentMsgEnvelope
  = AgentConfirmation
      { agentVersion :: VersionSMPA,
        e2eEncryption_ :: Maybe (SndE2ERatchetParams 'C.X448),
        encConnInfo :: ByteString        -- ← NOCH VERSCHLÜSSELT (Ratchet)
      }
```

Wire-Format: `(agentVersion, 'C', e2eEncryption_, Tail encConnInfo)` — Zeile 796-797

**Wichtig**: `encConnInfo` ist zu diesem Zeitpunkt noch Ratchet-verschlüsselter Blob!

### Schicht 4: Ratchet-Entschlüsselung
```haskell
-- Agent.hs:2914-2922
(pk1, rcDHRs, pKem) <- withStore c (`getRatchetX3dhKeys` connId)
rcParams <- liftError cryptoError $ CR.pqX3dhRcv pk1 rcDHRs pKem e2eSndParams
let rc = CR.initRcvRatchet rcVs rcDHRs rcParams pqSupport'
(agentMsgBody_, rc', skipped) <- liftError cryptoError $ CR.rcDecrypt g rc M.empty encConnInfo
```

### Schicht 4 Ergebnis — `AgentMessage`:
```haskell
-- Protocol.hs:826-834
data AgentMessage
  = AgentConnInfo ConnInfo                             -- 'I'
  | AgentConnInfoReply (NonEmpty SMPQueueInfo) ConnInfo -- 'D' ("duplex")
  | AgentRatchetInfo ByteString                        -- 'R'
  | AgentMessage APrivHeader AMessage                  -- 'M'
```

Bei duplexHandshake (v2) wird `AgentConnInfoReply` erwartet:
```haskell
-- Agent.hs:2928-2930
parseMessage agentMsgBody >>= \case
  AgentConnInfoReply smpQueues connInfo -> do
    processConf connInfo SMPConfirmation {senderKey, e2ePubKey, connInfo,
                                          smpReplyQueues = L.toList smpQueues,
                                          smpClientVersion = phVer}
```

---

## Frage 2: Gibt es ein SMPConfirmation-Typ mit smpReplyQueues als Feld?

Ja, aber es ist ein **zusammengebauter** Typ — kein Wire-Format:

```haskell
-- Protocol.hs:758-770
data SMPConfirmation = SMPConfirmation
  { senderKey :: Maybe SndPublicAuthKey,   -- aus PHConfirmation (Schicht 3)
    e2ePubKey :: C.PublicKeyX25519,         -- aus PubHeader (Schicht 2)
    connInfo :: ConnInfo,                   -- aus AgentConnInfoReply (Schicht 4)
    smpReplyQueues :: [SMPQueueInfo],       -- aus AgentConnInfoReply (Schicht 4)
    smpClientVersion :: VersionSMPC         -- aus PubHeader (Schicht 2)
  }
```

Dieser Typ wird **nie direkt serialisiert/deserialisiert** über das Netzwerk. Er wird erst in `smpConfirmation` (Agent.hs:2902) aus Feldern verschiedener Schichten **zusammengebaut**:

| Feld | Herkunft | Schicht |
|------|----------|---------|
| `senderKey` | `PHConfirmation` PrivHeader | 3 (nach crypto_box) |
| `e2ePubKey` | `PubHeader.phE2ePubDhKey` | 2 (Klartext im Envelope) |
| `connInfo` | `AgentConnInfoReply` | 4 (nach Ratchet) |
| `smpReplyQueues` | `AgentConnInfoReply` | 4 (nach Ratchet) |
| `smpClientVersion` | `PubHeader.phVersion` | 2 (Klartext im Envelope) |

---

## Frage 3: Steckt die Reply Queue Info im PHConfirmation oder neben e2eEncryption Params?

**Nein.** `PHConfirmation` enthält ausschließlich den `senderKey`:

```haskell
-- Protocol.hs:1093-1106
data PrivHeader
  = PHConfirmation C.APublicAuthKey   -- NUR der Sender-Auth-Key
  | PHEmpty

-- Encoding:
smpEncode = \case
  PHConfirmation k -> "K" <> smpEncode k
  PHEmpty -> "_"
```

`AgentConfirmation` (die Schicht nach crypto_box) enthält:
- `agentVersion` — Agent-Protokoll-Version
- `e2eEncryption_` — Ratchet-DH-Parameter (für Ratchet-Init)
- `encConnInfo` — **verschlüsselter Blob** (Ratchet-Ciphertext)

Keine Reply-Queue-Informationen auf dieser Schicht. Die Reply Queues sind vollständig im Ratchet-Ciphertext verborgen.

---

## Frage 4: Exakter Parser-Code nach crypto_box-Decrypt

```haskell
-- Agent.hs:2885-2896
decryptClientMessage :: C.DhSecretX25519 -> SMP.ClientMsgEnvelope -> AM (SMP.PrivHeader, AgentMsgEnvelope)
decryptClientMessage e2eDh SMP.ClientMsgEnvelope {cmNonce, cmEncBody} = do
  clientMsg <- liftEither $ agentCbDecrypt e2eDh cmNonce cmEncBody
  SMP.ClientMessage privHeader clientBody <- parseMessage clientMsg
  agentEnvelope <- parseMessage clientBody
  pure (privHeader, agentEnvelope)
```

Dabei parst `parseMessage clientMsg` zuerst das `ClientMessage`:
```haskell
-- Protocol.hs:1108-1110
instance Encoding ClientMessage where
  smpEncode (ClientMessage h msg) = smpEncode h <> msg
  smpP = ClientMessage <$> smpP <*> (A.takeByteString)
```

Und `parseMessage clientBody` parst dann den `AgentMsgEnvelope`:
```haskell
-- Protocol.hs:804-809
smpP = do
  agentVersion <- smpP
  smpP >>= \case
    'C' -> do
      (e2eEncryption_, Tail encConnInfo) <- smpP
      pure AgentConfirmation {agentVersion, e2eEncryption_, encConnInfo}
```

Wire-Format nach crypto_box:
```
[PrivHeader][AgentVersion]['C'][Optional RatchetParams][encConnInfo...]
 ← privHdr → ← ─────────── AgentConfirmation ──────────────────── →
```

---

## Frage 5: Was genau wird ratchet-encrypted?

**`AgentConnInfoReply` = Reply-Queues + ConnInfo (Buchstabe `'D'`)** — beides zusammen wird ratchet-verschlüsselt.

### Sender-Seite (Agent.hs:3259-3268, mkConfirmation):
```haskell
mkConfirmation :: AgentMessage -> AM MsgBody
mkConfirmation aMessage = do
  currentE2EVersion <- asks $ maxVersion . e2eEncryptVRange . config
  withStore c $ \db -> runExceptT $ do
    let agentMsgBody = smpEncode aMessage       -- ← serialisiert AgentConnInfoReply
    ...
    let pqEnc = CR.pqSupportToEnc pqSupport
    (encConnInfo, _) <- agentRatchetEncrypt db cData agentMsgBody e2eEncConnInfoLength (Just pqEnc) currentE2EVersion
    pure . smpEncode $ AgentConfirmation {agentVersion = connAgentVersion, e2eEncryption_, encConnInfo}
```

Wobei `aMessage` von `mkAgentConfirmation` kommt (Zeile 3283-3288):
```haskell
mkAgentConfirmation c nm cData rq_ sq srv connInfo subMode = do
  (qInfo, service) <- case rq_ of
    Nothing -> createReplyQueue c nm cData sq subMode srv
    Just rq -> pure (SMPQueueInfo v $ rcvSMPQueueAddress rq, ...)
  pure (AgentConnInfoReply (qInfo :| []) connInfo, service)
```

### Wire-Format des ratchet-verschlüsselten Inhalts:
```haskell
-- Protocol.hs:839
AgentConnInfoReply smpQueues cInfo -> smpEncode ('D', smpQueues, Tail cInfo)
```

Also: `'D'` + serialisierte `NonEmpty SMPQueueInfo` + `ConnInfo`

### Empfänger-Seite (Agent.hs:2922-2930):
```haskell
(agentMsgBody_, rc', skipped) <- CR.rcDecrypt g rc M.empty encConnInfo
case agentMsgBody_ of
  Right agentMsgBody ->
    parseMessage agentMsgBody >>= \case
      AgentConnInfoReply smpQueues connInfo -> ...   -- 'D' → Queues + ConnInfo
      _ -> prohibited "conf: not AgentConnInfoReply"
```

### Alternative: initiating party's confirmation (Agent.hs:2290-2292):
Wenn die initiierende Partei antwortet, wird `AgentConnInfo connInfo` verwendet (Buchstabe `'I'`, nur ConnInfo, keine Reply Queues):
```haskell
enqueueConfirmation c cData sq connInfo e2eEncryption_ = do
  storeConfirmation c cData sq e2eEncryption_ $ AgentConnInfo connInfo
```

---

## Schichtmodell (Gesamtübersicht)

```
┌─────────────────────────────────────────────────────────────────┐
│  SMP Transport (TLS)                                           │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │  SMP Server Encryption (rcvDhSecret, NaCl crypto_box)     │  │
│  │  ┌─────────────────────────────────────────────────────┐  │  │
│  │  │  ClientMsgEnvelope                                   │  │  │
│  │  │  PubHeader: { phVer, e2ePubKey }     ← KLARTEXT     │  │  │
│  │  │  cmNonce + cmEncBody:                                │  │  │
│  │  │  ┌─────────────────────────────────────────────┐     │  │  │
│  │  │  │  Per-Queue E2E (crypto_box, e2eDhSecret)    │     │  │  │
│  │  │  │  ClientMessage:                              │     │  │  │
│  │  │  │    PrivHeader: PHConfirmation senderKey      │     │  │  │
│  │  │  │    AgentConfirmation:                        │     │  │  │
│  │  │  │      agentVersion                            │     │  │  │
│  │  │  │      e2eEncryption_ (Ratchet-DH-Params)      │     │  │  │
│  │  │  │      encConnInfo:                            │     │  │  │
│  │  │  │      ┌───────────────────────────────────┐   │     │  │  │
│  │  │  │      │  Double Ratchet Encryption         │   │     │  │  │
│  │  │  │      │  AgentConnInfoReply ('D'):         │   │     │  │  │
│  │  │  │      │    smpQueues :: NE SMPQueueInfo    │   │     │  │  │
│  │  │  │      │    connInfo  :: ByteString         │   │     │  │  │
│  │  │  │      └───────────────────────────────────┘   │     │  │  │
│  │  │  └─────────────────────────────────────────────┘     │  │  │
│  │  └─────────────────────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

## Schlussfolgerung

Die `smpReplyQueues` (= `NonEmpty SMPQueueInfo` im `AgentConnInfoReply`) sind **vollständig ratchet-verschlüsselt**. Sie befinden sich auf der innersten Verschlüsselungsschicht (Schicht 4). Weder der SMP-Server noch ein Beobachter der per-Queue-E2E-Schicht kann die Reply-Queue-Adressen sehen.

Der `SMPConfirmation`-Typ ist lediglich ein internes Aggregat, das Felder aus allen vier Schichten zusammenführt, nachdem sämtliche Entschlüsselungen abgeschlossen sind.
