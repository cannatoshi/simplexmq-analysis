# Analyse: HELLO-Nachricht senden (Accepting Party)

## Überblick

Die Accepting Party sendet HELLO als allererste ratchet-verschlüsselte Nachricht
nach Empfang der Confirmation. Der Flow ist:

```
Accepting Party                          SMP Server
     |                                       |
     |-- KEY <senderPubAuthKey> ------------>|   (Queue sichern)
     |<------------ OK ---------------------|
     |                                       |
     |-- SEND <flags> <encryptedBody> ----->|   (HELLO senden)
     |<------------ OK ---------------------|
```

Quellcode-Referenz: `src/Simplex/Messaging/Agent.hs:1549-1551`
```haskell
ICDuplexSecure _rId senderKey -> withServer' . tryWithLock "ICDuplexSecure"
  . withDuplexConn $ \(DuplexConnection cData (rq :| _) (sq :| _)) -> do
    secure rq senderKey              -- KEY Command
    void $ enqueueMessage c cData sq SMP.MsgFlags {notification = True} HELLO
```

---

## 1. Vollständiges Byte-Layout: AgentMessage bis SMP SEND

### Schicht 1: AgentMessage (Klartext vor Verschlüsselung)

```
AgentMessage = 'M' ++ APrivHeader ++ AMessage

APrivHeader  = smpEncode(sndMsgId) ++ smpEncode(prevMsgHash)
AMessage     = 'H'   (für HELLO)
```

Quelle: `src/Simplex/Messaging/Agent/Protocol.hs:836-841`
```haskell
instance Encoding AgentMessage where
  smpEncode = \case
    AgentMessage hdr aMsg -> smpEncode ('M', hdr, aMsg)
```

Quelle: `src/Simplex/Messaging/Agent/Protocol.hs:910-913`
```haskell
instance Encoding APrivHeader where
  smpEncode APrivHeader {sndMsgId, prevMsgHash} =
    smpEncode (sndMsgId, prevMsgHash)
```

Quelle: `src/Simplex/Messaging/Agent/Protocol.hs:1038`
```haskell
instance Encoding AMessage where
  smpEncode = \case
    HELLO -> smpEncode HELLO_    -- encodes to "H"
```

Für das erste HELLO ist `sndMsgId = 1` und `prevMsgHash = ""` (leerer Hash,
da keine vorherige Nachricht existiert).

**Konkretes Byte-Layout (Klartext):**
```
Byte:  'M' | sndMsgId (Word64 BE, 8 Bytes) | prevMsgHash (len-prefixed ByteString) | 'H'
       0x4D | 0x00..01                       | 0x00 (leerer Hash = 0-Byte String)    | 0x48
```

### Schicht 2: Double-Ratchet-Verschlüsselung (EncRatchetMessage)

Die AgentMessage-Bytes werden durch den Double Ratchet verschlüsselt:

```
rcEncryptHeader  →  verschlüsselt den MsgHeader mit HKs (Header Key Send)
rcEncryptMsg     →  verschlüsselt die AgentMessage-Bytes mit dem abgeleiteten Message Key
```

Quelle: `src/Simplex/Messaging/Crypto/Ratchet.hs:902-937`
```haskell
rcEncryptHeader rc@Ratchet {rcSnd = Just sr@SndRatchet {rcCKs, rcHKs}, ...} = do
  let (ck', mk, iv, ehIV) = chainKdf rcCKs      -- CKs → neuer CK + Message Key
  (ehAuthTag, ehBody) <- encryptAEAD rcHKs ehIV  -- Header mit HKs verschlüsseln
                           (paddedHeaderLen v rcSupportKEM') rcAD
                           (msgHeader v maxSupported')
  -- ...
```

Quelle: `src/Simplex/Messaging/Crypto/Ratchet.hs:970-975`
```haskell
rcEncryptMsg MsgEncryptKey {msgKey = MessageKey mk iv, msgRcAD, msgEncHeader} paddedMsgLen msg = do
  (emAuthTag, emBody) <- encryptAEAD mk iv paddedMsgLen (msgRcAD <> msgEncHeader) msg
  let msg' = encodeEncRatchetMessage v EncRatchetMessage {emHeader = msgEncHeader, emBody, emAuthTag}
  pure msg'
```

**EncRatchetMessage Wire-Format:**

Quelle: `src/Simplex/Messaging/Crypto/Ratchet.hs:779-781`
```haskell
encodeEncRatchetMessage v EncRatchetMessage {emHeader, emBody, emAuthTag} =
  encodeLarge v emHeader <> smpEncode (emAuthTag, Tail emBody)
```

```
EncRatchetMessage =
  [1 oder 2 Bytes: Header-Länge]     -- 1 Byte wenn v < pqRatchetE2EEncryptVersion, sonst 2 Bytes
  [emHeader: verschlüsselter Header]  -- AEAD(HKs, MsgHeader), gepaddet auf 88 bzw. 2310 Bytes
  [16 Bytes: emAuthTag]               -- AEAD Auth-Tag des Message Body
  [emBody: verschlüsselter Body]      -- AEAD(mk, AgentMessage-Bytes)
```

**Verschlüsselter Header-Inhalt (MsgHeader, vor Verschlüsselung):**

Quelle: `src/Simplex/Messaging/Crypto/Ratchet.hs:703-710`
```haskell
data MsgHeader a = MsgHeader
  { msgMaxVersion :: VersionE2E,    -- max unterstützte Ratchet-Version
    msgDHRs :: PublicKey a,          -- Öffentlicher DH-Ratchet-Key des Senders
    msgKEM :: Maybe ARKEMParams,     -- Optional: PQ-KEM-Parameter (ab v3)
    msgPN :: Word32,                 -- Previous chain Ns (für übersprungene Keys)
    msgNs :: Word32                  -- Nachrichtennummer in der Send-Chain
  }
```

### Schicht 3: AgentMsgEnvelope

Die EncRatchetMessage-Bytes werden in einen AgentMsgEnvelope verpackt:

Quelle: `src/Simplex/Messaging/Agent/Protocol.hs:794-799`
```haskell
instance Encoding AgentMsgEnvelope where
  smpEncode = \case
    AgentMsgEnvelope {agentVersion, encAgentMessage} ->
      smpEncode (agentVersion, 'M', Tail encAgentMessage)
```

```
AgentMsgEnvelope =
  [agentVersion (Word16 BE)]    -- Agent-Protokoll-Version
  ['M' = 0x4D]                  -- Typ-Marker für verschlüsselte Nachricht
  [encAgentMessage bytes]       -- Die EncRatchetMessage von oben
```

### Schicht 4: Per-Queue E2E-Verschlüsselung (ClientMessage → ClientMsgEnvelope)

Quelle: `src/Simplex/Messaging/Agent/Client.hs:1799-1803`
```haskell
sendAgentMessage c sq@SndQueue {sndId, sndPrivateKey} msgFlags agentMsg = do
  let clientMsg = SMP.ClientMessage SMP.PHEmpty agentMsg
  msg <- agentCbEncrypt sq Nothing $ smpEncode clientMsg
  sendOrProxySMPMessage c NRMBackground userId server connId "<MSG>"
    (Just sndPrivateKey) sndId msgFlags msg
```

**ClientMessage (vor CB-Verschlüsselung):**

Quelle: `src/Simplex/Messaging/Protocol.hs:1091-1110`
```haskell
data ClientMessage = ClientMessage PrivHeader ByteString

instance Encoding ClientMessage where
  smpEncode (ClientMessage h msg) = smpEncode h <> msg

data PrivHeader = PHConfirmation C.APublicAuthKey | PHEmpty

instance Encoding PrivHeader where
  smpEncode = \case
    PHConfirmation k -> "K" <> smpEncode k
    PHEmpty -> "_"
```

Für HELLO wird `PHEmpty` verwendet, also `PrivHeader = '_'` (0x5F).

```
ClientMessage = '_' ++ AgentMsgEnvelope-Bytes
```

**agentCbEncrypt** verschlüsselt dies zu einem `ClientMsgEnvelope`:

Quelle: `src/Simplex/Messaging/Agent/Client.hs:1925-1933`
```haskell
agentCbEncrypt SndQueue {e2eDhSecret, smpClientVersion} e2ePubKey msg = do
  cmNonce <- atomically . C.randomCbNonce =<< asks random
  let paddedLen = maybe SMP.e2eEncMessageLength (const SMP.e2eEncConfirmationLength) e2ePubKey
  cmEncBody <- liftEither . first cryptoError $
    C.cbEncrypt e2eDhSecret cmNonce msg paddedLen
  let cmHeader = SMP.PubHeader smpClientVersion e2ePubKey
  pure $ smpEncode SMP.ClientMsgEnvelope {cmHeader, cmNonce, cmEncBody}
```

```
ClientMsgEnvelope =
  [PubHeader: smpClientVersion (Word16) ++ e2ePubKey (Nothing → 0x00)]
  [CbNonce: 24 Bytes random]
  [cmEncBody: NaCl crypto_box verschlüsselt, gepaddet auf e2eEncMessageLength]
```

Für HELLO: `e2ePubKey = Nothing` (kein öffentlicher Schlüssel mitgesendet).

### Schicht 5: SMP SEND Command

```
SEND <flags> <ClientMsgEnvelope-Bytes>
```

Quelle: `src/Simplex/Messaging/Protocol.hs:563, 1672-1708`
```haskell
SEND :: MsgFlags -> MsgBody -> Command Sender

encodeProtocol v = \case
  SEND flags msg -> e (SEND_, ' ', flags, ' ', Tail msg)
```

### Schicht 6: SMP Transmission (auf dem TLS-Kanal)

```
SentRawTransmission =
  [Auth-Bytes (Signatur oder Authenticator)]   -- tEncodeAuth
  [SessionId]                                   -- TLS Finished (wenn nicht implizit)
  [CorrId]                                      -- Random Nonce (24 Bytes)
  [EntityId = SenderId]                         -- Queue-ID
  [Command = "SEND " ++ flags ++ " " ++ body]   -- Der SEND-Befehl
```

Quelle: `src/Simplex/Messaging/Protocol.hs:2175-2193`

---

## 2. SEND Command Auth-Signatur

### Welcher Key signiert?

**`SndPrivateAuthKey`** (snd_auth_key) — NICHT rcv_auth_key.

Quelle: `src/Simplex/Messaging/Agent/Client.hs:1800-1803`
```haskell
sendAgentMessage c sq@SndQueue {sndPrivateKey} msgFlags agentMsg = do
  -- ...
  sendOrProxySMPMessage c NRMBackground userId server connId "<MSG>"
    (Just sndPrivateKey) sndId msgFlags msg
                  ^^^^^^^^^^^^^^^^
```

Der `sndPrivateKey` aus der `SndQueue` wird als `Maybe SndPrivateAuthKey`
an `sendSMPMessage` weitergereicht:

Quelle: `src/Simplex/Messaging/Client.hs:1011-1015`
```haskell
sendSMPMessage :: SMPClient -> NetworkRequestMode -> Maybe SndPrivateAuthKey
               -> SenderId -> MsgFlags -> MsgBody -> ExceptT SMPClientError IO ()
sendSMPMessage c nm spKey sId flags msg =
  sendSMPCommand c nm spKey sId (SEND flags msg)
```

### Wie wird signiert?

Quelle: `src/Simplex/Messaging/Client.hs:1352-1371`
```haskell
authTransmission thAuth serviceAuth pKey_ nonce t = traverse authenticate pKey_
  where
    authenticate (C.APrivateAuthKey a pk) = case a of
      C.SX25519 -> case thAuth of
        Just THAuthClient {peerServerPubKey = k} ->
          Right $ TAAuthenticator $ C.cbAuthenticate k pk nonce t'
      C.SEd25519 -> sign pk        -- Ed25519-Signatur
      C.SEd448 -> sign pk          -- Ed448-Signatur
```

- **X25519-Keys (ab SMP v7):** `cbAuthenticate` — NaCl crypto_box Authenticator
  (verschlüsselter Hash, kein Signatur-Schema)
- **Ed25519/Ed448 (SMP v6):** Klassische digitale Signatur

### Was genau wird signiert?

```
signedData = smpEncode(sessionId) ++ smpEncode(corrId) ++ smpEncode(senderId) ++ encodeProtocol(SEND flags body)
```

Der Server verifiziert gegen den gespeicherten `SndPublicAuthKey` der Queue.

---

## 3. Queue Securing vor HELLO

### Was passiert?

Vor dem HELLO sendet die Accepting Party den SMP-Befehl `KEY` an den Server,
um die Queue zu "sichern". Das registriert den SndPublicAuthKey beim Server.

### Warum ist das nötig?

Ohne `KEY` kennt der Server den Sender-Auth-Key nicht und kann die SEND-Signatur
nicht verifizieren. Die Queue akzeptiert dann SEND von jedem (unsignierte Sends
im unsicheren Zustand) — oder lehnt signierte SEND-Befehle ab, je nach
Server-Version.

### Wire-Level: KEY Command

```
[Auth (RcvPrivateAuthKey-Signatur)] [SessionId] [CorrId] [RecipientId] KEY <SndPublicAuthKey>
```

Quelle: `src/Simplex/Messaging/Protocol.hs:548,1685`
```haskell
KEY :: SndPublicAuthKey -> Command Recipient

encodeProtocol v = \case
  KEY k -> e (KEY_, ' ', k)
```

Wichtig: `KEY` ist ein **Recipient-Command** — signiert mit dem `RcvPrivateAuthKey`,
nicht dem Sender-Key. Nur der Queue-Empfänger darf den Sender-Key setzen.

### Agent-Flow

Quelle: `src/Simplex/Messaging/Agent/Client.hs:1688-1691`
```haskell
secureQueue :: AgentClient -> NetworkRequestMode -> RcvQueue
            -> SndPublicAuthKey -> AM ()
secureQueue c nm rq@RcvQueue {rcvId, rcvPrivateKey} senderKey =
  withSMPClient c nm rq "KEY <key>" $ \smp ->
    secureSMPQueue smp nm rcvPrivateKey rcvId senderKey
```

Quelle: `src/Simplex/Messaging/Client.hs:922-923`
```haskell
secureSMPQueue :: SMPClient -> NetworkRequestMode -> RcvPrivateAuthKey
              -> RecipientId -> SndPublicAuthKey -> ExceptT SMPClientError IO ()
secureSMPQueue c nm rpKey rId senderKey =
  okSMPCommand (KEY senderKey) c nm rpKey rId
```

### Woher kommt der senderKey?

Der senderKey ist der `SndPublicAuthKey` des Initiators. Er wird übermittelt:

1. **In der Confirmation-Nachricht** als `PHConfirmation sndPublicKey`
   (wenn `queueMode = QMContact`, unsicherer Modus), oder
2. **Durch einen separaten `SKEY`-Befehl** vom Sender
   (wenn `queueMode = QMMessaging`, sicherer Modus via `agentSecureSndQueue`)

Bei QMMessaging ruft der Sender `SKEY <sndPublicKey>` auf seinen eigenen
SenderId auf, und die Accepting Party ruft `KEY <sndPublicKey>` auf ihren
RecipientId auf.

### Reihenfolge

```
1. secure rq senderKey    →  KEY <senderKey>  an Server (signiert mit RcvPrivateAuthKey)
2. Server antwortet OK
3. enqueueMessage HELLO   →  SEND <flags> <body>  an Server (signiert mit SndPrivateAuthKey)
```

Ja, die Queue MUSS gesichert werden bevor HELLO gesendet wird. Andernfalls
kann der Server die SEND-Signatur nicht verifizieren.

---

## 4. Ratchet-State zum Zeitpunkt des HELLO-Sendens

### Wer sendet zuerst?

Die **Initiating Party** (Alice) ruft `initSndRatchet` auf — sie hat die
Send-Chain (`rcSnd = Just ...`) und sendet die erste Nachricht.

Die **Accepting Party** (Bob) ruft `initRcvRatchet` auf — sie hat zunächst
`rcSnd = Nothing` und kann NICHT sofort senden.

**ABER:** In der simplexmq-Implementierung sendet die Accepting Party das HELLO
über `enqueueMessage`, was den Ratchet bereits in den sendefähigen Zustand
versetzt hat. Der Ratchet wird beim Verarbeiten der Confirmation initialisiert.

### Welcher Ratchet wird für HELLO verwendet?

Die Accepting Party ist der **Initiator der Ratchet-Kommunikation** auf dieser
Queue-Richtung. Beim Aufsetzen des Duplex-Handshakes:

- Die **Accepting Party erstellt** die Reply-Queue und sendet die E2E-Parameter
- Sie initialisiert `initSndRatchet` (NICHT `initRcvRatchet`) für die
  Sende-Richtung auf der Reply-Queue

Quelle: `src/Simplex/Messaging/Crypto/Ratchet.hs:643-666`
```haskell
initSndRatchet rcVersion rcDHRr rcDHRs (RatchetInitParams {assocData, ratchetKey,
                                         sndHK, rcvNextHK, kemAccepted}, rcPQRs_) = do
  let (rcRK, rcCKs, rcNHKs) = rootKdf ratchetKey rcDHRr rcDHRs (rcPQRss <$> kemAccepted)
  in Ratchet
    { rcSnd = Just SndRatchet {rcDHRr, rcCKs, rcHKs = sndHK},  -- ← SEND Chain aktiv!
      rcRcv = Nothing,                                          -- ← Noch kein Empfang
      rcNs  = 0,                                                -- ← Erste Nachricht
      rcNr  = 0,
      rcPN  = 0,
      rcNHKs,           -- = KDF_RK_HE(SK, DH(...))[2] (nächster Send-Header-Key)
      rcNHKr = rcvNextHK
    }
```

### Welche Chain wird verwendet?

**Send-Chain** (`rcSnd`):
- `rcCKs` = Chain Key Send, abgeleitet aus `rootKdf(ratchetKey, DHr, DHs)`
- `rcHKs` = Header Key Send = `sndHK` (aus den X3DH-Parametern / RatchetInitParams)

### Welcher Header Key?

**`HKs`** (Header Key Send) — NICHT `NHKs`.

Bei `rcEncryptHeader`:
```haskell
rcEncryptHeader rc@Ratchet {rcSnd = Just sr@SndRatchet {rcCKs, rcHKs}, ...} = do
  -- ...
  (ehAuthTag, ehBody) <- encryptAEAD rcHKs ehIV ...   -- HKs wird verwendet!
```

- `HKs` = `sndHK` aus `RatchetInitParams` (bekannt beiden Parteien aus X3DH)
- `NHKs` = nächster Header Key (wird erst nach einem DH-Ratchet-Schritt aktiv)

### Zusammenfassung Ratchet-State bei HELLO

| Feld      | Wert                                          |
|-----------|-----------------------------------------------|
| `rcSnd`   | `Just SndRatchet {rcCKs, rcHKs = sndHK}`    |
| `rcRcv`   | `Nothing`                                     |
| `rcNs`    | `0` → wird nach Encrypt zu `1`               |
| `rcNr`    | `0`                                           |
| `rcPN`    | `0`                                           |
| `rcRK`    | Neuer Root Key nach `rootKdf`                 |
| `HKs`     | `sndHK` (aus X3DH / RatchetInitParams)        |
| `NHKs`    | Abgeleitet aus `rootKdf` (3. Ausgabewert)     |
| `NHKr`    | `rcvNextHK` (aus RatchetInitParams)            |
| `CKs`     | Abgeleitet aus `rootKdf` (2. Ausgabewert)     |

Nach der Verschlüsselung: `rcNs = 1`, `rcCKs` = neuer Chain Key (nach chainKdf).

---

## 5. Gesamtübersicht: Byte-Schichten einer HELLO-Nachricht

```
┌─────────────────────────────────────────────────────────────────┐
│ SMP Transmission (TLS-Kanal)                                    │
│                                                                 │
│  [Auth] [SessionId?] [CorrId] [SenderId] SEND <flags> <body>  │
│                                              │                  │
│  Auth = sign(SndPrivateAuthKey, transmission)│                  │
│                                              ▼                  │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │ ClientMsgEnvelope (body des SEND-Befehls)                │  │
│  │                                                           │  │
│  │  [PubHeader: version, no-pubkey]                         │  │
│  │  [CbNonce: 24 Bytes]                                     │  │
│  │  [cmEncBody: NaCl crypto_box encrypted, padded]          │  │
│  │          │                                                │  │
│  │          ▼  (nach CB-Entschlüsselung)                    │  │
│  │  ┌─────────────────────────────────────────────────────┐  │  │
│  │  │ ClientMessage                                       │  │  │
│  │  │                                                     │  │  │
│  │  │  '_' (PHEmpty)                                      │  │  │
│  │  │  ┌───────────────────────────────────────────────┐  │  │  │
│  │  │  │ AgentMsgEnvelope                              │  │  │  │
│  │  │  │                                               │  │  │  │
│  │  │  │  [agentVersion: Word16]                       │  │  │  │
│  │  │  │  ['M' = 0x4D]                                 │  │  │  │
│  │  │  │  ┌─────────────────────────────────────────┐  │  │  │  │
│  │  │  │  │ EncRatchetMessage                       │  │  │  │  │
│  │  │  │  │                                         │  │  │  │  │
│  │  │  │  │  [headerLen: 1-2 Bytes]                 │  │  │  │  │
│  │  │  │  │  [emHeader: AEAD(HKs, MsgHeader)]      │  │  │  │  │
│  │  │  │  │  [emAuthTag: 16 Bytes]                  │  │  │  │  │
│  │  │  │  │  [emBody: AEAD(mk, AgentMessage)]       │  │  │  │  │
│  │  │  │  │          │                               │  │  │  │  │
│  │  │  │  │          ▼  (nach Ratchet-Decrypt)       │  │  │  │  │
│  │  │  │  │  ┌─────────────────────────────────┐     │  │  │  │  │
│  │  │  │  │  │ AgentMessage (Klartext)         │     │  │  │  │  │
│  │  │  │  │  │                                 │     │  │  │  │  │
│  │  │  │  │  │  'M' (AgentMessage Marker)      │     │  │  │  │  │
│  │  │  │  │  │  [sndMsgId: Word64 = 1]         │     │  │  │  │  │
│  │  │  │  │  │  [prevMsgHash: "" (leer)]        │     │  │  │  │  │
│  │  │  │  │  │  'H' (HELLO)                    │     │  │  │  │  │
│  │  │  │  │  └─────────────────────────────────┘     │  │  │  │  │
│  │  │  │  └─────────────────────────────────────────┘  │  │  │  │
│  │  │  └───────────────────────────────────────────────┘  │  │  │
│  │  └─────────────────────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

**Verschlüsselungsschichten von innen nach außen:**

1. **AgentMessage** (Klartext): `'M' | sndMsgId=1 | prevMsgHash="" | 'H'`
2. **Double Ratchet** (AEAD mit `mk` aus `chainKdf(CKs)`): → `EncRatchetMessage`
3. **AgentMsgEnvelope**: Version + `'M'` + EncRatchetMessage-Bytes
4. **ClientMessage**: `'_'` + AgentMsgEnvelope-Bytes
5. **Per-Queue CB**: `cbEncrypt(e2eDhSecret, nonce, ClientMessage)` → `ClientMsgEnvelope`
6. **SMP SEND**: `SEND <flags> <ClientMsgEnvelope-Bytes>`
7. **SMP Transmission**: `sign(SndPrivateAuthKey) + SessionId + CorrId + SenderId + SEND...`
8. **TLS**: Transportverschlüsselung
