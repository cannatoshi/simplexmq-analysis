# Auftrag 49a: Delivery Receipt Message Format

## Kurzantwort

Eine Delivery Receipt ist eine `A_RCVD`-Nachricht (Wire-Tag `'V'`), eingebettet in eine
`AgentMessage`-Envelope (Wire-Tag `'M'`). Sie enthaelt eine NonEmpty-Liste von
`AMessageReceipt`-Records mit je drei Feldern: `agentMsgId`, `msgHash`, `rcptInfo`.

---

## 1. Die drei Schichten

### Schicht 1: AgentMessage-Envelope

```
src/Simplex/Messaging/Agent/Protocol.hs:826-841
```

```haskell
data AgentMessage
  = AgentConnInfo ConnInfo          -- 'I'
  | AgentConnInfoReply (NE SMPQueueInfo) ConnInfo  -- 'D'
  | AgentRatchetInfo ByteString     -- 'R'
  | AgentMessage APrivHeader AMessage  -- 'M'  <-- Receipts nutzen diese Variante
```

Encoding:
```haskell
AgentMessage hdr aMsg -> smpEncode ('M', hdr, aMsg)
```

### Schicht 2: APrivHeader (Sequenz-Metadaten)

```
src/Simplex/Messaging/Agent/Protocol.hs:906-917
```

```haskell
data APrivHeader = APrivHeader
  { sndMsgId    :: AgentMsgId   -- sequentielle Sender-ID (Int64)
  , prevMsgHash :: MsgHash      -- SHA256-Digest der vorherigen Nachricht
  }
```

### Schicht 3: AMessage / A_RCVD (der eigentliche Receipt-Payload)

```
src/Simplex/Messaging/Agent/Protocol.hs:961-967
```

```haskell
data AMessage
  = HELLO                               -- 'H'
  | A_MSG MsgBody                       -- 'M'
  | A_RCVD (NonEmpty AMessageReceipt)   -- 'V'  <-- Delivery Receipt
  | A_QCONT SndQAddr                    -- "QC"
  | QADD ...                            -- "QA"
  | ...
```

Wire-Encoding des Tags (Zeile 935):
```haskell
A_RCVD_ -> "V"
```

---

## 2. AMessageReceipt -- das Kern-Datenformat

```
src/Simplex/Messaging/Agent/Protocol.hs:1000-1005
```

```haskell
data AMessageReceipt = AMessageReceipt
  { agentMsgId :: AgentMsgId      -- externe Sender-Message-ID (Int64)
                                  -- referenziert die quittierte Nachricht
  , msgHash    :: MsgHash         -- SHA256-Hash des Nachrichteninhalts
  , rcptInfo   :: MsgReceiptInfo  -- Metadaten (type = ByteString)
  }
```

### Encoding (Zeilen 1066-1071):

```haskell
instance Encoding AMessageReceipt where
  smpEncode AMessageReceipt {agentMsgId, msgHash, rcptInfo} =
    smpEncode (agentMsgId, msgHash, Large rcptInfo)
  smpP = do
    (agentMsgId, msgHash, Large rcptInfo) <- smpP
    pure AMessageReceipt {agentMsgId, msgHash, rcptInfo}
```

`Large` = variable-length-prefixed ByteString (erlaubt groessere Payloads).

### MsgReceiptInfo (Zeile 1034):

```haskell
type MsgReceiptInfo = ByteString
```

Ein freiformatiger ByteString, der von der uebergeordneten Anwendung (SimpleX Chat)
befuellt wird -- kann z.B. JSON mit Chat-spezifischen Receipt-Details enthalten.

---

## 3. Wire-Format (binaer, nach smpEncode)

```
Byte-Level Layout einer Delivery Receipt:

  'M'                                -- AgentMessage-Tag
  <sndMsgId:Int64>                   -- APrivHeader.sndMsgId (8 Bytes)
  <prevMsgHash:ByteString>           -- APrivHeader.prevMsgHash (SHA256, 32 Bytes + Laengenprefix)
  'V'                                -- AMsgType-Tag fuer A_RCVD
  <count:Word16>                     -- Anzahl Receipts (NonEmpty, >= 1)
  [ fuer jede AMessageReceipt: ]
    <agentMsgId:Int64>               -- referenzierte Sender-Msg-ID (8 Bytes)
    <msgHash:ByteString>             -- SHA256-Hash (32 Bytes + Laengenprefix)
    <rcptInfo:Large ByteString>      -- Laengenprefix (VarInt) + rcptInfo-Daten
```

Dieses binaere Format wird dann:
1. Per Double-Ratchet verschluesselt (E2E-Verschluesselung)
2. In einen `AgentMsgEnvelope` gepackt (mit `agentVersion`)
3. Per SMP-Transportverschluesselung an den Server gesendet

---

## 4. Client-seitiges Event: RCVD

Wenn eine Receipt beim Empfaenger ankommt, wird sie fuer die Anwendung als `RCVD`-Event
aufbereitet:

```
src/Simplex/Messaging/Agent/Protocol.hs:399
```

```haskell
RCVD :: MsgMeta -> NonEmpty MsgReceipt -> AEvent AEConn
```

### MsgReceipt (Client-seitiger Typ, nicht Wire-Typ):

```
src/Simplex/Messaging/Agent/Protocol.hs:1008-1012
```

```haskell
data MsgReceipt = MsgReceipt
  { agentMsgId    :: AgentMsgId       -- *interne* Agent-Message-ID der empfangenen Msg
  , msgRcptStatus :: MsgReceiptStatus -- Ergebnis der Hash-Pruefung
  }
```

### MsgReceiptStatus (Zeilen 1014-1025):

```haskell
data MsgReceiptStatus = MROk | MRBadMsgHash

-- StrEncoding:
MROk        -> "ok"
MRBadMsgHash -> "badMsgHash"
```

- `MROk`: Hash stimmt ueberein -- Nachricht wurde korrekt empfangen
- `MRBadMsgHash`: Hash stimmt nicht -- Integritaetsproblem

---

## 5. Ablauf: Senden einer Delivery Receipt

```
src/Simplex/Messaging/Agent.hs (ackMessage' / sendRcpt, ca. Zeilen 1946-1977)
```

```
Empfaenger erhaelt MSG
    |
    v
Empfaenger ruft ackMessage(connId, msgId, Just rcptInfo) auf
    |
    v
Pruefung: msgType == AM_A_MSG_ ?  (Receipts nur fuer echte Nachrichten)
    |
    v
Pruefung: connAgentVersion >= deliveryRcptsSMPAgentVersion (= v4) ?
    |
    v
Konstruktion:
    let rcpt = A_RCVD [AMessageReceipt
          { agentMsgId = sndMsgId      -- Sender-ID aus MsgMeta
          , msgHash    = internalHash  -- gespeicherter SHA256 der Nachricht
          , rcptInfo   = rcptInfo      -- vom Client uebergebene Metadaten
          }]
    |
    v
enqueueMessages -> smpEncode -> Double-Ratchet-Encrypt -> SMP-Send
    |
    v
Sender empfaengt A_RCVD, prueft Hash, erzeugt RCVD-Event fuer Client
```

---

## 6. Ablauf: Empfang einer Delivery Receipt (Sender-Seite)

```
src/Simplex/Messaging/Agent.hs (messagesRcvd, ca. Zeilen 3008-3030)
```

1. `A_RCVD`-Nachricht wird entschluesselt und geparst
2. Fuer jede `AMessageReceipt` in der Liste:
   - `agentMsgId` wird in `InternalSndId` konvertiert
   - Originalnachricht wird aus der DB geladen (`getSndMsgViaRcpt`)
   - Hash-Vergleich: `msgHash == internalHash` -> `MROk` / `MRBadMsgHash`
   - Wenn bereits `MROk` gespeichert: Skip (kein doppeltes Event)
   - Sonst: `MsgReceipt` erstellen und in DB speichern
3. Gesammelte Receipts als `RCVD msgMeta receipts`-Event an Client senden

---

## 7. Zusammenfassung der Tags und Typen

| Ebene | Typ | Tag/Marker | Datei:Zeile |
|-------|-----|------------|-------------|
| AgentMessage-Envelope | `AgentMessage hdr aMsg` | `'M'` | Protocol.hs:841 |
| AMessage-Payload | `A_RCVD (NE AMessageReceipt)` | `'V'` | Protocol.hs:935 |
| AgentMessageType (DB) | `AM_A_RCVD_` | `"V"` | Protocol.hs:873 |
| Client-Event | `RCVD MsgMeta (NE MsgReceipt)` | -- | Protocol.hs:399 |
| Receipt-Status | `MROk \| MRBadMsgHash` | `"ok"` / `"badMsgHash"` | Protocol.hs:1014-1025 |

### Version-Gate

Delivery Receipts werden nur gesendet, wenn die Verbindung mindestens
`deliveryRcptsSMPAgentVersion` (= Version 4) unterstuetzt.

### Wichtige Unterscheidung

- **`AMessageReceipt`** (Wire-Format, Zeile 1000): Enthaelt externe `agentMsgId` (Sender-ID),
  `msgHash` und `rcptInfo`. Dies geht ueber die Leitung.
- **`MsgReceipt`** (Client-API, Zeile 1008): Enthaelt *interne* `agentMsgId` und
  `msgRcptStatus`. Dies sieht die Anwendung.
