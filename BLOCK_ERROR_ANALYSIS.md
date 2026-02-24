# ERR BLOCK Analyse - simplexmq

## 1. Was ist BLOCK? Exakte Definition

**Es gibt ZWEI verschiedene Dinge, die auf dem Wire als `BLOCK` serialisiert werden:**

### 1a. `ErrorType.BLOCK` — SMP-Protokoll-Ebene (Application Layer)

**Datei:** `src/Simplex/Messaging/Protocol.hs:1459`

```haskell
data ErrorType
  = -- | incorrect block format, encoding or signature size
    BLOCK
  | SESSION
  | CMD {cmdErr :: CommandError}
  ...
```

`BLOCK` ist ein Konstruktor von `ErrorType` (Zeile 1457-1488). Der Kommentar sagt: *"incorrect block format, encoding or signature size"*.

Es wird auf dem Wire als `"BLOCK"` serialisiert (Zeile 1492) und ist Teil des SMP-Application-Protokolls — gesendet als `ERR BLOCK` innerhalb einer normalen SMP-Transmission (mit `corrId` und `entityId`).

Die Mapping-Kette: `ProtocolErrorType.PEBlock` → `ErrorType.BLOCK` erfolgt in `fromProtocolError` (Zeile 1894-1898).

### 1b. `TransportError.TEBadBlock` — Transport-Ebene

**Datei:** `src/Simplex/Messaging/Transport.hs:672`

```haskell
data TransportError
  = -- | error parsing transport block
    TEBadBlock
  | TEVersion
  | TELargeMsg
  ...
```

`TEBadBlock` wird ebenfalls als `"BLOCK"` auf dem Wire serialisiert (Zeile 709), ist aber ein `TransportError` — eine **komplett andere Fehlerklasse**. Dieser Fehler tritt beim Parsing des Transport-Blocks auf, *bevor* das SMP-Protokoll ueberhaupt geparst wird.

**Wichtig:** `TEBadBlock` wird nie als Wire-Nachricht an den Client gesendet. Es ist ein interner Fehler, der im Code die Parse-Pipeline nach oben propagiert wird.

---

## 2. Wann sendet der Server BLOCK?

### 2a. Wo `ErrorType.BLOCK` als ERR-Antwort entsteht (Server.hs)

Der Server erzeugt `BLOCK` **ausschliesslich im FWDC-Handler** (Forwarded/Proxied Commands):

| Stelle | Datei:Zeile | Ausloeser |
|--------|-------------|-----------|
| Mehr als eine Transmission im Proxy-Block | `Server.hs:1976` | `tParse` liefert mehr als 1 Transmission — nur einzelne Forwarded-Transmissions sind erlaubt |
| Batch-Encoding fehlgeschlagen | `Server.hs:1989` | `batchTransmissions` liefert `TBError` zurueck — die codierte Antwort passt nicht in einen Block |
| Verschluesselung der Antwort zum Client fehlgeschlagen | `Server.hs:1993` | `C.cbEncrypt` fuer die Proxy-Rueck-Verschluesselung schlaegt fehl |

**Alle drei Stellen liegen innerhalb der `FWDC`-Command-Verarbeitung** (Proxy-Forwarding). Kein anderer Server-Code erzeugt `ErrorType.BLOCK` direkt.

### 2b. Wo `ErrorType.BLOCK` durch Parsing entsteht (Protocol.hs)

In `tDecodeServer` (Protocol.hs:2229-2243) wird `PEBlock` → `BLOCK` erzeugt wenn:

| Stelle | Datei:Zeile | Ausloeser |
|--------|-------------|-----------|
| `tGetParse` liefert `Left` (Transport-Parse-Fehler) | `Protocol.hs:2240` | Der raw Block konnte nicht in eine `RawTransmission` geparst werden |
| Authenticator kann nicht dekodiert werden | `Protocol.hs:2238` | `decodeTAuthBytes` schlaegt fehl |

Diese Fehler werden in `receive` (Server.hs:1126-1127) als `(es, ts')` partitioniert:
```haskell
let (es, ts') = partitionEithers $ L.toList ts
    errs = map (second ERR) es
```
Die `es` (Left-Werte) werden zu `ERR BLOCK` Antworten und ueber `sndQ` an den Client zurueckgesendet (Zeile 1141).

### 2c. Wo `TEBadBlock` (TransportError) entsteht

`TEBadBlock` wird **nicht als Nachricht gesendet**, sondern als Exception geworfen:

| Stelle | Datei:Zeile | Ausloeser |
|--------|-------------|-----------|
| `tParse1` Parse-Fehler | `Protocol.hs:2205` | `transmissionP` Parser schlaegt fehl → `TEBadBlock` als interner Wert in `Either` |
| Batch-Parse-Fehler | `Protocol.hs:2206` | `smpP` kann Batch-Envelope nicht parsen |
| TLS EOF | `Transport.hs:451` | TLS-Verbindung beendet unerwartet |
| IO EOF | `Transport.hs:453` | Verbindung beendet unerwartet |
| WebSocket Groesse falsch | `Transport/WebSockets.hs:77,86` | WebSocket-Frame hat falsche Groesse |
| Block-Groesse stimmt nicht | `Transport.hs:738` | `cGet` liefert weniger Bytes als `blockSize` → `ioe_EOF` (Exception, nicht TEBadBlock) |

---

## 3. Ist BLOCK queue-spezifisch oder verbindungsweit?

**`ERR BLOCK` ist queue-spezifisch (Antwort auf einen spezifischen Command).**

Der Beweis liegt in der `receive`-Funktion (Server.hs:1117-1141):

```haskell
ts <- tGetServer h                              -- Zeile 1123
let (es, ts') = partitionEithers $ L.toList ts  -- Zeile 1126
    errs = map (second ERR) es                  -- Zeile 1127
```

`tGetServer` (Protocol.hs:2212) ruft `tDecodeServer` auf, das bei Fehlern ein `Left (corrId, NoEntity, BLOCK)` liefert. Der Fehler **hat eine `corrId`** (die aus dem teilweise geparsten Block extrahiert wurde, oder `""` wenn gar nichts geparst werden konnte).

Die Fehler werden ueber `sndQ` an den Client gesendet (Zeile 1141) — als normale SMP-Transmission mit `corrId`/`entityId`.

**Spezialfall FWDC:** Die `BLOCK`-Fehler aus Server.hs:1976/1989/1993 werden innerhalb von `processCommand` via `throwE BLOCK` geworfen. Der aufrufende Code faengt dies mit `ExceptT` und verpackt es als `(corrId, entId, ERR BLOCK)` — also ebenfalls mit `corrId`/`entityId`.

**`TEBadBlock` (TransportError) hingegen:** Wenn der gesamte Transport-Block nicht geparst werden kann, wird `TEBadBlock` als `Left` durch die Pipeline gereicht. In `tDecodeServer` (Protocol.hs:2240) wird das zu `Left ("", NoEntity, BLOCK)` — also `corrId=""` und `entityId=NoEntity`. Der Client erhaelt `ERR BLOCK` ohne korrelierbare IDs.

---

## 4. Kann ein Client sich erholen?

**Ja, der Client kann sich erholen — die TLS-Verbindung muss NICHT neu aufgebaut werden.**

Begruendung:

1. **`ERR BLOCK` (als Application-Level-Antwort):** Dies ist eine normale SMP-Antwort-Transmission, die in `sndQ` eingereiht und als regulaerer Block gesendet wird (Server.hs:1141, 1190-1193). Die `receive`-Schleife in Server.hs:1122 (`liftIO $ forever $`) laeuft weiter und wartet auf den naechsten Block. Der Server schliesst die Verbindung nicht.

2. **Block-Parsing-Fehler:** Wenn ein einzelner Block fehlerhaft ist, werden alle Transmissions in diesem Block als Fehler (`Left`) markiert. Aber `tGetBlock` (Transport.hs:727-738) liest immer exakt `blockSize` Bytes. Solange der Client weiterhin korrekte 16384-Byte-Bloecke sendet, bleibt der Stream synchronisiert. Die naechste `tGetServer`-Iteration liest den naechsten Block normal.

3. **Ausnahme — Stream-Desync bei Transport-Encryption:** Wenn Transport-Block-Encryption aktiv ist (SMP Version >= 11), verwendet der Server `sbDecrypt` (Transport.hs:736) mit einem fortlaufenden Key-Schedule (`sbcHkdf`). Ein fehlerhafter Block fuehrt zu `CryptoInvalidMsgError`, was als `TELargeMsg` propagiert wird (Zeile 732). Technisch koennte ein Entschluesselungsfehler den Key-Schedule desynchronisieren — obwohl `sbcHkdf` den State unabhaengig vom Erfolg weiterschalten.

4. **Ausnahme — EOF/Verbindungsabbruch:** Wenn `cGet` weniger als `blockSize` Bytes liest, wirft `tGetBlock` `ioe_EOF` (Zeile 738). Diese IOException propagiert durch `receive` und beendet den Thread. Da `raceAny_` (Server.hs:1052) alle Client-Threads verknuepft, fuehrt dies zur Verbindungstrennung.

**Fazit:** Fuer Parsing-Fehler innerhalb eines korrekt gelesenen 16384-Byte-Blocks: **Recovery moeglich, keine Neuverbindung noetig.** Fuer unvollstaendige Bloecke oder Verbindungsfehler: **Verbindung wird geschlossen.**

---

## 5. BLOCK im Kontext des SMP Handshakes

**Nein, `BLOCK` wird im Handshake nicht gesendet. `smpBlockSize` wird nie ueber das Protokoll verhandelt.**

### Handshake-Ablauf (Transport.hs:753-782)

Der Server-Handshake (`smpServerHandshake`, Zeile 753) sendet:
- `SMPServerHandshake {sessionId, smpVersionRange, authPubKey}` — **keine Block-Groesse**

Der Client-Handshake (`smpClientHandshake`, Zeile 787) sendet:
- `SMPClientHandshake {smpVersion, keyHash, authPubKey, proxyServer, clientService}` — **keine Block-Groesse**

### Block-Groesse ist hartcodiert

`smpBlockSize` ist eine **Konstante** (Transport.hs:151-152):
```haskell
smpBlockSize :: Int
smpBlockSize = 16384
```

Sie wird bei der THandle-Erstellung fest gesetzt (Transport.hs:913):
```haskell
params = THandleParams { blockSize = smpBlockSize, ... }
```

Es gibt keinen Mechanismus, ueber den ein Client eine andere Block-Groesse anfordern oder angeben koennte. Beide Seiten verwenden immer 16384 Bytes.

### Was passiert bei falscher Block-Groesse?

Wenn ein Client Daten sendet, die nicht genau 16384 Bytes lang sind:
- `tGetBlock` (Transport.hs:728-738) liest immer exakt `blockSize` Bytes via `cGet c blockSize`
- TLS/TCP puffert Daten — `cGet` wartet bis genug Bytes vorliegen oder die Verbindung endet
- Bei Verbindungsende: `B.length msg /= blockSize` → `ioe_EOF` → **IOException, kein BLOCK-Error**

Es gibt also **keinen BLOCK-Fehler fuer falsche Block-Groesse**. Stattdessen: Connection-Tod durch EOF.

### Handshake-Fehler

Waehrend des Handshakes werden andere Fehler verwendet:
- `TEHandshake PARSE` — wenn die Handshake-Nachricht nicht geparst werden kann (Transport.hs:904)
- `TEHandshake IDENTITY` — wenn der Server-Key-Hash nicht stimmt (Transport.hs:758)
- `TEVersion` — wenn keine kompatible Version gefunden wird (Transport.hs:763)

Keiner davon ist `BLOCK` oder `TEBadBlock`.

---

## Zusammenfassung

| Frage | Antwort |
|-------|---------|
| Was ist BLOCK? | Zwei Dinge: `ErrorType.BLOCK` (Protocol.hs:1459) = SMP-Fehler, und `TransportError.TEBadBlock` (Transport.hs:672) = Transport-Fehler. Beide serialisiert als "BLOCK" auf dem Wire. |
| Wann sendet der Server ERR BLOCK? | (a) Wenn `transmissionP` den Block-Inhalt nicht parsen kann (Protocol.hs:2205/2240), (b) wenn der Authenticator nicht dekodiert werden kann (Protocol.hs:2238), (c) im FWDC-Handler bei diversen Fehlern (Server.hs:1976/1989/1993) |
| Queue-spezifisch oder verbindungsweit? | Queue-spezifisch — gesendet als normale Transmission mit corrId (ggf. leer bei totalem Parse-Fehler). Verbindung bleibt offen. |
| Recovery moeglich? | Ja, solange der Byte-Stream synchron bleibt (16384-Byte-Bloecke). Kein TLS-Reconnect noetig. |
| BLOCK im Handshake? | Nein. Block-Groesse ist hartcodiert (16384), wird nie verhandelt. Handshake-Fehler nutzen andere Error-Typen (PARSE, IDENTITY, VERSION). |
