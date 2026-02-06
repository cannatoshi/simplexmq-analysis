# Auftrag 14b: rcEncryptMsg / rcEncryptHeader State-Management Analyse

## Quelldateien

- **Ratchet.hs**: `src/Simplex/Messaging/Crypto/Ratchet.hs`
- **Agent.hs**: `src/Simplex/Messaging/Agent.hs`

---

## 1. Wird rcCKs und rcNs nach rcEncryptHeader aktualisiert? Wie?

**Ja, beide werden aktualisiert.** Die Logik befindet sich in `rcEncryptHeader` (Ratchet.hs:902-937).

### rcCKs (Send Chain Key)

```haskell
-- Ratchet.hs:906
let (ck', mk, iv, ehIV) = chainKdf rcCKs
```

`chainKdf` (Ratchet.hs:1168-1172) wendet HKDF auf den aktuellen Chain Key an:

```haskell
chainKdf (RatchetKey ck) =
  let (ck', mk, ivs) = hkdf3 "" ck "SimpleXChainRatchet"
      (iv1, iv2) = B.splitAt 16 ivs
   in (RatchetKey ck', Key mk, IV iv1, IV iv2)
```

Der neue Chain Key `ck'` wird in den zurückgegebenen Ratchet-State geschrieben:

```haskell
-- Ratchet.hs:930
rcSnd = Just sr {rcCKs = ck'}
```

### rcNs (Send Counter)

Der Counter wird direkt inkrementiert:

```haskell
-- Ratchet.hs:931
rcNs = rcNs + 1
```

**Wichtig**: Im `MsgHeader` wird der *alte* Wert von `rcNs` als `msgNs` kodiert (Ratchet.hs:954), *bevor* der Counter inkrementiert wird. Der Empfänger erhält also den 0-basierten Index.

### Zusammenfassung der Ableitung

```
chainKdf(rcCKs_alt) -> (rcCKs_neu, mk, iv_msg, iv_header)

Ergebnis:
  rcCKs  := rcCKs_neu       (neuer Chain Key fuer naechste Nachricht)
  rcNs   := rcNs + 1        (Zaehler inkrementiert)
  mk     -> MessageKey       (Einweg-Schluessel fuer DIESE Nachricht)
  iv_msg -> IV fuer rcEncryptMsg
  iv_hdr -> IV fuer Header-Verschluesselung
```

---

## 2. Wird chainKdf bei msg_ns=1 (SameRatchet) auf den aktualisierten rcCKs angewendet?

**Ja, indirekt durch sequenzielle Aufrufe.**

Die Begriffe `SameRatchet` und `AdvanceRatchet` existieren nur auf der **Empfaenger-Seite** (Decrypt-Pfad, Ratchet.hs:982-983). Auf der Sender-Seite gibt es diese Unterscheidung nicht.

### Sender-Sicht (Encrypt)

Der Sender ruft einfach `rcEncryptHeader` wiederholt auf. Jeder Aufruf:

1. Nimmt `rcCKs` aus dem aktuellen State
2. Wendet `chainKdf` darauf an
3. Gibt den neuen State mit `rcCKs = ck'` zurueck

Fuer die zweite Nachricht (msg_ns=1) wird also automatisch der aktualisierte `rcCKs` (Ergebnis der ersten chainKdf-Anwendung) verwendet, weil der gesamte State nach dem ersten Encrypt aktualisiert wurde.

```
Nachricht 0: chainKdf(CKs_0) -> CKs_1, mk_0    (rcNs: 0 -> 1)
Nachricht 1: chainKdf(CKs_1) -> CKs_2, mk_1    (rcNs: 1 -> 2)
Nachricht 2: chainKdf(CKs_2) -> CKs_3, mk_2    (rcNs: 2 -> 3)
```

### Empfaenger-Sicht (SameRatchet)

Beim Empfaenger bedeutet `SameRatchet` (Ratchet.hs:1016):
- Der Header konnte mit dem aktuellen `rcHKr` entschluesselt werden
- Kein DH-Ratchet-Schritt noetig
- Aber `chainKdf` wird trotzdem auf `rcCKr` angewendet (Ratchet.hs:1027):

```haskell
let (rcCKr', mk, iv, _) = chainKdf rcCKr
```

Der Chain Key wird also sowohl auf Sender- als auch auf Empfaengerseite bei jeder Nachricht weitergedreht, unabhaengig davon ob ein DH-Ratchet-Schritt stattfindet.

---

## 3. Wird der gesamte Ratchet State nach jedem Encrypt zurueckgegeben (funktional, immutable)?

**Ja.** Das Design ist rein funktional mit immutable State Return.

### rcEncryptHeader Signatur

```haskell
-- Ratchet.hs:902
rcEncryptHeader :: AlgorithmI a
  => Ratchet a                    -- alter State (Input)
  -> Maybe PQEncryption
  -> VersionE2E
  -> ExceptT CryptoError IO (MsgEncryptKey a, Ratchet a)
                                  --                 ^^^^^^^^^
                                  --        neuer, kompletter State (Output)
```

Der zurueckgegebene `rc'` ist ein **komplett neues** `Ratchet`-Record mit allen aktualisierten Feldern:

```haskell
-- Ratchet.hs:928-936
rc' = rc
  { rcSnd = Just sr {rcCKs = ck'},          -- neuer Chain Key
    rcNs = rcNs + 1,                         -- inkrementierter Counter
    rcSupportKEM = rcSupportKEM',            -- ggf. aktualisiertes PQ-Support
    rcEnableKEM = rcEnableKEM',              -- ggf. aktualisiertes PQ-Enable
    rcVersion = rcVersion',                  -- ggf. aktualisierte Version
    rcKEM = ...                              -- ggf. aktualisierter KEM-State
  }
```

### rcEncryptMsg veraendert keinen State

```haskell
-- Ratchet.hs:970
rcEncryptMsg :: AlgorithmI a
  => MsgEncryptKey a -> Int -> ByteString
  -> ExceptT CryptoError IO ByteString   -- kein Ratchet im Output!
```

`rcEncryptMsg` nimmt nur den `MsgEncryptKey` (abgeleitet aus chainKdf) und gibt nur den Ciphertext zurueck. Der Ratchet-State wurde bereits durch `rcEncryptHeader` vollstaendig aktualisiert.

### Aufrufmuster in Agent.hs

```haskell
-- Agent.hs (agentRatchetEncrypt, ~Zeile 3339)
(mek, paddedLen, pqEnc) <- agentRatchetEncryptHeader db cData ...
encMsg <- CR.rcEncryptMsg mek paddedLen msg
```

`agentRatchetEncryptHeader` speichert den neuen Ratchet-State in der Datenbank, bevor `rcEncryptMsg` aufgerufen wird. Die Trennung erlaubt es, den State zu persistieren, bevor die eigentliche Nachrichtenkoerper-Verschluesselung stattfindet.

---

## 4. Unterschied zwischen Confirmation-Encrypt und HELLO-Encrypt

### Ratchet-Initialisierung: der Kernunterschied

Der Unterschied liegt **nicht** in `rcEncryptHeader`/`rcEncryptMsg` selbst (die sind identisch), sondern im **Ratchet-Zustand** zum Zeitpunkt der Verschluesselung.

#### Initiator (sendet Confirmation)

Initialisiert durch `initSndRatchet` (Ratchet.hs:643-666):

```haskell
Ratchet
  { rcSnd = Just SndRatchet {rcDHRr, rcCKs, rcHKs = sndHK},  -- Senden: bereit
    rcRcv = Nothing,    -- Empfangen: NICHT bereit
    rcNs = 0,           -- Erster Send-Counter
    rcPN = 0,
    rcNr = 0,
    rcRK = ...,         -- rootKdf bereits angewendet
    ...
  }
```

- `rcSnd` ist initialisiert (Senden moeglich)
- `rcRcv` ist `Nothing` (Empfangen noch nicht moeglich)
- `rcCKs` wurde bereits durch `rootKdf` abgeleitet
- Der Initiator kann sofort verschluesseln

#### Akzeptierer (sendet HELLO)

Initialisiert durch `initRcvRatchet` (Ratchet.hs:674-699):

```haskell
Ratchet
  { rcSnd = Nothing,     -- Senden: NICHT bereit
    rcRcv = Nothing,     -- Empfangen: NICHT bereit (bis erste Nachricht kommt)
    rcNs = 0,
    rcPN = 0,
    rcNr = 0,
    rcRK = ratchetKey,   -- rootKdf NICHT angewendet (roher Schluessel)
    ...
  }
```

- `rcSnd` ist `Nothing` (kann NICHT sofort senden!)
- `rcRcv` ist `Nothing`
- `rcRK` ist der rohe ratchetKey (rootKdf wurde NICHT angewendet)

### Wie kann der Akzeptierer dann HELLO senden?

Der Akzeptierer muss zuerst die Confirmation-Nachricht des Initiators **empfangen und entschluesseln**. Dabei passiert ein `AdvanceRatchet`-Schritt (Ratchet.hs:1043-1071) in `ratchetStep`, der:

1. `rootKdf` zweimal anwendet (rcv-chain + snd-chain)
2. `rcSnd` mit neuem `SndRatchet` initialisiert
3. `rcRcv` mit neuem `RcvRatchet` initialisiert
4. Neue DH-Schluessel generiert

Erst DANACH kann der Akzeptierer HELLO verschluesseln.

### Ablaufvergleich

```
INITIATOR                          AKZEPTIERER
---------                          -----------
initSndRatchet()                   initRcvRatchet()
  rcSnd = Just(...)                  rcSnd = Nothing
  rcCKs = rootKdf(SK, DH)           rcRK  = SK (roh)

rcEncryptHeader(CONF)              empfaengt CONF
  chainKdf(rcCKs) -> mk_0           -> ratchetStep()
  rcNs: 0 -> 1                        -> rootKdf x2
                                       -> rcSnd = Just(...)
                                       -> rcRcv = Just(...)

                                   rcEncryptHeader(HELLO)
                                     chainKdf(rcCKs_neu) -> mk_0
                                     rcNs: 0 -> 1
```

### Symmetrie auf Ratchet-Ebene

| Eigenschaft | Confirmation (Initiator) | HELLO (Akzeptierer) |
|---|---|---|
| Ratchet-Funktion | `rcEncryptHeader` + `rcEncryptMsg` | `rcEncryptHeader` + `rcEncryptMsg` |
| rcCKs-Quelle | `rootKdf` bei `initSndRatchet` | `rootKdf` bei `ratchetStep` (nach Decrypt) |
| rcNs beim Encrypt | 0 | 0 (zurueckgesetzt durch ratchetStep) |
| DH-Ratchet-Generation | 0 (initial) | 1 (nach einem AdvanceRatchet) |
| PQ-KEM moeglich | Ja (wenn konfiguriert) | Ja (wenn Initiator PQ vorgeschlagen hat) |

### Fazit

Auf der **Ratchet-Ebene** (`rcEncryptHeader`/`rcEncryptMsg`) gibt es **keinen Code-Unterschied** zwischen Confirmation und HELLO. Die Funktionen sind identisch. Der Unterschied liegt ausschliesslich im **Zustand des Ratchets** zum Zeitpunkt des Aufrufs:

- **Confirmation**: Erster Encrypt auf dem initialen Sende-Ratchet (Generation 0)
- **HELLO**: Erster Encrypt auf dem durch ratchetStep erzeugten Sende-Ratchet (Generation 1)

Beide verwenden `chainKdf` auf ihren jeweiligen `rcCKs`, aber die `rcCKs`-Werte stammen aus unterschiedlichen `rootKdf`-Aufrufen mit unterschiedlichen DH-Schluesselpaaren.
