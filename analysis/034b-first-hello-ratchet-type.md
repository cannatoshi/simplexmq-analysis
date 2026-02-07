# Auftrag 34b: Erstes HELLO — SameRatchet oder AdvanceRatchet?

## Frage

Wenn `initSndRatchet` den Ratchet aufbaut und dann das erste HELLO verschlüsselt
wird — ist das ein SameRatchet-Encrypt (Chain KDF nur, kein DH Step) oder ein
AdvanceRatchet? Welchen Header Key nutzt `rcEncrypt` beim allerersten Aufruf?

## Antwort

**Sender-Seite: reiner Chain-KDF-Schritt (kein DH-Advance).
Empfänger-Seite: `AdvanceRatchet` (voller DH-Ratchet-Schritt).**

Der Header Key beim allerersten `rcEncryptHeader`-Aufruf ist `sndHK` —
die ersten 32 Bytes des X3DH-HKDF-Outputs.

## Detaillierte Analyse

### 1. Sender: `initSndRatchet` (Ratchet.hs:643–666)

`initSndRatchet` führt den DH-Schritt bereits bei der Initialisierung aus:

```haskell
let (rcRK, rcCKs, rcNHKs) = rootKdf ratchetKey rcDHRr rcDHRs (rcPQRss <$> kemAccepted)
```

Das `rootKdf` (Zeile 1159–1166) berechnet:
- `DH(rcDHRs, rcDHRr)` — der DH-Shared-Secret
- Optional: `|| kemSharedSecret` für PQ-Hybridmodus
- HKDF mit dem Root Key als Salt → neuer Root Key + Chain Key + Next Header Key

Das Ergebnis wird in den Ratchet-State geschrieben:

```haskell
rcSnd = Just SndRatchet {rcDHRr, rcCKs, rcHKs = sndHK}
rcRcv = Nothing
rcNs = 0
```

**Entscheidend**: Der Sending-Ratchet ist ab hier voll funktionsfähig.
`rcCKs` ist der Chain Key, `rcHKs` ist der Header Key (= `sndHK` aus X3DH).

### 2. Erstes `rcEncryptHeader` (Ratchet.hs:902–937)

Beim ersten Aufruf existiert `rcSnd = Just sr@SndRatchet {rcCKs, rcHKs, ...}`.
Die Funktion macht:

```haskell
let (ck', mk, iv, ehIV) = chainKdf rcCKs    -- Zeile 906
```

`chainKdf` (Zeile 1168–1172) ist ein reiner Chain-KDF-Schritt:

```haskell
chainKdf (RatchetKey ck) =
  let (ck', mk, ivs) = hkdf3 "" ck "SimpleXChainRatchet"
      (iv1, iv2) = B.splitAt 16 ivs
   in (RatchetKey ck', Key mk, IV iv1, IV iv2)
```

Kein DH-Berechnung, kein `rootKdf`. Das ist konzeptuell identisch mit dem,
was bei `SameRatchet` auf der Empfänger-Seite passiert — nur die Chain
wird weitergedreht.

### 3. Header Key: `sndHK` aus X3DH

Der Header wird mit `rcHKs` verschlüsselt (Zeile 918):

```haskell
(ehAuthTag, ehBody) <- encryptAEAD rcHKs ehIV (paddedHeaderLen v rcSupportKEM') rcAD (msgHeader v maxSupported')
```

`rcHKs` = `sndHK` aus `RatchetInitParams`, abgeleitet in `pqX3dh` (Zeile 499–508):

```haskell
(hk, nhk, sk) = hkdf3 salt dhs "SimpleXX3DH"
-- sndHK     = Key hk      ← erste 32 Bytes (Header Key für Sender)
-- rcvNextHK = Key nhk      ← zweite 32 Bytes (Next Header Key für Empfänger)
-- ratchetKey = RatchetKey sk ← dritte 32 Bytes (Root Key)
```

### 4. Empfänger-Seite: `AdvanceRatchet`

`initRcvRatchet` (Zeile 674–699) initialisiert ohne DH-Advance:

```haskell
rcRK   = ratchetKey      -- Root Key noch unverändert
rcSnd  = Nothing
rcRcv  = Nothing
rcNHKr = sndHK           -- matcht den Header Key des Senders
```

In `rcDecrypt` (Zeile 997ff):
- `rcRcv = Nothing` → `decryptRcHeader Nothing` → `decryptNextHeader` (Zeile 1143)
- `decryptNextHeader` nutzt `rcNHKr` (= `sndHK`) zum Entschlüsseln (Zeile 1150)
- Ergebnis: `(AdvanceRatchet, header)` → löst `ratchetStep` aus (Zeile 1043–1071)

`ratchetStep` generiert neue DH-Keys und führt zwei `rootKdf`-Schritte durch:
1. `rootKdf rcRK msgDHRs rcDHRs kemSS` → neuer Root Key + Receive Chain Key
2. `rootKdf rcRK' msgDHRs rcDHRs' kemSS'` → neuer Root Key + Send Chain Key

### 5. Zusammenfassung: Asymmetrischer Ablauf

| Seite | Operation beim ersten HELLO | Ratchet-Typ | Header Key |
|-------|---------------------------|-------------|------------|
| **Sender** (`initSndRatchet` → `rcEncryptHeader`) | `chainKdf rcCKs` (nur Chain) | Kein DH-Advance (äquivalent "SameRatchet") | `sndHK` = erste 32B aus X3DH HKDF |
| **Empfänger** (`initRcvRatchet` → `rcDecrypt`) | `ratchetStep` (2× rootKdf + neue DH-Keys) | **`AdvanceRatchet`** | Entschlüsselt mit `rcNHKr` = `sndHK` |

Die Asymmetrie ist beabsichtigt: Der Sender hat den initialen DH-Schritt
in `initSndRatchet` vorweggenommen (via `rootKdf` Zeile 647). Der Empfänger
muss diesen DH-Ratchet-Schritt beim ersten empfangenen HELLO nachholen und
dabei seinen eigenen Sending-Ratchet erstmalig aufbauen.

### Schlüsselzuordnung nach X3DH

```
hkdf3 salt dhs "SimpleXX3DH"
  ├── hk  (32B) → sndHK     → Sender: rcHKs    / Empfänger: rcNHKr
  ├── nhk (32B) → rcvNextHK → Sender: rcNHKr   / Empfänger: rcNHKs
  └── sk  (32B) → ratchetKey → Sender: rootKdf Input / Empfänger: rcRK
```
