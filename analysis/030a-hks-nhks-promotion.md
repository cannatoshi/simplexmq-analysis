# Auftrag 30a: HKs/NHKs Promotion nach DH Ratchet Step

## Ergebnis

**Ja, es gibt eine Promotion NHKs → HKs.** Der KDF-Output wird NICHT direkt als HKs gesetzt,
sondern als NHKs (für den nächsten Ratchet Step). Der alte NHKs wird zum neuen HKs promoted.

## Exakte Zeilen in `src/Simplex/Messaging/Crypto/Ratchet.hs`

### Datenstrukturen

- **Zeile 529**: `rcNHKs :: HeaderKey` — Next Header Key Send (im Ratchet State)
- **Zeile 530**: `rcNHKr :: HeaderKey` — Next Header Key Receive (im Ratchet State)
- **Zeile 558**: `rcHKs :: HeaderKey` — aktiver Header Key Send (in SndRatchet)
- **Zeile 563**: `rcHKr :: HeaderKey` — aktiver Header Key Receive (in RcvRatchet)

### ratchetStep (Zeile 1043-1071) — der DH Ratchet Step

```haskell
-- Zeile 1044: alte NHKs und NHKr werden aus dem State destructured
ratchetStep rc'@Ratchet {rcDHRs, rcRK, rcNHKs, rcNHKr, ...} MsgHeader {msgDHRs, msgKEM} = do

  -- Zeile 1049: erste rootKdf — erzeugt neues NHKr (NICHT HKr!)
  let (rcRK', rcCKr', rcNHKr') = rootKdf rcRK msgDHRs rcDHRs kemSS

  -- Zeile 1051: zweite rootKdf — erzeugt neues NHKs (NICHT HKs!)
      (rcRK'', rcCKs', rcNHKs') = rootKdf rcRK' msgDHRs rcDHRs' kemSS'

  pure rc'
    { -- Zeile 1064: *** PROMOTION: HKs = alter NHKs ***
      rcSnd = Just SndRatchet {rcDHRr = msgDHRs, rcCKs = rcCKs', rcHKs = rcNHKs},

      -- Zeile 1065: *** PROMOTION: HKr = alter NHKr ***
      rcRcv = Just RcvRatchet {rcCKr = rcCKr', rcHKr = rcNHKr},

      -- Zeile 1069-1070: NHKs/NHKr = neuer KDF-Output
      rcNHKs = rcNHKs',  -- aus zweiter rootKdf
      rcNHKr = rcNHKr'   -- aus erster rootKdf
    }
```

### rootKdf (Zeile 1159-1166)

```haskell
rootKdf (RatchetKey rk) k pk kemSecret_ =
  let (rk', ck, nhk) = hkdf3 rk ss "SimpleXRootRatchet"
   in (RatchetKey rk',   -- neuer Root Key
       RatchetKey ck,    -- neuer Chain Key
       Key nhk)          -- NEXT Header Key (nicht der aktuelle!)
```

Das dritte Output von `rootKdf` ist immer ein **Next** Header Key.

## Promotion-Flow

```
VORHER:
  HKs  = (in SndRatchet.rcHKs gespeichert)
  NHKs = rc.rcNHKs  [Wert "A"]
  NHKr = rc.rcNHKr  [Wert "B"]

rootKdf #1 → (rk', ckr', nhkr')    nhkr' = neuer Wert "C"
rootKdf #2 → (rk'', cks', nhks')   nhks' = neuer Wert "D"

NACHHER:
  HKs  = "A"  ← alter NHKs (PROMOTION!)
  HKr  = "B"  ← alter NHKr (PROMOTION!)
  NHKs = "D"  ← KDF-Output #2
  NHKr = "C"  ← KDF-Output #1
```

## Bug im C-Code

Der C-Code:
```c
cmemcpy(ratchet_state.header_key_send, new_nhk_send, 32);
```

Falls `new_nhk_send` der KDF-Output ist, wird der Header mit dem **falschen Key** verschlüsselt.

### Korrekte Implementierung:
```c
// Nach DH Ratchet Step (ADVANCE):

// 1. Promotion: HKs = alter NHKs
cmemcpy(ratchet_state.header_key_send, ratchet_state.next_header_key_send, 32);
// 2. NHKs = KDF-Output (für nächsten Step)
cmemcpy(ratchet_state.next_header_key_send, new_nhk_send, 32);

// 1. Promotion: HKr = alter NHKr
cmemcpy(ratchet_state.header_key_recv, ratchet_state.next_header_key_recv, 32);
// 2. NHKr = KDF-Output (für nächsten Step)
cmemcpy(ratchet_state.next_header_key_recv, new_nhk_recv, 32);
```

## Bestätigung durch initSndRatchet (Zeile 643-666)

Bei der Initialisierung:
```haskell
rcSnd = Just SndRatchet {rcHKs = sndHK}  -- HKs = aus X3DH (Zeile 659)
rcNHKs                                     -- NHKs = rootKdf-Output (Zeile 664)
```

Die X3DH-Funktion (`pqX3dh`, Zeile 499-508) liefert separate `sndHK` und `rcvNextHK` Werte.
Der rootKdf-Output wird NHKs — nie wird rootKdf-Output direkt als HKs verwendet.

## Zusammenfassung

| Was | Woher | Zeile |
|-----|-------|-------|
| HKs nach Advance | alter NHKs (Promotion) | 1064: `rcHKs = rcNHKs` |
| HKr nach Advance | alter NHKr (Promotion) | 1065: `rcHKr = rcNHKr` |
| NHKs nach Advance | rootKdf #2 Output | 1069: `rcNHKs = rcNHKs'` |
| NHKr nach Advance | rootKdf #1 Output | 1070: `rcNHKr = rcNHKr'` |
| HKs bei Init | X3DH sndHK | 659: `rcHKs = sndHK` |
| NHKs bei Init | rootKdf Output | 647+664: `rcNHKs` |
