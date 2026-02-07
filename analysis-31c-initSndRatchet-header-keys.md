# Auftrag 31c: initSndRatchet Header Keys — Vollständige Analyse

**Datei:** `src/Simplex/Messaging/Crypto/Ratchet.hs`
**Fokus:** Initiale Zuweisung von Header Keys (HKs) und Next Header Keys (NHKs) bei der sendenden Seite (Accepting Party)

---

## 1. Was liefert `pqX3dh` zurück?

`pqX3dh` (Zeile 499-508) berechnet per HKDF-SHA512 aus den DH-Shared-Secrets drei 32-Byte-Werte:

```haskell
pqX3dh (sk1, rk1) dh1 dh2 dh3 kemAccepted =
  RatchetInitParams {assocData, ratchetKey = RatchetKey sk, sndHK = Key hk, rcvNextHK = Key nhk, kemAccepted}
  where
    dhs = dhBytes' dh1 <> dhBytes' dh2 <> dhBytes' dh3 <> pq
    (hk, nhk, sk) = hkdf3 (replicate 64 '\0') dhs "SimpleXX3DH"
```

HKDF liefert 96 Bytes, aufgeteilt in:
- **Bytes 0-31** → `hk` → `sndHK` (Header Key für Senden)
- **Bytes 32-63** → `nhk` → `rcvNextHK` (Next Header Key für Empfangen)
- **Bytes 64-95** → `sk` → `ratchetKey` (Root Key)

Beide Seiten rufen `pqX3dh` mit denselben DH-Werten auf (gespiegelte Argument-Reihenfolge), daher erhalten beide identische `hk`, `nhk`, `sk`.

### Aufrufer-Kontext

- **`pqX3dhSnd`** (Zeile 467, joining peer): `pqX3dh (publicKey spk1, rk1) ...`
- **`pqX3dhRcv`** (Zeile 483, creating peer): `pqX3dh (sk1, publicKey rpk1) ...`

In beiden Fällen ist das erste Tupel `(sender_pk1, receiver_pk1)` — identisch, nur aus verschiedenen Quellen bezogen.

---

## 2. Initiale Zuweisung von sndHK und rcvHK

### Sending Side (`initSndRatchet`, Zeile 643-666)

```haskell
rcSnd = Just SndRatchet { rcDHRr, rcCKs, rcHKs = sndHK }   -- Zeile 659
rcRcv = Nothing                                               -- Zeile 660
```

- **`rcHKs = sndHK`** = `hk` aus X3DH → aktiver Header Key für erstes HELLO
- **`rcRcv = Nothing`** → kein aktiver Empfangs-Header-Key bei Init

### Receiving Side (`initRcvRatchet`, Zeile 674-699)

```haskell
rcSnd = Nothing    -- Zeile 692
rcRcv = Nothing    -- Zeile 693
```

Empfänger hat initial weder aktiven `sndHK` noch `rcvHK`. Alles liegt in NHK-Feldern.

---

## 3. Initiale NHKs und NHKr

### Sending Side (`initSndRatchet`)

```haskell
let (rcRK, rcCKs, rcNHKs) = rootKdf ratchetKey rcDHRr rcDHRs (...)  -- Zeile 647
    ...
    rcNHKs,             -- Zeile 664: aus rootKdf (DH-Ratchet-Step!)
    rcNHKr = rcvNextHK  -- Zeile 665: nhk aus X3DH
```

- **`rcNHKs`**: Aus `rootKdf` — erster DH-Ratchet-Step bei Init, nicht direkt aus X3DH
- **`rcNHKr`**: Direkt `nhk` aus X3DH

### Receiving Side (`initRcvRatchet`)

```haskell
rcNHKs = rcvNextHK,  -- Zeile 697: nhk aus X3DH
rcNHKr = sndHK       -- Zeile 698: hk aus X3DH
```

- **`rcNHKs`**: `nhk` aus X3DH
- **`rcNHKr`**: `hk` aus X3DH

---

## 4. Vollständige Schlüsselzuweisungs-Tabelle

```
                         SENDER (initSndRatchet)    RECEIVER (initRcvRatchet)
                         ========================    ========================
rcHKs (aktiv senden)     = hk  (X3DH)               = [nicht gesetzt, rcSnd=Nothing]
rcHKr (aktiv empfangen)  = [nicht gesetzt, rcRcv=Nothing]  = [nicht gesetzt, rcRcv=Nothing]
rcNHKs (next senden)     = rootKdf(sk, DH)→nhk'     = nhk (X3DH)
rcNHKr (next empfangen)  = nhk (X3DH)               = hk  (X3DH)
```

---

## 5. Symmetrie-Verifikation

### Erstes HELLO (Sender → Empfänger)

| Vorgang | Key | Quelle |
|---|---|---|
| Sender verschlüsselt Header | `rcHKs = hk` | X3DH, Zeile 659 |
| Empfänger entschlüsselt Header | `rcNHKr = hk` | X3DH, Zeile 698 |

**Match: Beide verwenden `hk` ✓**

### Erste Antwort (Empfänger → Sender)

Nach DH-Ratchet-Step beim Empfänger:
- Empfänger promoted `rcNHKs = nhk` → `rcHKs` (neuer aktiver Send-Key)
- Empfänger verschlüsselt mit `nhk`

| Vorgang | Key | Quelle |
|---|---|---|
| Empfänger verschlüsselt Header | promoted `rcNHKs = nhk` → `rcHKs` | X3DH |
| Sender entschlüsselt Header | `rcNHKr = nhk` | X3DH, Zeile 665 |

**Match: Beide verwenden `nhk` ✓**

---

## 6. Schlüssel-Derivationshierarchie

```
X3DH Agreement
    ↓
hkdf3(salt=0x00...64, ikm=dh1||dh2||dh3||kem, info="SimpleXX3DH")
    ├── hk   → sndHK (Sender's erster aktiver HK)
    ├── nhk  → rcvNextHK (Sender's rcNHKr, Empfänger's rcNHKs & rcNHKr)
    └── sk   → ratchetKey (Root Key)
                  ↓
rootKdf(sk, DH(DHRs, DHRr), kemSecret?)
    = hkdf3(salt=sk, ikm=DH||kem, info="SimpleXRootRatchet")
    ├── rk'  → neuer Root Key
    ├── ck   → Chain Key (rcCKs für Message-Derivation)
    └── nhk' → Sender's rcNHKs (next sending header key)
```

---

## 7. Fazit

**Die initiale Zuweisung ist korrekt.** Die X3DH-Ableitung erzeugt `hk` und `nhk`, die symmetrisch verteilt werden:

1. `hk` → Sender's aktiver Header Key (`rcHKs`), Empfänger's Next-Receive-Header-Key (`rcNHKr`)
2. `nhk` → Empfänger's Next-Send-Header-Key (`rcNHKs`), Sender's Next-Receive-Header-Key (`rcNHKr`)
3. Sender führt **zusätzlich einen rootKdf-Step** bei Init durch → `rcNHKs` ist rootKdf-abgeleitet

**Wenn die Header-Entschlüsselung für das allererste HELLO fehlschlägt, liegt das Problem NICHT an den initialen Werten.** Die Ursache muss im Ratchet-Advancement-Code liegen (Header-Try-Decrypt-Logic), nicht in der Initialisierung.

Kritisch: Der Empfänger hat bei Init `rcRcv = Nothing`, muss also beim Empfang der ersten Nachricht:
1. `rcNHKr = hk` zum Entschlüsseln des Headers verwenden (da kein aktiver `rcHKr` existiert)
2. Einen DH-Ratchet-Step durchführen
3. `rcNHKr` → `rcHKr` promoten

Wenn Schritt 1 im Code nicht korrekt als "Try NHKr because rcRcv is Nothing" implementiert ist, versagt die Entschlüsselung.
