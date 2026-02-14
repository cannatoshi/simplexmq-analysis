# Auftrag 50a-CC: Ratchet State Serialisierung & Agent Persistence

## 1. RatchetState Serialisierung — Vollständige Feldliste

Der Top-Level Typ `Ratchet a` (`src/Simplex/Messaging/Crypto/Ratchet.hs:512-531`) enthält alle Felder die persistiert werden:

| Feld | Typ | Beschreibung |
|------|-----|-------------|
| `rcVersion` | `RatchetVersions` | Tuple `(current, maxSupported)` VersionE2E |
| `rcAD` | `Str` (ByteString) | Associated Data, identisch auf beiden Seiten |
| `rcDHRs` | `PrivateKey a` | Lokaler DH-Ratchet Private Key (X448) |
| `rcKEM` | `Maybe RatchetKEM` | PQ-KEM State (eigenes KEMKeyPair + optional akzeptierte KEM-Params) |
| `rcSupportKEM` | `PQSupport` (Bool) | PQ-Header-Padding enabled (nur enable, nie disable) |
| `rcEnableKEM` | `PQEncryption` (Bool) | KEM wird beim nächsten Ratchet-Step aktiviert |
| `rcSndKEM` | `PQEncryption` (Bool) | KEM-Hybrid-Secret für Sende-Ratchet verwendet |
| `rcRcvKEM` | `PQEncryption` (Bool) | KEM-Hybrid-Secret für Empfangs-Ratchet verwendet |
| `rcRK` | `RatchetKey` (ByteString) | **Root Key** |
| `rcSnd` | `Maybe (SndRatchet a)` | **Sende-Chain**: Remote DH PubKey + Chain Key + Header Key |
| `rcRcv` | `Maybe RcvRatchet` | **Empfangs-Chain**: Chain Key + Header Key |
| `rcNs` | `Word32` | Sende-Message-Number |
| `rcNr` | `Word32` | Empfangs-Message-Number |
| `rcPN` | `Word32` | Vorherige Sende-Chain-Länge |
| `rcNHKs` | `HeaderKey` (Key) | Nächster Header-Key (Senden) |
| `rcNHKr` | `HeaderKey` (Key) | Nächster Header-Key (Empfangen) |

### Sub-Strukturen

**`SndRatchet a`** (`:554`):
- `rcDHRr` — Remote DH Public Key
- `rcCKs` — Sending Chain Key
- `rcHKs` — Sending Header Key

**`RcvRatchet`** (`:561`):
- `rcCKr` — Receiving Chain Key
- `rcHKr` — Receiving Header Key

**`RatchetKEM`** (`:567`):
- `rcPQRs` — Lokales KEMKeyPair
- `rcKEMs` — `Maybe RatchetKEMAccepted`: Remote KEMPubKey + SharedKey + Ciphertext

**Primitive Typen:**
- `RatchetKey` (`:616`): `newtype` Wrapper um `ByteString` (32 Bytes, HKDF-Output)
- `MessageKey` (`:608`): `Key` + `IV` Paar für AEAD-Verschlüsselung
- `HeaderKey` (`:606`): Alias für `Key`, AEAD-Key für Header-Verschlüsselung

### Skipped Message Keys Struktur

- `SkippedMsgKeys` (`:580`): `Map HeaderKey (Map Word32 MessageKey)` — zwei-stufige Map: äußerer Key = Header Key (Ratchet-Epoche), innerer Key = Message Number
- `SkippedMsgDiff` (`:584`): `SMDNoChange | SMDRemove HeaderKey Word32 | SMDAdd SkippedMsgKeys` — Diff-Mechanismus für effiziente DB-Updates

---

## 2. Serialisierungsformat

### Persistence (Datenbank): JSON

Der gesamte `Ratchet`-Struct wird als **JSON-BLOB** in SQLite gespeichert:

```haskell
-- Ratchet.hs:1201-1203
instance AlgorithmI a => ToField (Ratchet a) where
  toField = toField . Binary . LB.toStrict . J.encode

instance (AlgorithmI a, Typeable a) => FromField (Ratchet a) where
  fromField = blobFieldDecoder J.eitherDecodeStrict'
```

JSON-Instanzen werden per **Template Haskell** generiert:
- `RcvRatchet`, `RatchetKEMAccepted`, `RatchetKEM`: `deriveJSON defaultJSON`
- `SndRatchet a`, `Ratchet a`: `mkToJSON`/`mkToEncoding`/`mkParseJSON` (erfordern `AlgorithmI a` Constraint)
- `RatchetVersions`: Manuell als Tuple `[current, maxSupported]`
- `RatchetKey`: String-basiert via `strToJSON`/`strParseJSON`
- `PQEncryption`/`PQSupport`: Bool-Delegation, mit `omittedField` Defaults

### Wire Protocol (Nachrichten): Binäres SMP-Encoding

Nachrichten verwenden **binäres `Encoding`** (SMP-Protokoll), nicht JSON:
- `MessageKey`: Key + IV als zwei Binary-Blobs
- `EncMessageHeader`: Version + IV + AuthTag + Body
- `RKEMParams`: Tag-basiert (`'P'` für Proposed, `'A'` für Accepted)
- `E2ERatchetParams`: Version-abhängig (v3+ inkludiert KEM)

### URI-Format: StrEncoding

Für Connection-URIs gibt es `StrEncoding`-Instanzen:
- `E2ERatchetParamsUri`: Query-String `v=...&x3dh=...&kem_key=...&kem_ct=...`
- `PQEncryption`: `"pq=enable"` / `"pq=disable"`

### Datenbank-Feld-Serialisierung (Übersicht)

| Typ | ToField-Methode |
|-----|----------------|
| `Ratchet a` | JSON → Binary BLOB |
| `MessageKey` | `smpEncode` → Binary BLOB |
| `ARKEMParams` | `smpEncode` → Binary BLOB |
| `PrivRKEMParams` | `smpEncode` → Binary BLOB |
| `MsgEncryptKey a` | `smpEncode` → Binary BLOB |
| `PQEncryption` | Bool → Integer (0/1) |
| `PQSupport` | Bool → Integer (0/1) |

---

## 3. Agent Connection-State Persistence: SQLite Schema

### `ratchets` Tabelle — Eine Zeile pro Connection

```sql
CREATE TABLE ratchets(
  conn_id         BLOB PRIMARY KEY REFERENCES connections ON DELETE CASCADE,
  x3dh_priv_key_1 BLOB,     -- X3DH Private Key 1 (nur vor Handshake, danach NULL)
  x3dh_priv_key_2 BLOB,     -- X3DH Private Key 2 (nur vor Handshake, danach NULL)
  ratchet_state   BLOB,     -- JSON-serialisierter Ratchet-Struct
  e2e_version     INTEGER NOT NULL DEFAULT 1,
  x3dh_pub_key_1  BLOB,     -- für Ratchet Re-Sync
  x3dh_pub_key_2  BLOB,     -- für Ratchet Re-Sync
  pq_priv_kem     BLOB,     -- PQ KEM Private Params
  pq_pub_kem      BLOB      -- PQ KEM Public Params
) WITHOUT ROWID;
```

### `skipped_messages` Tabelle — Skipped Keys relational

```sql
CREATE TABLE skipped_messages(
  skipped_message_id INTEGER PRIMARY KEY,
  conn_id    BLOB NOT NULL REFERENCES ratchets ON DELETE CASCADE,
  header_key BLOB NOT NULL,   -- Header Key der Ratchet-Epoche
  msg_n      INTEGER NOT NULL, -- Message Number
  msg_key    BLOB NOT NULL     -- Entschlüsselungs-Key (MessageKey via smpEncode)
);
```

### `connections` Tabelle — Verbindungs-Metadaten

```sql
CREATE TABLE connections(
  conn_id              BLOB NOT NULL PRIMARY KEY,
  conn_mode            TEXT NOT NULL,              -- CMInvitation | CMContact
  last_internal_msg_id INTEGER NOT NULL DEFAULT 0,
  last_internal_rcv_msg_id INTEGER NOT NULL DEFAULT 0,
  last_internal_snd_msg_id INTEGER NOT NULL DEFAULT 0,
  last_external_snd_msg_id INTEGER NOT NULL DEFAULT 0,
  last_rcv_msg_hash    BLOB NOT NULL DEFAULT x'',
  last_snd_msg_hash    BLOB NOT NULL DEFAULT x'',
  ratchet_sync_state   TEXT NOT NULL DEFAULT 'ok',
  pq_support           INTEGER NOT NULL DEFAULT 0,
  ...
) WITHOUT ROWID;
```

### `rcv_queues` / `snd_queues` — SMP Queue Credentials

Enthalten Server-Adressen (`host`, `port`), Queue-IDs (`rcv_id`/`snd_id`), Auth-Keys (`rcv_private_key`, `snd_private_key`), DH-Secrets (`rcv_dh_secret`, `e2e_dh_secret`), Notification-Keys, und Queue-Rotation-Status.

### Relevante Funktionen in `AgentStore.hs`

| Funktion | Zeile | Zweck |
|----------|-------|-------|
| `createRatchetX3dhKeys` | 1164 | INSERT X3DH Private Keys vor Handshake |
| `getRatchetX3dhKeys` | 1168 | Laden der X3DH Keys für Handshake |
| `createSndRatchet` | 1189 | UPSERT Ratchet State (Sender-Seite) |
| `createRatchet` | 1221 | UPSERT Ratchet State, X3DH/KEM-Keys löschen |
| `getRatchet` | 1243 | Laden des Ratchet State BLOB |
| `getSkippedMsgKeys` | 1249 | Laden aller Skipped Keys als Map |
| `updateRatchet` | 1258 | UPDATE Ratchet State + SkippedMsgDiff anwenden |

**Lazy Loading:** Der Ratchet State wird **nicht** beim Connection-Load geladen, sondern erst bei `getRatchet` + `getSkippedMsgKeys` wenn eine Nachricht ver-/entschlüsselt werden muss.

---

## 4. Minimum-Daten für Conversation-Resumption nach Neustart

| Quelle | Daten | Zweck |
|--------|-------|-------|
| `ratchets.ratchet_state` | Gesamter Ratchet-JSON-Blob | Root Key, Chain Keys, DH Keys, Header Keys, Message Numbers, PQ State |
| `skipped_messages` | Alle `(header_key, msg_n, msg_key)` Tupel | Out-of-order Nachrichtenentschlüsselung |
| `rcv_queues` | `rcv_id`, `rcv_private_key`, `rcv_dh_secret`, Server-Adresse | SMP-Server-Authentifizierung, Server-Envelope Entschlüsselung |
| `snd_queues` | `snd_id`, `snd_private_key`, `e2e_dh_secret`, Server-Adresse | Nachrichtenversand, Server-Authentifizierung |
| `connections` | `conn_id`, `conn_mode`, `ratchet_sync_state`, Message-Counters | Verbindungs-Logik, Duplikat-Erkennung |
| `servers` | `key_hash` | TLS-Server-Verifikation |

**Nicht nötig für etablierte Conversations:**
- `x3dh_priv_key_1/2` — nur während des Handshakes, danach NULL
- `pq_priv_kem`/`pq_pub_kem` — nur während KEM-Handshake-Negotiation

---

## 5. Skipped Message Keys: Persistence und Limits

### Werden sie persistiert? Ja.

Gespeichert in der `skipped_messages` Tabelle, relational (eine Zeile pro Key).

### Maximum: `maxSkip = 512`

```haskell
-- Ratchet.hs:988
maxSkip :: Word32
maxSkip = 512
```

Wenn die Message-Number einer eingehenden Nachricht mehr als 512 über der erwarteten liegt, wird die Entschlüsselung mit `CERatchetTooManySkipped` verweigert.

### Diff-Mechanismus für effiziente Updates

Statt die gesamte `SkippedMsgKeys` Map bei jeder Operation neu zu schreiben, verwendet das System einen `SkippedMsgDiff`:

- **`SMDNoChange`** — kein DB-Zugriff nötig
- **`SMDRemove HeaderKey Word32`** — ein Key wurde verbraucht (Nachricht erfolgreich entschlüsselt) → `DELETE` einer einzelnen Zeile
- **`SMDAdd SkippedMsgKeys`** — beim Chain-Advance werden neue Keys generiert → `INSERT` aller neuen Keys

Der Diff wird in derselben Transaktion wie das Ratchet-State-Update angewendet (`updateRatchet` in `AgentStore.hs:1258`).

### Im Speicher

Die Skipped Keys werden als `Map HeaderKey (Map Word32 MessageKey)` gehalten — gruppiert nach Ratchet-Epoche (Header Key), indexiert nach Message Number. Beim Laden (`getSkippedMsgKeys`) wird die Map aus den DB-Zeilen per `foldl'` aufgebaut.

---

## Architektur-Zusammenfassung

Das System implementiert das **Double Ratchet Protokoll mit Header-Verschlüsselung** (Signal "2HE"-Variante), erweitert um **Post-Quantum KEM-Hybrid-Verschlüsselung** (SNTRUP761).

Kernarchitektur der Persistenz:
1. **Ratchet State**: Ein einzelner JSON-Blob in `ratchets.ratchet_state` — enthält den kompletten kryptographischen Zustand
2. **Skipped Keys**: Relational in `skipped_messages` — ermöglicht effiziente Einzel-Key-Operationen via Diff-Mechanismus
3. **Queue Credentials**: Getrennt in `rcv_queues`/`snd_queues` — unabhängig vom Ratchet-Zustand
4. **Lazy Loading**: Ratchet State wird nur bei Bedarf geladen, nicht beim Connection-Init
5. **KDF**: `rootKdf` nutzt HKDF mit Info `"SimpleXRootRatchet"` (Root-Ratchet), `chainKdf` nutzt HKDF mit Info `"SimpleXChainRatchet"` (Chain-Ratchet), jeweils 96 Bytes Output aufgeteilt in 3×32 Bytes
