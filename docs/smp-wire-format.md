# SMP Wire Format: Byte-Level Specification

This document describes the exact byte-level wire format of SMP protocol
messages as sent over TLS connections, traced from the simplexmq source code.

**Source files analyzed:**
- `src/Simplex/Messaging/Transport.hs` (TLS block I/O)
- `src/Simplex/Messaging/Protocol.hs` (transmission encoding, command serialization)
- `src/Simplex/Messaging/Encoding.hs` (primitive encoding)
- `src/Simplex/Messaging/Crypto.hs` (padding, block encryption, signatures)
- `src/Simplex/Messaging/Client.hs` (client-side send pipeline)

---

## 1. TLS Block Structure (16 KB fixed blocks)

Every SMP read/write over TLS operates on **exactly 16384 bytes** (`smpBlockSize`).
There is no variable-length framing at the TLS application layer -- each `cPut`/`cGet`
call transfers one fixed-size block.

**Reference:** `Transport.hs:151-152`, `Transport.hs:717-738`

### 1a. Without Block Encryption (SMP versions < 11)

The block is padded using `Crypto.pad`:

```
Offset  Size   Field
──────  ─────  ──────────────────────────────────────
0x0000  2      actual_length    (big-endian uint16, length of block_content)
0x0002  N      block_content    (N = actual_length bytes)
0x0002+N  ...  padding          (ASCII '#' = 0x23, repeated to fill 16384 bytes)
```

**Total: exactly 16384 bytes.**

The padding formula: `padLen = 16384 - N - 2`, where N = length of block_content.

**Reference:** `Crypto.hs:1059-1065`

### 1b. With Block Encryption (SMP versions >= 11)

Each block is encrypted with XSalsa20-Poly1305 (`crypto_secretbox`) using a
per-block key derived from a rolling HKDF chain (`sbcHkdf`):

```
Offset  Size   Field
──────  ─────  ──────────────────────────────────────
0x0000  16     poly1305_tag     (authentication tag)
0x0010  16368  ciphertext       (XSalsa20 encrypted padded content)
```

**Total: exactly 16384 bytes.**

The plaintext before encryption is `pad(block_content, 16368)` -- the same
2-byte-length + content + '#'-padding scheme, but padded to 16368 instead of
16384 (because the 16-byte Poly1305 tag takes the remaining space).

Key derivation per block (`Crypto.hs:1436-1441`):
```
HKDF("", chain_key, "SimpleXSbChain", 88) -> new_chain_key(32) || sb_key(32) || nonce(24)
```

**Reference:** `Crypto.hs:1278-1284`, `Transport.hs:717-724`

---

## 2. Block Content: Batch Framing

SMP v4+ uses batched mode (multiple transmissions per block). This is the
standard mode in all current implementations.

### 2a. Batched Mode (SMP >= 4, `batch = True`)

```
Offset  Size   Field
──────  ─────  ──────────────────────────────────────
0x0000  1      tx_count         (number of transmissions, 1-255, raw byte)
0x0001  2      tx1_length       (big-endian uint16, length of transmission_1)
0x0003  L1     transmission_1   (L1 bytes)
0x0003+L1  2   tx2_length       (if tx_count >= 2)
  ...          transmission_2
  ...          (repeated for each transmission)
```

The maximum payload per batch: `blockSize - 19` bytes total for all transmissions.
The 19-byte overhead = 2 (pad length) + 1 (tx_count) + 16 (block encryption tag).

**Reference:** `Protocol.hs:2140-2158`, `Protocol.hs:2164-2166`

Each transmission is wrapped with `Large` encoding (2-byte uint16 length prefix)
via `tEncodeForBatch`.

### 2b. Non-Batched Mode (legacy, SMP < 4)

```
Offset  Size   Field
──────  ─────  ──────────────────────────────────────
0x0000  ...    transmission     (raw bytes, no count or length prefix)
```

Maximum payload: `blockSize - 2` bytes (the 2-byte pad length).

---

## 3. Transmission Encoding

A single transmission consists of an authentication header followed by the
authorized (signed/authenticated) body.

### 3a. General Structure

```
Offset  Size     Field
──────  ───────  ──────────────────────────────────────
0x00    1+S      auth_field        (length-prefixed signature/authenticator)
0x00+   0 or 66  service_sig      (optional, SMP >= 16 only)
  ...   ...      authorized_body   (corrId + entityId + command)
```

**Reference:** `Protocol.hs:2160-2162`, `Protocol.hs:503-513`

### 3b. auth_field Variants

The auth field is a length-prefixed ByteString (1-byte length + content):

| Auth Type               | Length Byte | Content Size | Total | Description                        |
|-------------------------|-------------|-------------|-------|------------------------------------|
| No authentication       | `0x00`      | 0           | 1     | Empty ByteString                   |
| Ed25519 signature       | `0x40`      | 64          | 65    | 64-byte Ed25519 signature          |
| Ed448 signature         | `0x71`      | 113         | 114   | 113-byte Ed448 signature           |
| X25519 DH authenticator | `0x50`      | 80          | 81    | DH-based AEAD authenticator (v7+)  |

**Reference:** `Protocol.hs:503-513`, `Crypto.hs:1343-1344`

The X25519 authenticator (80 bytes) is computed as:
```
XSalsa20Poly1305(DH(client_priv, server_pub), corrId_nonce, SHA512(tForAuth))
= 16-byte Poly1305 tag || 64-byte encrypted SHA512 hash
```

### 3c. service_sig (SMP >= 16, `serviceAuth = True`)

Only present when `serviceAuth` is enabled AND `auth_field` is non-empty:

| Variant     | Encoding                        | Total |
|-------------|---------------------------------|-------|
| Absent      | `0x00`                          | 1     |
| Present     | `0x01` `0x40` [64 bytes Ed25519]| 66    |

Encoded as `Maybe (Signature 'Ed25519)`.

**Reference:** `Protocol.hs:503-513`, `Client.hs:1352-1370`

### 3d. authorized_body

What goes on the wire after the auth header depends on the SMP version:

#### SMP >= 7 (`implySessId = True`): sessionId is NOT on the wire

```
Offset  Size   Field
──────  ─────  ──────────────────────────────────────
0x00    1      corrId_length    (0x18 = 24)
0x01    24     corrId           (random 24-byte correlation ID)
0x19    1      entityId_length  (0x18 = 24 for queues, 0x00 for empty)
0x1A    24     entityId         (24-byte queue ID, or absent if length=0)
0x32    ...    command          (ASCII command bytes, e.g. "SUB")
```

The `sessionId` is NOT transmitted but IS included in the signed data (see Section 5).

#### SMP <= 6 (`implySessId = False`): sessionId IS on the wire

```
Offset  Size   Field
──────  ─────  ──────────────────────────────────────
0x00    1      sessId_length    (0x20 = 32)
0x01    32     sessionId        (TLS tls-unique channel binding)
0x21    1      corrId_length    (0x18 = 24)
0x22    24     corrId
0x3A    1      entityId_length  (0x18 = 24 or 0x00)
0x3B    24     entityId
0x53    ...    command
```

**Reference:** `Protocol.hs:2175-2193`

---

## 4. Primitive Encoding Reference

All encodings from `Encoding.hs`:

| Type                | Encoding                                    | Example                     |
|---------------------|---------------------------------------------|-----------------------------|
| `ByteString` (<256) | 1-byte length (raw byte) + content          | `\x03ABC`                   |
| `Large ByteString`  | 2-byte BE uint16 length + content           | `\x01\x00` + 256 bytes     |
| `Tail ByteString`   | raw bytes (no prefix, consumes remainder)   | `SEND ...`                  |
| `Word16`            | 2 bytes big-endian                          | `\x40\x00` = 16384         |
| `Word32`            | 4 bytes big-endian                          |                             |
| `Bool`              | `'T'` (0x54) or `'F'` (0x46)               |                             |
| `Char`              | 1 byte                                      |                             |
| `Maybe a`           | `'0'` (0x30) absent / `'1'` (0x31) + enc(a)| `0` or `1\x40[64B]`        |
| `(a, b)`            | `enc(a) ++ enc(b)`                          | (concatenated, no separator)|
| `[a]` (list)        | 1-byte count + each encoded                 |                             |
| `CbNonce`           | raw 24 bytes (fixed size, no length prefix) |                             |
| `CorrId`            | via ByteString: `\x18` + 24 bytes           |                             |
| `EntityId`          | via ByteString: `\x18` + 24 bytes (or `\x00` for empty) |              |

**Reference:** `Encoding.hs:60-140`

---

## 5. Signature / Authentication: What Is Signed

The data that is signed or authenticated (`tForAuth`) ALWAYS includes the
sessionId, regardless of whether it is transmitted on the wire:

```
tForAuth = smpEncode(sessionId) || corrId_encoded || entityId_encoded || command_bytes
         = 0x20 [32B sessionId] 0x18 [24B corrId] 0x18 [24B entityId] [command]
```

This is 84 bytes + command length for a typical queue command.

For SMP >= 16 with service auth, the entity key signs over:
```
serviceCertFingerprint || tForAuth
```

**Reference:** `Protocol.hs:2175-2193`, `Client.hs:1352-1370`

---

## 6. Command Encoding

Commands are encoded as ASCII tags optionally followed by space-separated fields:

| Command    | Wire Bytes                                    |
|------------|-----------------------------------------------|
| `SUB`      | `SUB` (3 bytes, 0x53 0x55 0x42)               |
| `NEW ...`  | `NEW ` + rcvAuthKey + rcvDhKey + ...           |
| `KEY k`    | `KEY ` + smpEncode(k)                          |
| `ACK mid`  | `ACK ` + smpEncode(msgId)                      |
| `SEND f m` | `SEND ` + flags + ` ` + Tail(message)          |
| `PING`     | `PING` (4 bytes)                               |
| `NSUB`     | `NSUB` (4 bytes)                               |
| `OK`       | `OK` (2 bytes)                                 |
| `ERR e`    | `ERR ` + smpEncode(errorType)                  |
| `PONG`     | `PONG` (4 bytes)                               |
| `MSG ...`  | `MSG ` + msgId + Tail(encryptedBody)           |

Command tags are plain ASCII (no length prefix). Space = 0x20. The command is
the tail of the authorized body (no length prefix needed, it consumes everything
remaining).

**Reference:** `Protocol.hs:1672-1708` (client commands), `Protocol.hs:1816-1852` (broker messages)

---

## 7. Complete Byte-Level Example: SUB Command

### Scenario
- SMP version >= 11 (block encryption + implied sessionId + batched)
- Client authenticates with Ed25519 recipient private key
- No service auth (SMP < 16)
- Single SUB command in batch

### Step 1: Command Encoding

```
command = "SUB"  (3 bytes: 0x53 0x55 0x42)
```

### Step 2: Authorized Body (`tToSend`, v >= 7)

```
authorized_body =
  0x18 [24 bytes: corrId]              -- ByteString-encoded corrId
  0x18 [24 bytes: recipientId]         -- ByteString-encoded entityId
  0x53 0x55 0x42                       -- "SUB"
```

Total: 25 + 25 + 3 = **53 bytes**

### Step 3: Signed Data (`tForAuth`)

```
tForAuth =
  0x20 [32 bytes: sessionId]           -- TLS tls-unique binding
  0x18 [24 bytes: corrId]
  0x18 [24 bytes: recipientId]
  0x53 0x55 0x42                       -- "SUB"
```

Total: 33 + 25 + 25 + 3 = **86 bytes**

The Ed25519 signature is computed: `Ed25519.sign(recipientPrivKey, tForAuth)`.

### Step 4: Full Transmission

```
transmission_bytes =
  0x40                                 -- auth length (64)
  [64 bytes: Ed25519 signature]        -- over tForAuth
  0x18 [24 bytes: corrId]
  0x18 [24 bytes: recipientId]
  0x53 0x55 0x42                       -- "SUB"
```

Total: 65 + 53 = **118 bytes**

### Step 5: Batch Framing

```
batch_framed =
  0x01                                 -- tx_count = 1
  0x00 0x76                            -- tx1_length = 118 (big-endian uint16)
  [118 bytes: transmission_bytes]
```

Total: 1 + 2 + 118 = **121 bytes** (this is the `block_content`)

### Step 6: Block Padding (encrypted, v >= 11)

First, pad to 16368 bytes:
```
padded_plaintext =
  0x00 0x79                            -- actual_length = 121 (big-endian uint16)
  [121 bytes: block_content]
  [16245 bytes: 0x23 padding ('#')]
```

Total: 2 + 121 + 16245 = **16368 bytes**

### Step 7: Block Encryption

```
encrypted_block =
  [16 bytes: Poly1305 authentication tag]
  [16368 bytes: XSalsa20 ciphertext]
```

**Total: exactly 16384 bytes sent over TLS.**

### Complete Layout with Absolute Offsets (encrypted block)

```
TLS Application Data (16384 bytes)
═══════════════════════════════════════════════════════════════

Offset  Size   Description
──────  ─────  ──────────────────────────────────────────────

  Block Encryption Layer
  ─────────────────────────────────────
0x0000  16     Poly1305 authentication tag
0x0010  16368  XSalsa20 ciphertext (of padded_plaintext below)

  Padded Plaintext (after decryption, 16368 bytes)
  ─────────────────────────────────────
0x0000  2      actual_length = 0x0079 (121)
0x0002  1      tx_count = 0x01 (1 transmission)
0x0003  2      tx1_length = 0x0076 (118)

  Transmission (118 bytes)
  ─────────────────────────────────────
0x0005  1      auth_length = 0x40 (64)
0x0006  64     Ed25519 signature (over tForAuth)

0x0046  1      corrId_length = 0x18 (24)
0x0047  24     corrId (random 24 bytes)

0x005F  1      entityId_length = 0x18 (24)
0x0060  24     recipientId (24 bytes)

0x0078  3      command = "SUB" (0x53 0x55 0x42)

  Padding
  ─────────────────────────────────────
0x007B  16245  padding (0x23 '#' repeated)
```

### Alternative: X25519 DH Auth (v7+)

If the client uses X25519 DH authentication instead of Ed25519 signatures:

```
0x0005  1      auth_length = 0x50 (80)
0x0006  80     DH authenticator: XSalsa20Poly1305(
                 DH(client_priv, server_pub),
                 corrId_as_nonce,
                 SHA512(tForAuth)
               )
               = [16B Poly1305 tag][64B encrypted SHA512]
```

The corrId doubles as the nonce for the DH authenticator -- this is why
`CbNonce` and `CorrId` have the same 24-byte size.

Total transmission size: 81 + 53 = **134 bytes** (vs 118 for Ed25519).

---

## 8. Version-Dependent Feature Summary

| Version | Feature                        | Wire Impact                                |
|---------|--------------------------------|--------------------------------------------|
| v4+     | Batched transmissions          | 1-byte tx_count + 2-byte length per tx     |
| v7+     | Implied sessionId              | sessionId removed from wire, kept in signed |
| v7+     | X25519 DH authenticator        | 0x50 + 80-byte AEAD vs signature           |
| v11+    | Block encryption (SbChainKeys) | 16B Poly1305 tag + XSalsa20, HKDF chain    |
| v16+    | Service auth                   | Optional 66-byte Ed25519 service signature  |

---

## 9. THandleParams: Per-Connection Wire Parameters

Negotiated during the TLS handshake and stored in `THandleParams`:

```haskell
THandleParams {
  sessionId    :: SessionId,       -- 32 bytes, TLS tls-unique channel binding
  blockSize    :: Int,             -- always 16384
  thVersion    :: Version v,       -- negotiated SMP version
  implySessId  :: Bool,            -- v >= 7: sessionId not on wire
  encryptBlock :: Maybe TSbChainKeys,  -- v >= 11: per-block encryption keys
  batch        :: Bool,            -- v >= 4: batch mode
  serviceAuth  :: Bool             -- v >= 16: service auth enabled
}
```

**Reference:** `Transport.hs:465-484`
