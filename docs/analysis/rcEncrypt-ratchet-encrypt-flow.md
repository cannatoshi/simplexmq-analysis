# rcEncrypt / rcEncryptMsg — Ratchet Encryption Flow Analysis

## Overview

Ratchet encryption in SimpleX uses a **two-phase** approach: first encrypt the header (`rcEncryptHeader`), then encrypt the message body (`rcEncryptMsg`). There is no single `rcEncrypt` function — the caller always invokes the two steps separately.

---

## 1. Core Functions in `Crypto/Ratchet.hs`

### `rcEncryptHeader` (Ratchet.hs:902–937)

```haskell
rcEncryptHeader :: AlgorithmI a
  => Ratchet a -> Maybe PQEncryption -> VersionE2E
  -> ExceptT CryptoError IO (MsgEncryptKey a, Ratchet a)
```

**What it does:**
1. Derives a new chain key, message key, IV, and header-IV via `chainKdf rcCKs`
2. Encrypts the message header (DH public key, KEM params, previous chain length `pn`, message number `n`) with AEAD using the header key `rcHKs`
3. Returns a `MsgEncryptKey` (containing mk, iv, AD, and the encrypted header) plus the updated ratchet state

The header is padded to `paddedHeaderLen v rcSupportKEM'` — a version/PQ-dependent fixed length.

### `rcEncryptMsg` (Ratchet.hs:970–975)

```haskell
rcEncryptMsg :: AlgorithmI a
  => MsgEncryptKey a -> Int -> ByteString
  -> ExceptT CryptoError IO ByteString
```

**What it does:**
1. Calls `encryptAEAD mk iv paddedMsgLen (rcAD <> encHeader) msg`
2. The AD for the body encryption is `rcAD ∥ encrypted_header`
3. Assembles the final `EncRatchetMessage` (header + body + auth tag)

### `encryptAEAD` (Crypto.hs:1012–1016)

```haskell
encryptAEAD aesKey ivBytes paddedLen ad msg = do
  aead <- initAEAD @AES256 aesKey ivBytes
  msg' <- liftEither $ pad msg paddedLen
  pure . first AuthTag $ AES.aeadSimpleEncrypt aead ad msg' authTagSize
```

### `pad` (Crypto.hs:1059–1065)

```haskell
pad msg paddedLen
  | len <= maxMsgLen && padLen >= 0 =
      Right $ encodeWord16 (fromIntegral len) <> msg <> B.replicate padLen '#'
  | otherwise = Left CryptoLargeMsgError
  where
    len = B.length msg
    padLen = paddedLen - len - 2
```

**Padding scheme:** `[2-byte big-endian length] [msg] [padding with '#' chars]` → total = `paddedLen` bytes.

### `rcCheckCanPad` (Ratchet.hs:898–900)

Pre-flight validation that the message fits in the target padded length:
```haskell
rcCheckCanPad paddedMsgLen msg =
  unless (canPad (B.length msg) paddedMsgLen) $ throwE CryptoLargeMsgError
```

Where `canPad msgLen paddedLen = msgLen <= maxMsgLen && (paddedLen - msgLen - 2) >= 0`.

---

## 2. Padding Lengths (defined in `Agent/Protocol.hs`)

### For Confirmation / ConnInfo messages: `e2eEncConnInfoLength` (Protocol.hs:316–320)

```haskell
e2eEncConnInfoLength :: VersionSMPA -> PQSupport -> Int
e2eEncConnInfoLength v = \case
  PQSupportOn | v >= pqdrSMPAgentVersion -> 11106
  _                                      -> 14832
```

| PQ Support | Padded Length |
|------------|--------------|
| Off / old version | **14832** |
| On + pqdr version | **11106** |

Used for: `AgentConnInfo`, `AgentConnInfoReply` (connection handshake / confirmation messages).

### For regular agent messages (HELLO, A_MSG, etc.): `e2eEncAgentMsgLength` (Protocol.hs:322–326)

```haskell
e2eEncAgentMsgLength :: VersionSMPA -> PQSupport -> Int
e2eEncAgentMsgLength v = \case
  PQSupportOn | v >= pqdrSMPAgentVersion -> 13618
  _                                      -> 15840
```

| PQ Support | Padded Length |
|------------|--------------|
| Off / old version | **15840** |
| On + pqdr version | **13618** |

Used for: `HELLO`, `A_MSG`, and all other messages sent via `enqueueMessage`.

### Why the difference?

Confirmation messages (`14832`) are **shorter** than regular messages (`15840`) because the confirmation envelope includes additional fields (e2e encryption parameters, signing keys) that consume space in the outer SMP message frame. The PQ variants are smaller still because the ratchet header itself grows significantly with KEM keys/ciphertexts.

---

## 3. Call Graph — Who Calls What?

### Path A: Confirmation / ConnInfo (padded to 14832 or 11106)

```
enqueueConfirmation / storeConfirmation / mkConfirmation
  │
  ├─ agentMsgBody = smpEncode (AgentConnInfo connInfo)
  │                  -- or AgentConnInfoReply smpQueues connInfo
  │
  └─ agentRatchetEncrypt db cData agentMsgBody e2eEncConnInfoLength pqEnc currentE2EVersion
       │
       ├─ agentRatchetEncryptHeader  ← passes e2eEncConnInfoLength as getPaddedLen
       │    │
       │    ├─ paddedLen = getPaddedLen v pqSupport   -- evaluates to 14832 or 11106
       │    ├─ CR.rcEncryptHeader rc pqEnc_ currentE2EVersion
       │    └─ returns (MsgEncryptKey, paddedLen, pqEnc)
       │
       └─ CR.rcEncryptMsg mek paddedLen msg
            │
            └─ encryptAEAD mk iv paddedLen (rcAD ∥ encHeader) msg
                 └─ pad msg paddedLen   -- [2B len][msg][###...] = paddedLen bytes
```

**Call sites in Agent.hs:**
- `storeConfirmation` (line 3304): `agentRatchetEncrypt db cData agentMsgStr e2eEncConnInfoLength ...`
- `mkConfirmation` (line 3267): `agentRatchetEncrypt db cData agentMsgBody e2eEncConnInfoLength ...`

### Path B: Regular messages / HELLO (padded to 15840 or 13618)

```
enqueueMessage c cData sq msgFlags HELLO
  │
  └─ enqueueMessageB → storeSentMsg_
       │
       ├─ agentMsgStr = encodeAgentMsgStr aMessage internalSndId prevMsgHash
       │
       ├─ agentRatchetEncryptHeader db cData e2eEncAgentMsgLength pqEnc_ currentE2EVersion
       │    └─ paddedLen = e2eEncAgentMsgLength v pqSupport  -- 15840 or 13618
       │
       ├─ CR.rcCheckCanPad paddedLen agentMsgStr   -- pre-flight check
       │
       └─ (encryption deferred to delivery time via PendingMsgPrepData)
            │
            └─ CR.rcEncryptMsg encryptKey paddedLen agentMsgStr  (Agent.hs:1791)
```

**Key difference:** For regular messages, `rcEncryptHeader` and `rcEncryptMsg` are called at **different times**. The header is encrypted at enqueue time (`storeSentMsg_`, line 1716), while the message body is encrypted at delivery time (line 1791), using the `MsgEncryptKey` stored in `PendingMsgPrepData`.

For confirmations, both steps happen together in `agentRatchetEncrypt` (line 3339–3343).

---

## 4. Answers to Specific Questions

### Q1: What padding is used for the plaintext?

The padding format is: `[2-byte big-endian length prefix] [original message] ['#' padding bytes]`

The total padded size equals the `paddedMsgLen` parameter. The padding overhead is 2 bytes for the length prefix, the rest is filled with `'#'` characters. This is applied inside `encryptAEAD` → `pad`.

Concrete values:
- **Confirmation (AgentConnInfo/Reply):** `paddedMsgLen = 14832` (non-PQ) or `11106` (PQ)
- **HELLO / A_MSG / regular messages:** `paddedMsgLen = 15840` (non-PQ) or `13618` (PQ)

### Q2: Is rcEncrypt called directly or via a wrapper?

There is **no** single `rcEncrypt` function. The two primitives are:
- `rcEncryptHeader` — called via the wrapper `agentRatchetEncryptHeader` (Agent.hs:3345)
- `rcEncryptMsg` — called either via `agentRatchetEncrypt` (Agent.hs:3342) or directly (Agent.hs:1791)

The main wrapper is `agentRatchetEncrypt` (Agent.hs:3339), which combines both steps. But for regular messages (Path B), the two steps are split across enqueue and delivery time.

### Q3: Which padded_msg_len is used for AgentConnInfo?

**`e2eEncConnInfoLength`** is used, which returns:
- **14832** bytes (non-PQ or older agent versions)
- **11106** bytes (PQ-enabled with `v >= pqdrSMPAgentVersion`)

This is passed as the `getPaddedLen` parameter to `agentRatchetEncryptHeader` at Agent.hs:3267 and Agent.hs:3304.

---

## 5. Wire Format of Encrypted Message

The final encrypted ratchet message (`EncRatchetMessage`) is assembled in `rcEncryptMsg` and encoded by `encodeEncRatchetMessage`:

```
EncRatchetMessage
  ├─ emHeader  : ByteString   -- encrypted header (from rcEncryptHeader)
  │   └─ EncMessageHeader { ehVersion, ehBody, ehAuthTag, ehIV }
  ├─ emBody    : ByteString   -- AEAD-encrypted padded plaintext
  └─ emAuthTag : AuthTag      -- 16-byte GCM auth tag for body
```

This is then wrapped in `AgentMsgEnvelope` (for regular messages) or placed into the `encConnInfo` field of `AgentConfirmation` (for confirmations).
