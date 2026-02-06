# HELLO Wire-Format: Byte-for-Byte Reference

Complete byte-level layout of a HELLO message as produced by the **Accepting Party Sender**,
from outermost SMP-SEND payload down to the innermost ratchet plaintext.

All multi-byte integers are **big-endian** (network byte order) via `htons`/`htonl`
from Haskell's `Network.Transport.Internal.encodeWord16`/`encodeWord32`.

---

## Layer 0 — ClientMsgEnvelope (SMP SEND payload)

The SMP SEND command transmits the encoded `ClientMsgEnvelope`.

Source: `Protocol.hs:1083-1089` — `smpEncode (cmHeader, cmNonce, Tail cmEncBody)`

```
Offset  Size     Hex Example     Field
──────  ───────  ────────────    ─────────────────────────────────────
0-1     2 B      00 04           smpClientVersion (Word16 BE)
                                 currentSMPClientVersion = 4

2       1 B      30              '0' = Nothing (no e2ePubDhKey)
                                 For HELLO: always Nothing ('0', ASCII 0x30)
                                 (Confirmation would be '1' + key)

3-26    24 B     NN..NN          cmNonce (CbNonce, 24 random bytes)
                                 Fixed size, no length prefix

27+     var      EE..EE          cmEncBody (crypto_box ciphertext)
                                 Tail-encoded = no length prefix, rest of data
```

**cmEncBody size**: 16000 (padded plaintext) + 16 (Poly1305 MAC) = **16016 bytes**

**Total ClientMsgEnvelope**: 2 + 1 + 24 + 16016 = **16043 bytes**

### crypto_box details (XSalsa20-Poly1305)

Source: `Crypto.hs:1282-1298`

```
cbEncrypt secret nonce msg paddedLen =
  cryptoBox secret nonce <$> pad msg paddedLen

cryptoBox secret nonce plaintext =
  [16B Poly1305 tag] ++ [ciphertext]      -- tag prepended to ciphertext!
```

So cmEncBody byte layout:
```
Offset  Size      Field
──────  ────────  ───────────────────────────
27-42   16 B      Poly1305 authentication tag
43+     16000 B   XSalsa20-encrypted padded plaintext
```

**Total cmEncBody**: 16 + 16000 = **16016 bytes**

---

## Layer 1 — Outer Padding + ClientMessage (cbEncrypt plaintext)

Source: `Crypto.hs:1059-1065` — `pad msg paddedLen`

The `sbEncrypt_` function calls `pad msg e2eEncMessageLength` where
`e2eEncMessageLength = 16000` (Protocol.hs:315).

```
pad msg paddedLen =
  encodeWord16 (fromIntegral len) <> msg <> B.replicate padLen '#'
  where len = B.length msg; padLen = paddedLen - len - 2
```

**Padded plaintext layout** (total = 16000 bytes):
```
Offset     Size            Field
─────────  ──────────────  ─────────────────────────────────────
0-1        2 B             Word16 BE = length of ClientMessage
                           (just the message, NOT including padding)

2-(1+L)    L bytes         ClientMessage (encoded)

(2+L)-     (15998-L) B     Padding: 0x23 ('#') repeated
15999
```

Where `L` = byte length of the encoded ClientMessage.
`paddedLen = 16000`, `padLen = 16000 - L - 2`.

---

## Layer 2 — ClientMessage

Source: `Protocol.hs:1091-1110`

```haskell
data ClientMessage = ClientMessage PrivHeader ByteString
smpEncode (ClientMessage h msg) = smpEncode h <> msg
```

For HELLO: `ClientMessage PHEmpty agentEnvelopeBytes`
(Client.hs:1799-1803 — `sendAgentMessage`)

```
Offset  Size    Hex    Field
──────  ──────  ────   ──────────────────────────────
0       1 B     5F     '_' = PHEmpty (PrivHeader)
                       (ASCII 0x5F)
                       (Confirmation uses 'K' + pubAuthKey)

1+      var            AgentMsgEnvelope (raw bytes, Tail)
```

---

## Layer 3 — AgentMsgEnvelope

Source: `Agent/Protocol.hs:794-801`

```haskell
AgentMsgEnvelope {agentVersion, encAgentMessage} ->
  smpEncode (agentVersion, 'M', Tail encAgentMessage)
```

```
Offset  Size    Hex Example    Field
──────  ──────  ────────────   ──────────────────────────────
0-1     2 B     00 07          agentVersion (Word16 BE)
                               currentSMPAgentVersion = 7

2       1 B     4D             'M' (AgentMsgEnvelope tag)

3+      var                    encAgentMessage (Tail, no length prefix)
                               = output of rcEncryptMsg (EncRatchetMessage)
```

---

## Layer 4 — EncRatchetMessage

Source: `Ratchet.hs:773-781`

```haskell
encodeEncRatchetMessage v EncRatchetMessage {emHeader, emBody, emAuthTag} =
  encodeLarge v emHeader <> smpEncode (emAuthTag, Tail emBody)
```

Where `encodeLarge v s`:
- **v < 3** (pre-PQ): `smpEncode s` = 1-byte length prefix + data (ByteString encoding)
- **v >= 3** (PQ/current): `smpEncode (Large s)` = Word16 BE length prefix + data

Since `currentE2EEncryptVersion = 3` (Ratchet.hs:151), the current format uses **2-byte length**:

```
Offset  Size      Field
──────  ────────  ───────────────────────────────────────────
0-1     2 B       Word16 BE = byte length of emHeader
                  (for v>=3, 2-byte Large prefix)

2-(1+H) H bytes   emHeader = smpEncode EncMessageHeader
                  (encrypted ratchet header, see Layer 4a)

(2+H)-  16 B      emAuthTag (AES-256-GCM auth tag, 128-bit)
(17+H)            for message body encryption

(18+H)+ var       emBody (AES-256-GCM ciphertext of padded AgentMessage)
                  Tail = no length prefix, consumes remaining bytes
```

### Pre-PQ format (v < 3) — for reference only
```
Offset  Size      Field
──────  ────────  ───────────────────────────────────────────
0       1 B       Byte = length of emHeader (max 255)
1-(H)   H bytes   emHeader
(1+H)-  16 B      emAuthTag
(17+H)+ var       emBody (Tail)
```

---

## Layer 4a — EncMessageHeader (emHeader content)

Source: `Ratchet.hs:742-762`

`emHeader = smpEncode EncMessageHeader {ehVersion, ehIV, ehAuthTag, ehBody}`

```haskell
smpEncode EncMessageHeader {ehVersion, ehIV, ehAuthTag, ehBody} =
  smpEncode (ehVersion, ehIV, ehAuthTag) <> encodeLarge ehVersion ehBody
```

```
Offset  Size     Field
──────  ───────  ────────────────────────────────────────────
0-1     2 B      ehVersion (VersionE2E, Word16 BE)
                 current ratchet version (2 or 3)

2-17    16 B     ehIV (AES IV, ivSize @AES256 = blockSize = 16 B)
                 IV for header encryption (AES-256-GCM)

18-33   16 B     ehAuthTag (AuthTag, 16 bytes)
                 AES-256-GCM auth tag for header encryption

34-35   2 B      Word16 BE = length of ehBody (for v>=3, Large)
                 (for v<3: 1 byte length instead)

36+     var      ehBody (AES-256-GCM ciphertext of padded MsgHeader)
                 Padded to paddedHeaderLen:
                   v<3 or PQSupportOff: 88 bytes
                   v>=3 + PQSupportOn:  2310 bytes
```

**Typical ehBody size** (non-PQ): 88 bytes encrypted → 88 bytes ciphertext
**Typical emHeader total** (v>=3, non-PQ): 2 + 16 + 16 + 2 + 88 = **124 bytes**

**Typical ehBody size** (PQ): 2310 bytes encrypted → 2310 bytes ciphertext
**Typical emHeader total** (v>=3, PQ): 2 + 16 + 16 + 2 + 2310 = **2346 bytes**

### MsgHeader plaintext (inside ehBody, after AES-GCM decrypt + unPad)

Source: `Ratchet.hs:703-730`

**Version < 3 (non-PQ)**:
```
0-1     2 B      msgMaxVersion (VersionE2E, Word16 BE)
2-57    56 B     msgDHRs (X448 public key, raw bytes)
58-61   4 B      msgPN (Word32 BE, previous chain msg number)
62-65   4 B      msgNs (Word32 BE, current chain msg number)
```
Total: 66 bytes (padded to 88 with pad function)

**Version >= 3 (PQ capable)**:
```
0-1     2 B      msgMaxVersion (VersionE2E, Word16 BE)
2-57    56 B     msgDHRs (X448 public key, raw bytes)
58+     var      msgKEM (Maybe ARKEMParams, optional)
var     4 B      msgPN (Word32 BE)
var     4 B      msgNs (Word32 BE)
```

---

## Layer 5 — Ratchet Body Plaintext (inner padding)

Source: `Ratchet.hs:970-975` — `rcEncryptMsg`
The padded message length comes from `Agent/Protocol.hs:322-326`:

```haskell
e2eEncAgentMsgLength :: VersionSMPA -> PQSupport -> Int
e2eEncAgentMsgLength v = \case
  PQSupportOn | v >= pqdrSMPAgentVersion -> 13618
  _ -> 15840
```

**Non-PQ: paddedMsgLen = 15840**
**PQ:     paddedMsgLen = 13618**

The plaintext is padded with `Crypto.hs:pad`:

```
Padded plaintext layout (total = 15840 bytes for non-PQ):
──────────────────────────────────────────────────────
Offset        Size              Field
──────────    ───────────────   ────────────────────────
0-1           2 B               Word16 BE = length of AgentMessage
                                (just AgentMessage bytes, NOT padding)

2-(1+M)       M bytes           AgentMessage (encoded, see Layer 5a)

(2+M)-15839   (15838-M) B       Padding: 0x23 ('#') repeated
```

After AES-256-GCM encryption, the ciphertext is the same size (15840 bytes).
This becomes `emBody` in the EncRatchetMessage.

---

## Layer 5a — AgentMessage (ratchet plaintext content for HELLO)

Source: `Agent/Protocol.hs:836-841, Agent.hs:1727-1731`

```haskell
encodeAgentMsgStr aMessage internalSndId prevMsgHash =
  let privHeader = APrivHeader (unSndId internalSndId) prevMsgHash
      agentMsg = AgentMessage privHeader aMessage
   in smpEncode agentMsg

-- AgentMessage encoding:
smpEncode (AgentMessage hdr aMsg) = smpEncode ('M', hdr, aMsg)
```

For HELLO, `aMessage = HELLO` which encodes as `smpEncode HELLO_` = `"H"`.

```
Offset  Size     Hex    Field
──────  ───────  ────   ──────────────────────────────────────────
0       1 B      4D     'M' = AgentMessage tag

1-8     8 B             sndMsgId (Int64 BE, = AgentMsgId)
                        APrivHeader.sndMsgId (internal sender msg ID)

9       1 B             length of prevMsgHash (ByteString length prefix)
                        First message: 0x00 (empty hash)

10-(9+P) P B            prevMsgHash bytes (SHA256, typically 32B)
                        First HELLO: empty (0 bytes)

(10+P)  1 B      48     'H' = HELLO_ (AMsgType tag)
                        AMessage = HELLO → smpEncode HELLO_ = "H"
```

**For the very first HELLO** (sndMsgId=1, prevMsgHash=""):
```
Offset  Size  Hex               Field
──────  ────  ────────────────  ────────────────────────
0       1 B   4D                'M' (AgentMessage tag)
1-8     8 B   00 00 00 00       sndMsgId = 1 (Int64 BE)
              00 00 00 01
9       1 B   00                prevMsgHash length = 0 (empty)
10      1 B   48                'H' (HELLO)
```

**Total AgentMessage for first HELLO**: 11 bytes

---

## Complete Byte-Map: End-to-End (first HELLO, non-PQ, v>=3)

### Outer SMP SEND payload (ClientMsgEnvelope)

```
Offset    Size      Content                Description
────────  ────────  ─────────────────────  ─────────────────────────────────
0-1       2 B       00 04                  smpClientVersion = 4 (Word16 BE)
2         1 B       30                     '0' = Nothing (no e2ePubDhKey)
3-26      24 B      [random]               cmNonce (CbNonce)
27-42     16 B      [Poly1305 tag]         crypto_box MAC
43-16042  16000 B   [XSalsa20 ciphertext]  crypto_box encrypted body
────────  ────────  ─────────────────────  ─────────────────────────────────
Total:    16043 B
```

### Outer cbDecrypt plaintext (pad + ClientMessage)

```
Offset        Size       Content            Description
────────────  ─────────  ─────────────────  ──────────────────────────
0-1           2 B        XX XX              Word16 BE = ClientMessage length (L)
2-(1+L)       L B        [ClientMessage]    see below
(2+L)-15999   var        23 23 23 ...       '#' padding to 16000
────────────  ─────────  ─────────────────  ──────────────────────────
Total:        16000 B
```

### ClientMessage

```
Offset  Size   Content           Description
──────  ─────  ────────────────  ──────────────────────────
0       1 B    5F                '_' = PHEmpty
1+      var    [AgentMsgEnv]     AgentMsgEnvelope bytes
```

### AgentMsgEnvelope

```
Offset  Size   Content           Description
──────  ─────  ────────────────  ──────────────────────────
0-1     2 B    00 07             agentVersion = 7 (Word16 BE)
2       1 B    4D                'M' = AgentMsgEnvelope tag
3+      var    [EncRatchetMsg]   output of rcEncryptMsg (Tail)
```

### EncRatchetMessage (v>=3 format)

With typical non-PQ emHeader of ~124 bytes:

```
Offset      Size       Content              Description
──────────  ─────────  ───────────────────  ────────────────────────────
0-1         2 B        00 7C               emHeader length (124, Word16 BE)
2-125       124 B      [EncMessageHeader]   encrypted ratchet header
126-141     16 B       [AuthTag]            AES-GCM tag for body encryption
142+        15840 B    [AES-GCM ctext]      encrypted padded AgentMessage
──────────  ─────────  ───────────────────  ────────────────────────────
Total:      ~15982 B
```

### EncMessageHeader (emHeader decoded, 124 bytes)

```
Offset  Size    Content              Description
──────  ──────  ───────────────────  ────────────────────────────
0-1     2 B     00 03               ehVersion = 3 (VersionE2E, Word16 BE)
2-17    16 B    [random IV]          ehIV (AES-256-GCM IV, 16 B)
18-33   16 B    [AuthTag]            ehAuthTag (header encryption tag)
34-35   2 B     00 58               ehBody length (88, Word16 BE, Large)
36-123  88 B    [AES-GCM ctext]      ehBody (encrypted padded MsgHeader)
```

### MsgHeader (ehBody decrypted + unpadded, 66 bytes raw for non-PQ v<3, v>=3 adds KEM field)

For v>=3 (even without PQ keys):
```
Offset  Size    Content              Description
──────  ──────  ───────────────────  ─────────────────────────────
0-1     2 B     00 03               msgMaxVersion (VersionE2E, Word16 BE)
2-57    56 B    [X448 pubkey]        msgDHRs (ratchet DH public key)
58      1 B     30                   '0' = Nothing (no KEM params)
59-62   4 B     XX XX XX XX          msgPN (Word32 BE, prev chain counter)
63-66   4 B     XX XX XX XX          msgNs (Word32 BE, current counter)
```
Total: 67 bytes (padded to 88 by pad function)

### Inner ratchet plaintext (emBody decrypted)

```
Offset        Size         Content            Description
────────────  ───────────  ─────────────────  ────────────────────────
0-1           2 B          XX XX              Word16 BE = AgentMessage length (M)
2-(1+M)       M B          [AgentMessage]     see below
(2+M)-15839   var          23 23 23 ...       '#' padding to 15840
────────────  ───────────  ─────────────────  ────────────────────────
Total:        15840 B
```

### AgentMessage (for HELLO, first message)

```
Offset  Size   Hex                 Description
──────  ─────  ──────────────────  ──────────────────────────
0       1 B    4D                  'M' = AgentMessage variant tag
1-8     8 B    00 00 00 00         sndMsgId = 1 (Int64 BE)
               00 00 00 01
9       1 B    00                  prevMsgHash length = 0 (empty)
10      1 B    48                  'H' = HELLO (AMsgType)
──────  ─────  ──────────────────  ──────────────────────────
Total:  11 B
```

---

## Summary of Answers to Specific Questions

### 1. smpClientVersion — which value exactly?

`currentSMPClientVersion = 4` (`VersionSMPC 4`), encoded as Word16 BE → `0x00 0x04`.
Source: `Protocol.hs:289-290`

### 2. Nothing e2ePubKey encoding

Encoded as ASCII `'0'` (0x30), single byte. (`Encoding.hs:115`)
The HELLO uses `sendAgentMessage` which passes `Nothing` for e2ePubKey.
(`Client.hs:1802`: `agentCbEncrypt sq Nothing`)

### 3. Outer pad — what is `len`?

`len` = byte length of the **ClientMessage only** (not including padding or the 2-byte prefix itself).
`paddedLen = e2eEncMessageLength = 16000`.
Formula: `padLen = 16000 - len - 2`. Source: `Crypto.hs:1059-1065`

### 4. Inner ratchet pad — what is `len`?

Same `pad` function. `len` = byte length of the **AgentMessage only**.
`paddedLen = e2eEncAgentMsgLength = 15840` (non-PQ) or `13618` (PQ).
Source: `Agent/Protocol.hs:322-326`

### 5. EncRatchetMessage format

`encodeLarge v emHeader <> smpEncode (emAuthTag, Tail emBody)`

Order is: **emHeader (length-prefixed) → emAuthTag (16B) → emBody (tail)**

- For v>=3: emHeader has 2-byte Word16 BE length prefix (Large)
- For v<3: emHeader has 1-byte length prefix (ByteString)
- emAuthTag: 16 bytes, no length prefix (fixed size)
- emBody: no length prefix (Tail, consumes remaining)

There is **no version byte** in the EncRatchetMessage itself.
The version lives in `EncMessageHeader.ehVersion` (inside emHeader).

### 6. emHeader content

emHeader = `smpEncode EncMessageHeader` = ehVersion(2B) + ehIV(16B) + ehAuthTag(16B) + encodeLarge(ehBody).
So it is length-prefixed at the EncRatchetMessage level, and internally structured.

---

## Size Budget (non-PQ, first HELLO)

```
Layer                                        Overhead    Payload
──────────────────────────────────────────   ────────    ───────
SMP SEND ClientMsgEnvelope                   27 B        16016 B cmEncBody
  crypto_box (XSalsa20-Poly1305)             16 B MAC    16000 B plaintext
    Outer pad                                2 B prefix  ~varies + '#' padding
      ClientMessage                          1 B ('_')   AgentMsgEnvelope bytes
        AgentMsgEnvelope                     3 B          EncRatchetMessage bytes
          EncRatchetMessage                  2+16 B       emHeader + emBody
            emHeader (EncMessageHeader)      ~124 B       (encrypted MsgHeader)
            emBody (AES-GCM)                 15840 B      (encrypted padded AgentMessage)
              Inner pad                      2 B prefix   11 B AgentMessage + '#' padding
                AgentMessage for HELLO       11 B         'M' + privHdr + 'H'
```
