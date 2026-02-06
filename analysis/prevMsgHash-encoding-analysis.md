# prevMsgHash Encoding Analysis

## Question
How is `prevMsgHash` serialized in `encodeAgentMsgStr`?
- Word16-prefixed ByteString (→ `00 00` for empty = 2 bytes)?
- Word8-prefixed ByteString (→ `00` for empty = 1 byte)?

## Answer: Word8-prefixed (1 byte for empty)

`prevMsgHash` is encoded as a standard `ByteString` via the `Encoding` typeclass,
which uses a **single-byte (Word8) length prefix**.

## Evidence

### 1. Entry Point: `encodeAgentMsgStr`
**File**: `src/Simplex/Messaging/Agent.hs:1727-1731`
```haskell
encodeAgentMsgStr :: AMessage -> InternalSndId -> PrevSndMsgHash -> ByteString
encodeAgentMsgStr aMessage internalSndId prevMsgHash = do
  let privHeader = APrivHeader (unSndId internalSndId) prevMsgHash
      agentMsg = AgentMessage privHeader aMessage
   in smpEncode agentMsg
```

### 2. AgentMessage Encoding
**File**: `src/Simplex/Messaging/Agent/Protocol.hs:836-841`
```haskell
instance Encoding AgentMessage where
  smpEncode = \case
    AgentMessage hdr aMsg -> smpEncode ('M', hdr, aMsg)
    ...
```

### 3. APrivHeader Encoding
**File**: `src/Simplex/Messaging/Agent/Protocol.hs:914-917`
```haskell
instance Encoding APrivHeader where
  smpEncode APrivHeader {sndMsgId, prevMsgHash} =
    smpEncode (sndMsgId, prevMsgHash)
```

### 4. Tuple Encoding (Concatenation, No Separators)
**File**: `src/Simplex/Messaging/Encoding.hs:172-176`
```haskell
instance (Encoding a, Encoding b) => Encoding (a, b) where
  smpEncode (a, b) = smpEncode a <> smpEncode b
```

### 5. ByteString Encoding (THE KEY)
**File**: `src/Simplex/Messaging/Encoding.hs:99-104`
```haskell
-- ByteStrings are assumed no longer than 255 bytes
instance Encoding ByteString where
  smpEncode s = B.cons (lenEncode $ B.length s) s

lenEncode :: Int -> Char
lenEncode = w2c . fromIntegral   -- single byte (Word8)
```

`B.cons` prepends exactly **one byte** as a length prefix.

### 6. Protocol Specification Confirms
**File**: `protocol/agent-protocol.md`
```abnf
prevMsgHash   = shortString
shortString   = length *OCTET
length        = 1*1 OCTET          ; 1 byte!
```

## Wire Format

### Empty prevMsgHash (initial message):
```
'M' (1B) | sndMsgId (8B, Int64 big-endian) | 0x00 (1B length) | (no data)
Total agent header: 10 bytes
```

### 32-byte prevMsgHash (subsequent messages):
```
'M' (1B) | sndMsgId (8B, Int64 big-endian) | 0x20 (1B length) | hash (32B)
Total agent header: 42 bytes
```

## Note on Word16 (Large) Variant

The codebase does have a `Large` newtype wrapper in `Encoding.hs` that uses
Word16 length prefixes:
```haskell
newtype Large a = Large {unLarge :: a}

instance Encoding (Large ByteString) where
  smpEncode (Large s) = smpEncode @Word16 (fromIntegral $ B.length s) <> s
```

However, `prevMsgHash` is **NOT** wrapped in `Large` — it uses the plain
`ByteString` encoding with Word8 prefix.

## Implication for Bug A

If Bug A is predicated on the assumption that an empty `prevMsgHash` occupies
2 bytes on the wire (Word16 prefix `00 00`), that assumption is **incorrect**.

An empty `prevMsgHash` produces exactly **1 byte** (`0x00`) on the wire.
The first message in a conversation will have `prevMsgHash = ""`, contributing
1 byte (the `0x00` length prefix with no data following).
