# SMP Version Negotiation and Batch Framing Analysis

## 1. ClientHello Processing and Version Negotiation

### Handshake Flow (Transport.hs)

The SMP handshake uses **no** `ClientHello`/`ServerHello` messages in the traditional sense. Instead, it uses a custom two-message (or three-message for services) exchange on top of TLS:

**Step 1: Server sends `SMPServerHandshake`**

```haskell
-- Transport.hs:756
sendHandshake th $ SMPServerHandshake {sessionId, smpVersionRange, authPubKey = Just (CertChainPubKey srvCert sk)}
```

The server sends:
- `smpVersionRange`: the server's supported version range (e.g., `6-17`)
- `sessionId`: the TLS-unique channel binding
- `authPubKey`: the server's X25519 public key signed with the server certificate

**ALPN gating**: If the client connected without ALPN negotiation (`smp/1`), the server downgrades to `legacyServerSMPRelayVRange` (version 6 only). With ALPN, it uses the full `supportedServerSMPRelayVRange` (6-17).

```haskell
-- Transport.hs:755
smpVersionRange = maybe legacyServerSMPRelayVRange (const smpVRange) $ getSessionALPN c
```

**Step 2: Client sends `SMPClientHandshake`**

```haskell
-- Transport.hs:822
let v = maxVersion vr  -- vr = intersection of server and client ranges
    hs = SMPClientHandshake {smpVersion = v, keyHash, authPubKey, proxyServer, clientService}
sendHandshake th hs
```

The client:
1. Receives the server's version range
2. Computes `compatibleVRange smpVersionRange clientVRange` which produces the **intersection** of both ranges
3. Picks `v = maxVersion vr` (the maximum of the intersection) as the agreed version
4. Sends this single version `v` back to the server in `SMPClientHandshake.smpVersion`

**Step 3: Server validates**

```haskell
-- Transport.hs:759
case compatibleVRange' smpVersionRange v of
    Just (Compatible vr) -> do
      ...
      liftIO $ smpTHandleServer th v vr pk k' proxyServer service
    Nothing -> throwE TEVersion
```

The server calls `compatibleVRange'` which checks that `v` is within its own supported range. If yes, the server stores a `VersionRange` capped at that version (from `minVersion` to `v`). If no, it throws `TEVersion`.

### Negotiated Version Storage

The agreed version is stored in `THandleParams`:

```haskell
-- Transport.hs:871 (smpTHandle_)
params' = params {
    thVersion = v,           -- the agreed version (e.g., 6)
    thServerVRange = vr,     -- the version range capped at v
    implySessId = v >= 7,    -- session ID implied in signed part from v7+
    encryptBlock = ...,      -- block encryption from v11+
    serviceAuth = v >= 16    -- service signatures from v16+
}
```

### Fallback Logic

There is **no fallback within a single connection**. Version negotiation is strict:
- If the ranges don't overlap, the connection is rejected with `TEVersion`
- If a client sends version 6 and the server supports 6-17, then `compatibleVRange'` succeeds and the agreed version is 6, with `vr = mkVersionRange 6 6`

For **proxy connections**, there is special downgrade logic (Transport.hs:804-807): if the proxy connects to a relay that doesn't support the `proxyServerHandshakeSMPVersion` (v14), the proxy caps its range at `deletedEventSMPVersion` (v10) to avoid transport encryption issues.

## 2. Batch Mode (v4+)

### Is Batch Framing Mandatory?

**Yes, for all current code paths.** The `batch` field in `THandleParams` is hardcoded to `True` in both the initial `smpTHandle` constructor (Transport.hs:919) and in the client setup (Client.hs:221):

```haskell
-- Transport.hs:906-921
smpTHandle c = THandle {connection = c, params}
  where
    params = THandleParams { ..., batch = True, ... }

-- Client.hs:221
batch = True,
```

The `batch` field is never set to `False` for SMP connections. It's only `False` for older notification protocol versions (Notifications/Transport.hs:177).

A TODO comment (Transport.hs:240) confirms the intent:
```
-- TODO remove code that supports sending commands without batching
```

### Batch Framing Format

When `batch = True`, **every block** uses batch framing, even for a single transmission:

**Sending** (Protocol.hs:2125-2158):
```
[1B tx_count][2B tx1_length][tx1_bytes][2B tx2_length][tx2_bytes]...
```

Where:
- `tx_count`: 1 byte, number of transmissions (1-255), encoded via `lenEncode` (word8)
- For each transmission: `Large` encoding = `[2B length][payload]`

This is the format **inside** the block, before padding. The full on-wire block is:

```
[2B content_length][1B tx_count][2B tx_length][transmission]...[padding '#']
```

The `tPutBlock` function (Transport.hs:717-724) calls `C.pad` which prepends a 2-byte content length and appends `#` padding.

**Receiving** (Protocol.hs:2200-2206):
```haskell
tParse thParams@THandleParams {batch} s
  | batch = eitherList (L.map (\(Large t) -> tParse1 t)) ts
  | otherwise = [tParse1 s]
```

When `batch = True`, the parser first decodes the block as `NonEmpty Large` (1 byte count + series of 2-byte-length-prefixed segments), then parses each segment as a transmission.

### What Happens Without Batch Framing at v6?

If a client sends a transmission **without** batch framing but the server has `batch = True`:

1. `tGetBlock` reads 16384 bytes and calls `C.unPad` to strip the 2-byte length prefix and padding
2. The result is passed to `tParse` which (with `batch = True`) attempts to parse it as `smpP :: Parser (NonEmpty Large)`
3. This first reads 1 byte as `tx_count`, then tries to read `tx_count` items of `Large` (2-byte length + data)
4. **This will fail with `TEBadBlock`** because the first byte of a non-batched transmission would be a correlation ID or session ID, not a valid count, and subsequent parsing would produce garbage lengths

So: a v6 client **must** use batch framing. The server has no fallback path for non-batched data when `batch = True`.

### Single Transmission in Batch

For sending a single command, the client uses `tEncodeBatch1` (Protocol.hs:2168-2170):
```haskell
tEncodeBatch1 serviceAuth t = lenEncode 1 `B.cons` tEncodeForBatch serviceAuth t
```

Which produces: `[0x01][2B length][transmission]` - a batch of exactly 1 item.

## 3. Version-Dependent Delivery Logic in Server.hs

### Message Size Validation

The server uses `clntVersion` (the negotiated version) to determine max message size (Server.hs:1832):

```haskell
sendMessage flags msgBody q qr
  | B.length msgBody > maxMessageLength clntVersion = err LARGE_MSG
```

Where `maxMessageLength` is version-dependent (Protocol.hs:296-300):
```haskell
maxMessageLength v
  | v >= encryptedBlockSMPVersion = 16048   -- v11+: block encryption uses 16 bytes for auth tag
  | v >= sendingProxySMPVersion   = 16064   -- v8+: proxy overhead
  | otherwise                     = 16088   -- v6-v7
```

### Command Processing

`processCommand` (Server.hs:1442) receives `clntVersion` as a parameter and passes it to `sendMessage`. However, **message delivery itself** (the `MSG` response) is **not** version-dependent. The server:
- Encrypts the message using per-queue DH keys (the `encryptMsg` function, Server.hs:2018-2026)
- Sends `MSG encryptedMessage` via `tSend`, which uses `tPut` which uses `batchTransmissions` with the connection's `THandleParams`
- The encoding is version-aware through `encodeTransmission` which uses `thVersion` to determine whether to include session ID, etc.

### Version-Dependent Features in Server

- **v7+ (`authCmdsSMPVersion`)**: `implySessId = True` - session ID is not sent in transmission but implied in signed part
- **v11+ (`encryptedBlockSMPVersion`)**: `encryptBlock` is set - additional encryption layer on transport blocks
- **v14+ (`proxyServerHandshakeSMPVersion`)**: `proxyServer` flag disables block encryption between proxy and relay
- **v16+ (`serviceCertsSMPVersion`)**: `serviceAuth = True` - service signature encoding in all commands/responses

## 4. Block Format for v6 (No Block Encryption)

### Correct Format

For v6 (which is below `encryptedBlockSMPVersion` v11), `encryptBlock = Nothing`, so `tPutBlock` uses `C.pad`:

```haskell
-- Transport.hs:718-724
tPutBlock THandle {connection = c, params = THandleParams {blockSize, encryptBlock}} block = do
  block_ <- case encryptBlock of
    Just TSbChainKeys {sndKey} -> ...  -- v11+ encrypted block
    Nothing -> pure $ C.pad block blockSize  -- v6-v10: just pad
```

`C.pad` (Crypto.hs:1059-1065):
```haskell
pad msg paddedLen
  | len <= maxMsgLen && padLen >= 0 =
      Right $ encodeWord16 (fromIntegral len) <> msg <> B.replicate padLen '#'
  where
    len = B.length msg
    padLen = paddedLen - len - 2
```

So the **full block on the wire** for v6 is:

```
[2B content_length][content][padding '#'...]
```

Total size: exactly `smpBlockSize` = 16384 bytes.

Where `content` (the `block` argument to `tPutBlock`) is the batch-encoded transmission:

```
[1B tx_count][2B tx1_length][tx1][2B tx2_length][tx2]...
```

So the **complete v6 block format** is:

```
[2B content_length][1B tx_count][2B tx_length][transmission][padding '#'...]
 ^^^^^^^^^^^^^^^^^ ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
 C.pad header      content passed to C.pad
```

**Total: 16384 bytes exactly, with `#` padding to fill.**

The first format in the question is correct:
```
[2B content_length][1B tx_count][2B tx_length][transmission][padding '#']
```

NOT the second format (without batch header).

## 5. clientHandshake Exact Bytes

### What `smpClientHandshake` Sends

The client handshake message is encoded via `sendHandshake th hs` where `hs = SMPClientHandshake {...}`.

`sendHandshake` (Transport.hs:899-900):
```haskell
sendHandshake th = ExceptT . tPutBlock th . smpEncode
```

So it:
1. Calls `smpEncode` on the `SMPClientHandshake`
2. Passes the result to `tPutBlock` which pads it to `smpBlockSize` (16384 bytes)

### SMPClientHandshake Encoding (for v6)

```haskell
-- Transport.hs:588-592
smpEncode SMPClientHandshake {smpVersion = v, keyHash, authPubKey, proxyServer, clientService} =
    smpEncode (v, keyHash)
      <> encodeAuthEncryptCmds v authPubKey
      <> ifHasProxy v (smpEncode proxyServer) ""
      <> ifHasService v (smpEncode clientService) ""
```

For v6 specifically:
- `v = VersionSMP 6`
- `smpEncode (v, keyHash)` = `[2B version=6][2B keyHashLength][keyHash bytes]`
  - Version: `Word16` big-endian = `0x00 0x06`
  - KeyHash: `C.KeyHash` encoded as a length-prefixed ByteString
- `encodeAuthEncryptCmds v authPubKey`: since v6 < `authCmdsSMPVersion` (v7), this returns `""` (empty)
- `ifHasProxy v ...`: since v6 < `proxyServerHandshakeSMPVersion` (v14), returns `""` (empty)
- `ifHasService v ...`: since v6 < `serviceCertsSMPVersion` (v16), returns `""` (empty)

So for v6, the handshake payload is simply:

```
[0x00 0x06][keyHash encoding]
```

This payload is then padded to 16384 bytes by `tPutBlock` -> `C.pad`:

```
[2B payload_length][0x00 0x06][2B keyHash_length][keyHash_bytes][padding '#'...]
```

Total on-wire: exactly 16384 bytes.

**Note**: The handshake blocks are sent **without** batch framing. They use `tPutBlock` directly, not `tPut` (which adds batch encoding). The batch framing is only used for protocol transmissions after the handshake completes.

### For v7+ (with authPubKey)

```
[2B payload_length][0x00 0x07][keyHash][X25519 public key (32 bytes)][padding '#'...]
```

### For v14+ (with proxyServer flag)

```
[2B payload_length][version][keyHash][X25519 pubkey][1B proxyServer boolean][padding '#'...]
```
