# nas5g — 3GPP TS 24.501 Service-level-AA container codec

Go encoder/decoder for **clause 9.11.2.10 "Service-level-AA container"** of
3GPP TS 24.501 (5GS NAS), together with the related service-level-AA parameter
information elements:

| Clause | Information element | IEI | Type |
| ------ | ------------------- | --- | ---- |
| 9.11.2.10 | Service-level-AA container | (message dependent) | 6 (TLV-E) |
| 9.11.2.11 | Service-level device ID | `0x10` | 4 |
| 9.11.2.12 | Service-level-AA server address | `0x20` | 4 |
| 9.11.2.13 | Service-level-AA payload | `0x70` | 6 |
| 9.11.2.14 | Service-level-AA response | `0x30` | 4 |
| 9.11.2.15 | Service-level-AA payload type | `0x40` | 4 |
| 9.11.2.17 | Service-level-AA pending indication | `0xA-` | 1 |
| 9.11.2.18 | Service-level-AA service status indication | `0x50` | 4 |

## Structure

The container is a type 6 IE: one IEI octet, a **two-octet** length field, then
the *container contents*. The contents are a concatenation of service-level-AA
parameters, each an embedded IE whose "Type of service-level-AA parameter"
octet is the parameter IEI (figures 9.11.2.10.1–9.11.2.10.6):

- **type 4** parameters: `IEI` + 1-octet length + value
- **type 6** parameter (payload): `IEI` + 2-octet length + value
- **type 1** parameter (pending indication): a single octet, IEI in the high
  nibble, value in the low nibble

## Usage

```go
import "github.com/npn54/awesome/nas5g"

// Build a container.
c := nas5g.ServiceLevelAAContainer{Parameters: []nas5g.Parameter{
    &nas5g.ServiceLevelDeviceID{ID: "uav-001"},
    nas5g.NewIPv4ServerAddress(net.IPv4(10, 0, 0, 5)),
    &nas5g.ServiceLevelAAPayloadType{PayloadType: nas5g.PayloadTypeUUAA},
    &nas5g.ServiceLevelAAPayload{Payload: ussPayload},
    &nas5g.ServiceLevelAAResponse{SLAR: nas5g.SLARSuccessful},
    &nas5g.ServiceLevelAAPendingIndication{SLAPI: true},
}}

// Encode the full IE (IEI + 2-octet length + contents).
// The IEI value depends on the enclosing NAS message.
raw, err := c.EncodeIE(0x72)

// Decode it back.
iei, decoded, n, err := nas5g.DecodeIE(raw)

// Or work with just the contents (octets 4..n).
contents, err := c.EncodeContents()
decoded2, err := nas5g.DecodeContents(contents)
```

## Notes

- `SLAR`/`C2AR` in `ServiceLevelAAResponse` hold the 2-bit field values
  (bit 1 = LSB) with masks `0x03` and `0x0c`. Use the `SLAR*` / `C2AR*`
  constants (raw `1` = successful, `2` = not successful/revoked).
- Server addresses store the raw address octets: 4 (IPv4), 16 (IPv6), 20
  (IPv4v6), or the FQDN octets encoded per clause 19.4.2.1 of 3GPP TS 23.003.
- Parameters with an unknown IEI are decoded to `*UnknownParameter` and
  re-encoded losslessly. The framing (type 1/4/6) is derived from the IEI
  using the 3GPP TS 24.007 rule (bit 8 → type 1, high nibble `0x7` → type 6,
  otherwise type 4), the same classification the Wireshark dissector uses.

## Verification

The bit-level encoding was cross-checked against Wireshark's reference
NAS-5GS dissector (`epan/dissectors/packet-nas_5gs.c`,
`de_nas_5gs_cmn_service_level_aa_cont`): parameter framing, the SLAR/C2AR
masks (`0x03` / `0x0c`) and value meanings, the SLAPI/UAS bit (`0x01`), the
server-address layout, and the payload's 2-octet length all match. See
`TestGoldenVectorWiresharkAligned`.

## Test

```sh
cd nas5g && go test ./...
```

Based on 3GPP TS 24.501 V19.6.2 (Release 19).
