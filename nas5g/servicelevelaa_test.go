package nas5g

import (
	"bytes"
	"errors"
	"net"
	"reflect"
	"testing"
)

// containerIEI is an arbitrary IEI used for the full-IE round-trip tests. The
// real value depends on the enclosing NAS message.
const containerIEI = 0x72

func TestParameterRoundTripContents(t *testing.T) {
	tests := []struct {
		name  string
		param Parameter
		// wantParam are the exact octets of the parameter within the
		// container contents (type + length + value).
		wantParam []byte
	}{
		{
			name:      "device ID",
			param:     &ServiceLevelDeviceID{ID: "drone-42"},
			wantParam: append([]byte{0x10, 0x08}, []byte("drone-42")...),
		},
		{
			name:      "server address IPv4",
			param:     NewIPv4ServerAddress(net.IPv4(192, 168, 0, 1)),
			wantParam: []byte{0x20, 0x05, ServerAddressTypeIPv4, 192, 168, 0, 1},
		},
		{
			name:      "server address IPv6",
			param:     NewIPv6ServerAddress(net.ParseIP("2001:db8::1")),
			wantParam: append([]byte{0x20, 0x11, ServerAddressTypeIPv6}, net.ParseIP("2001:db8::1").To16()...),
		},
		{
			name:      "server address FQDN",
			param:     NewFQDNServerAddress([]byte{0x03, 'u', 's', 's', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e'}),
			wantParam: []byte{0x20, 0x0D, ServerAddressTypeFQDN, 0x03, 'u', 's', 's', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e'},
		},
		{
			name:      "response success",
			param:     &ServiceLevelAAResponse{SLAR: SLARSuccessful, C2AR: C2ARSuccessful},
			wantParam: []byte{0x30, 0x01, (SLARSuccessful & 0x03) | ((C2ARSuccessful & 0x03) << 2)},
		},
		{
			name:      "response not successful",
			param:     &ServiceLevelAAResponse{SLAR: SLARNotSuccessful, C2AR: C2ARNoInformation},
			wantParam: []byte{0x30, 0x01, 0x02}, // SLAR=2 in bits 1-2
		},
		{
			name:      "payload type UUAA",
			param:     &ServiceLevelAAPayloadType{PayloadType: PayloadTypeUUAA},
			wantParam: []byte{0x40, 0x01, PayloadTypeUUAA},
		},
		{
			name:      "payload",
			param:     &ServiceLevelAAPayload{Payload: []byte{0xDE, 0xAD, 0xBE, 0xEF}},
			wantParam: []byte{0x70, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF},
		},
		{
			name:      "pending indication set",
			param:     &ServiceLevelAAPendingIndication{SLAPI: true},
			wantParam: []byte{0xA1},
		},
		{
			name:      "pending indication clear",
			param:     &ServiceLevelAAPendingIndication{SLAPI: false},
			wantParam: []byte{0xA0},
		},
		{
			name:      "service status enabled",
			param:     &ServiceLevelAAServiceStatusIndication{UASEnabled: true},
			wantParam: []byte{0x50, 0x01, 0x01},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			container := ServiceLevelAAContainer{Parameters: []Parameter{tt.param}}
			got, err := container.EncodeContents()
			if err != nil {
				t.Fatalf("EncodeContents: %v", err)
			}
			if !bytes.Equal(got, tt.wantParam) {
				t.Fatalf("encoded contents = % x, want % x", got, tt.wantParam)
			}

			decoded, err := DecodeContents(got)
			if err != nil {
				t.Fatalf("DecodeContents: %v", err)
			}
			if len(decoded.Parameters) != 1 {
				t.Fatalf("decoded %d parameters, want 1", len(decoded.Parameters))
			}
			if !reflect.DeepEqual(decoded.Parameters[0], tt.param) {
				t.Fatalf("decoded parameter = %#v, want %#v", decoded.Parameters[0], tt.param)
			}
		})
	}
}

func TestContainerFullIERoundTrip(t *testing.T) {
	container := ServiceLevelAAContainer{Parameters: []Parameter{
		&ServiceLevelDeviceID{ID: "uav-001"},
		NewIPv4ServerAddress(net.IPv4(10, 0, 0, 5)),
		&ServiceLevelAAPayloadType{PayloadType: PayloadTypeUUAA},
		&ServiceLevelAAPayload{Payload: []byte("hello-uss")},
		&ServiceLevelAAResponse{SLAR: SLARSuccessful, C2AR: C2ARNoInformation},
		&ServiceLevelAAPendingIndication{SLAPI: true},
		&ServiceLevelAAServiceStatusIndication{UASEnabled: true},
	}}

	encoded, err := container.EncodeIE(containerIEI)
	if err != nil {
		t.Fatalf("EncodeIE: %v", err)
	}

	// Verify the IEI and the two octet length field.
	if encoded[0] != containerIEI {
		t.Fatalf("IEI = 0x%02x, want 0x%02x", encoded[0], containerIEI)
	}
	gotLen := int(encoded[1])<<8 | int(encoded[2])
	if gotLen != len(encoded)-3 {
		t.Fatalf("length field = %d, want %d", gotLen, len(encoded)-3)
	}

	iei, decoded, n, err := DecodeIE(encoded)
	if err != nil {
		t.Fatalf("DecodeIE: %v", err)
	}
	if iei != containerIEI {
		t.Fatalf("decoded IEI = 0x%02x, want 0x%02x", iei, containerIEI)
	}
	if n != len(encoded) {
		t.Fatalf("consumed %d octets, want %d", n, len(encoded))
	}
	if !reflect.DeepEqual(decoded, container) {
		t.Fatalf("decoded container = %#v, want %#v", decoded, container)
	}

	// Re-encoding the decoded container must reproduce the same octets.
	reencoded, err := decoded.EncodeIE(containerIEI)
	if err != nil {
		t.Fatalf("re-EncodeIE: %v", err)
	}
	if !bytes.Equal(reencoded, encoded) {
		t.Fatalf("re-encoded = % x, want % x", reencoded, encoded)
	}
}

func TestDecodeIEConsumesOnlyItsOwnOctets(t *testing.T) {
	container := ServiceLevelAAContainer{Parameters: []Parameter{
		&ServiceLevelAAPendingIndication{SLAPI: true},
	}}
	encoded, err := container.EncodeIE(containerIEI)
	if err != nil {
		t.Fatalf("EncodeIE: %v", err)
	}
	// Append trailing bytes belonging to a following IE.
	trailer := []byte{0x01, 0x02, 0x03}
	stream := append(append([]byte{}, encoded...), trailer...)

	_, _, n, err := DecodeIE(stream)
	if err != nil {
		t.Fatalf("DecodeIE: %v", err)
	}
	if n != len(encoded) {
		t.Fatalf("consumed %d octets, want %d", n, len(encoded))
	}
}

func TestResponseBitPacking(t *testing.T) {
	// octet 3: bits 3-4 (mask 0x0c) = C2AR, bits 1-2 (mask 0x03) = SLAR,
	// matching the Wireshark NAS-5GS dissector.
	p := &ServiceLevelAAResponse{SLAR: SLARNotSuccessful, C2AR: C2ARSuccessful}
	container := ServiceLevelAAContainer{Parameters: []Parameter{p}}
	got, err := container.EncodeContents()
	if err != nil {
		t.Fatalf("EncodeContents: %v", err)
	}
	// SLAR=2=0b10 (bits 1-2), C2AR=1=0b01 (bits 3-4) => 0b0110 = 0x06.
	const wantOctet3 = byte(0x06)
	if got[2] != wantOctet3 {
		t.Fatalf("octet 3 = 0x%02x, want 0x%02x", got[2], wantOctet3)
	}
	if got[2]&0x03 != SLARNotSuccessful {
		t.Fatalf("SLAR bits = 0x%02x, want 0x%02x", got[2]&0x03, SLARNotSuccessful)
	}
	if (got[2]>>2)&0x03 != C2ARSuccessful {
		t.Fatalf("C2AR bits = 0x%02x, want 0x%02x", (got[2]>>2)&0x03, C2ARSuccessful)
	}
}

func TestDecodeErrors(t *testing.T) {
	t.Run("truncated type4 length", func(t *testing.T) {
		// IEI present but the length octet claims more than is available.
		_, err := DecodeContents([]byte{IEIServiceLevelDeviceID, 0x05, 'a'})
		if !errors.Is(err, ErrTruncated) {
			t.Fatalf("err = %v, want ErrTruncated", err)
		}
	})
	t.Run("truncated type6 header", func(t *testing.T) {
		_, err := DecodeContents([]byte{IEIServiceLevelAAPayload, 0x00})
		if !errors.Is(err, ErrTruncated) {
			t.Fatalf("err = %v, want ErrTruncated", err)
		}
	})
	t.Run("truncated IE header", func(t *testing.T) {
		_, _, _, err := DecodeIE([]byte{containerIEI, 0x00})
		if !errors.Is(err, ErrTruncated) {
			t.Fatalf("err = %v, want ErrTruncated", err)
		}
	})
	t.Run("IE length exceeds buffer", func(t *testing.T) {
		_, _, _, err := DecodeIE([]byte{containerIEI, 0x00, 0x10, 0x01})
		if !errors.Is(err, ErrTruncated) {
			t.Fatalf("err = %v, want ErrTruncated", err)
		}
	})
}

func TestEmptyContainer(t *testing.T) {
	container := ServiceLevelAAContainer{}
	encoded, err := container.EncodeIE(containerIEI)
	if err != nil {
		t.Fatalf("EncodeIE: %v", err)
	}
	want := []byte{containerIEI, 0x00, 0x00}
	if !bytes.Equal(encoded, want) {
		t.Fatalf("encoded = % x, want % x", encoded, want)
	}
	_, decoded, _, err := DecodeIE(encoded)
	if err != nil {
		t.Fatalf("DecodeIE: %v", err)
	}
	if len(decoded.Parameters) != 0 {
		t.Fatalf("decoded %d parameters, want 0", len(decoded.Parameters))
	}
}

func TestServerAddressIPv4v6(t *testing.T) {
	v4 := net.IPv4(203, 0, 113, 7).To4()
	v6 := net.ParseIP("2001:db8::abcd").To16()
	addr := append(append([]byte{}, v4...), v6...)
	p := &ServiceLevelAAServerAddress{AddressType: ServerAddressTypeIPv4v6, Address: addr}

	container := ServiceLevelAAContainer{Parameters: []Parameter{p}}
	encoded, err := container.EncodeContents()
	if err != nil {
		t.Fatalf("EncodeContents: %v", err)
	}
	// type + length + addrtype + 4 (v4) + 16 (v6) = 2 + 1 + 20 = 23 octets.
	if len(encoded) != 23 {
		t.Fatalf("encoded length = %d, want 23", len(encoded))
	}
	decoded, err := DecodeContents(encoded)
	if err != nil {
		t.Fatalf("DecodeContents: %v", err)
	}
	if !reflect.DeepEqual(decoded.Parameters[0], p) {
		t.Fatalf("decoded = %#v, want %#v", decoded.Parameters[0], p)
	}
}

// TestUnknownParameterRoundTrip verifies that parameters with an IEI not
// defined in table 9.11.2.10.1 are preserved (decoded to *UnknownParameter and
// re-encoded losslessly), matching the general type 1/4/6 framing rule used by
// the Wireshark dissector.
func TestUnknownParameterRoundTrip(t *testing.T) {
	tests := []struct {
		name     string
		contents []byte
		wantTyp  uint8
		wantVal  []byte
	}{
		{"unknown type 4", []byte{0x60, 0x03, 0xAA, 0xBB, 0xCC}, 0x60, []byte{0xAA, 0xBB, 0xCC}},
		{"unknown type 6", []byte{0x7A, 0x00, 0x02, 0x01, 0x02}, 0x7A, []byte{0x01, 0x02}},
		{"unknown type 1", []byte{0x85}, 0x85, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decoded, err := DecodeContents(tt.contents)
			if err != nil {
				t.Fatalf("DecodeContents: %v", err)
			}
			if len(decoded.Parameters) != 1 {
				t.Fatalf("decoded %d parameters, want 1", len(decoded.Parameters))
			}
			up, ok := decoded.Parameters[0].(*UnknownParameter)
			if !ok {
				t.Fatalf("parameter type = %T, want *UnknownParameter", decoded.Parameters[0])
			}
			if up.Typ != tt.wantTyp || !bytes.Equal(up.Value, tt.wantVal) {
				t.Fatalf("got {Typ:0x%02x Value:% x}, want {Typ:0x%02x Value:% x}", up.Typ, up.Value, tt.wantTyp, tt.wantVal)
			}
			reencoded, err := decoded.EncodeContents()
			if err != nil {
				t.Fatalf("EncodeContents: %v", err)
			}
			if !bytes.Equal(reencoded, tt.contents) {
				t.Fatalf("re-encoded = % x, want % x", reencoded, tt.contents)
			}
		})
	}
}

// TestGoldenVectorWiresharkAligned encodes a container and checks the exact
// octet stream against the field layout of Wireshark's NAS-5GS dissector
// (epan/dissectors/packet-nas_5gs.c, de_nas_5gs_cmn_service_level_aa_cont):
// type 4 params carry a 1-octet length, the payload (0x70) carries a 2-octet
// length, the pending indication (0xA-) is a single octet with SLAPI in bit 1,
// SLAR occupies mask 0x03 and C2AR mask 0x0c of the response octet.
func TestGoldenVectorWiresharkAligned(t *testing.T) {
	container := ServiceLevelAAContainer{Parameters: []Parameter{
		&ServiceLevelDeviceID{ID: "ID"},                                        // 10 02 49 44
		NewIPv4ServerAddress(net.IPv4(1, 2, 3, 4)),                             // 20 05 01 01 02 03 04
		&ServiceLevelAAResponse{SLAR: SLARSuccessful, C2AR: C2ARNotSuccessful}, // 30 01 09
		&ServiceLevelAAPayloadType{PayloadType: PayloadTypeUUAA},               // 40 01 01
		&ServiceLevelAAPayload{Payload: []byte{0xAB, 0xCD}},                    // 70 00 02 AB CD
		&ServiceLevelAAPendingIndication{SLAPI: true},                          // A1
		&ServiceLevelAAServiceStatusIndication{UASEnabled: true},               // 50 01 01
	}}

	want := []byte{
		0x10, 0x02, 'I', 'D',
		0x20, 0x05, ServerAddressTypeIPv4, 1, 2, 3, 4,
		0x30, 0x01, 0x09, // SLAR=1 (0b01) | C2AR=2 (0b10)<<2 = 0x09
		0x40, 0x01, PayloadTypeUUAA,
		0x70, 0x00, 0x02, 0xAB, 0xCD,
		0xA1,
		0x50, 0x01, 0x01,
	}

	got, err := container.EncodeContents()
	if err != nil {
		t.Fatalf("EncodeContents: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("golden mismatch:\n got  % x\n want % x", got, want)
	}

	// And it decodes back to the same structure.
	decoded, err := DecodeContents(got)
	if err != nil {
		t.Fatalf("DecodeContents: %v", err)
	}
	if !reflect.DeepEqual(decoded, container) {
		t.Fatalf("decoded = %#v, want %#v", decoded, container)
	}
}

func TestDeviceIDTooLong(t *testing.T) {
	long := make([]byte, 256)
	container := ServiceLevelAAContainer{Parameters: []Parameter{
		&ServiceLevelDeviceID{ID: string(long)},
	}}
	if _, err := container.EncodeContents(); !errors.Is(err, ErrTooLong) {
		t.Fatalf("err = %v, want ErrTooLong", err)
	}
}
