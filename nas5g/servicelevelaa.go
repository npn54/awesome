// Package nas5g implements encoders and decoders for information elements of
// the 5GS NAS protocol defined in 3GPP TS 24.501.
//
// This file implements clause 9.11.2.10 "Service-level-AA container" and the
// related service-level-AA parameter information elements:
//
//	9.11.2.10 Service-level-AA container
//	9.11.2.11 Service-level device ID
//	9.11.2.12 Service-level-AA server address
//	9.11.2.13 Service-level-AA payload
//	9.11.2.14 Service-level-AA response
//	9.11.2.15 Service-level-AA payload type
//	9.11.2.17 Service-level-AA pending indication
//	9.11.2.18 Service-level-AA service status indication
//
// The Service-level-AA container is a type 6 information element (format
// TLV-E): one IEI octet, a two octet length field and then the container
// contents. The contents are a concatenation of service-level-AA parameters,
// each of which is an embedded information element whose "Type of
// service-level-AA parameter" octet is the parameter IEI (see figures
// 9.11.2.10.1 through 9.11.2.10.6 and table 9.11.2.10.1).
package nas5g

import (
	"errors"
	"fmt"
	"net"
)

// IEI values of the service-level-AA parameters carried inside the container
// contents. See table 9.11.2.10.1.
const (
	IEIServiceLevelDeviceID            uint8 = 0x10 // 9.11.2.11, type 4
	IEIServiceLevelAAServerAddress     uint8 = 0x20 // 9.11.2.12, type 4
	IEIServiceLevelAAResponse          uint8 = 0x30 // 9.11.2.14, type 4
	IEIServiceLevelAAPayloadType       uint8 = 0x40 // 9.11.2.15, type 4
	IEIServiceLevelAAServiceStatusInd  uint8 = 0x50 // 9.11.2.18, type 4
	IEIServiceLevelAAPayload           uint8 = 0x70 // 9.11.2.13, type 6
	IEIServiceLevelAAPendingIndication uint8 = 0xA0 // 9.11.2.17, type 1 (IEI is the high nibble)
)

// Service-level-AA server address types (clause 9.11.2.12, octet 3).
const (
	ServerAddressTypeIPv4   uint8 = 0x01
	ServerAddressTypeIPv6   uint8 = 0x02
	ServerAddressTypeIPv4v6 uint8 = 0x03
	ServerAddressTypeFQDN   uint8 = 0x04
)

// Service-level-AA result field (SLAR) values (clause 9.11.2.14, octet 3
// bits 1-2). The value is the raw 2-bit field where bit 1 is the least
// significant bit, matching the bit patterns listed in table 9.11.2.14.1.
const (
	SLARNoInformation uint8 = 0x00 // bit1=0 bit2=0
	SLARNotSuccessful uint8 = 0x01 // bit1=1 bit2=0: not successful or authorization revoked
	SLARSuccessful    uint8 = 0x02 // bit1=0 bit2=1: authentication and authorization was successful
	SLARReserved      uint8 = 0x03 // bit1=1 bit2=1
)

// C2 authorization result field (C2AR) values (clause 9.11.2.14, octet 3
// bits 3-4). Same encoding convention as SLAR.
const (
	C2ARNoInformation uint8 = 0x00
	C2ARNotSuccessful uint8 = 0x01
	C2ARSuccessful    uint8 = 0x02
	C2ARReserved      uint8 = 0x03
)

// Service-level-AA payload type values (clause 9.11.2.15, octet 3).
const (
	PayloadTypeUUAA            uint8 = 0x01 // UUAA payload
	PayloadTypeC2Authorization uint8 = 0x02 // C2 authorization payload
)

// Maximum length of the container contents (table 9.11.2.10.1: max value of
// 65535 octets).
const maxContainerContentsLen = 0xFFFF

// Errors returned by the decoders.
var (
	ErrTruncated    = errors.New("nas5g: service-level-AA container: unexpected end of data")
	ErrUnknownParam = errors.New("nas5g: service-level-AA container: unknown parameter IEI")
	ErrTooLong      = errors.New("nas5g: service-level-AA container: value too long to encode")
)

// Parameter is a single service-level-AA parameter carried in the container
// contents.
type Parameter interface {
	// IEI returns the "Type of service-level-AA parameter" value.
	IEI() uint8
	// appendParam appends the full parameter encoding (type, length and
	// value) to dst and returns the extended slice.
	appendParam(dst []byte) ([]byte, error)
}

// ServiceLevelAAContainer is the value of a Service-level-AA container
// information element (clause 9.11.2.10). Parameters are kept in order; the
// container may contain repeated parameter types.
type ServiceLevelAAContainer struct {
	Parameters []Parameter
}

// EncodeContents encodes the container contents (octets 4..n of the
// information element, figure 9.11.2.10.2) without the IEI and length octets.
func (c ServiceLevelAAContainer) EncodeContents() ([]byte, error) {
	var b []byte
	for _, p := range c.Parameters {
		if p == nil {
			return nil, errors.New("nas5g: service-level-AA container: nil parameter")
		}
		var err error
		if b, err = p.appendParam(b); err != nil {
			return nil, err
		}
	}
	if len(b) > maxContainerContentsLen {
		return nil, ErrTooLong
	}
	return b, nil
}

// EncodeIE encodes the complete Service-level-AA container information element
// (figure 9.11.2.10.1): the IEI octet, the two octet length field and the
// container contents. The IEI value depends on the enclosing NAS message and
// must be supplied by the caller.
func (c ServiceLevelAAContainer) EncodeIE(iei uint8) ([]byte, error) {
	contents, err := c.EncodeContents()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 3+len(contents))
	out = append(out, iei, byte(len(contents)>>8), byte(len(contents)))
	out = append(out, contents...)
	return out, nil
}

// DecodeContents decodes the container contents (octets 4..n) into a
// ServiceLevelAAContainer. Unknown parameter IEIs cannot be skipped safely
// because their length format is unknown, so decoding stops with
// ErrUnknownParam.
func DecodeContents(data []byte) (ServiceLevelAAContainer, error) {
	var c ServiceLevelAAContainer
	for i := 0; i < len(data); {
		first := data[i]

		// Type 1 parameter: a single octet whose high nibble is the IEI
		// (figure 9.11.2.10.6). Only the pending indication (IEI 0xA-) is
		// defined.
		if first&0xF0 == IEIServiceLevelAAPendingIndication {
			c.Parameters = append(c.Parameters, &ServiceLevelAAPendingIndication{
				SLAPI: first&0x01 != 0,
			})
			i++
			continue
		}

		switch first {
		case IEIServiceLevelAAPayload:
			// Type 6 parameter: IEI, two octet length, then value
			// (figure 9.11.2.10.4).
			if i+3 > len(data) {
				return c, ErrTruncated
			}
			length := int(data[i+1])<<8 | int(data[i+2])
			start := i + 3
			if start+length > len(data) {
				return c, ErrTruncated
			}
			c.Parameters = append(c.Parameters, &ServiceLevelAAPayload{
				Payload: cloneBytes(data[start : start+length]),
			})
			i = start + length

		case IEIServiceLevelDeviceID,
			IEIServiceLevelAAServerAddress,
			IEIServiceLevelAAResponse,
			IEIServiceLevelAAPayloadType,
			IEIServiceLevelAAServiceStatusInd:
			// Type 4 parameter: IEI, one octet length, then value
			// (figure 9.11.2.10.3).
			if i+2 > len(data) {
				return c, ErrTruncated
			}
			length := int(data[i+1])
			start := i + 2
			if start+length > len(data) {
				return c, ErrTruncated
			}
			p, err := decodeType4Param(first, data[start:start+length])
			if err != nil {
				return c, err
			}
			c.Parameters = append(c.Parameters, p)
			i = start + length

		default:
			return c, fmt.Errorf("%w 0x%02x", ErrUnknownParam, first)
		}
	}
	return c, nil
}

// DecodeIE decodes a complete Service-level-AA container information element
// (figure 9.11.2.10.1). It returns the IEI, the decoded container, and the
// number of octets consumed (IEI + length + contents).
func DecodeIE(data []byte) (iei uint8, c ServiceLevelAAContainer, n int, err error) {
	if len(data) < 3 {
		return 0, ServiceLevelAAContainer{}, 0, ErrTruncated
	}
	iei = data[0]
	length := int(data[1])<<8 | int(data[2])
	if 3+length > len(data) {
		return iei, ServiceLevelAAContainer{}, 0, ErrTruncated
	}
	c, err = DecodeContents(data[3 : 3+length])
	if err != nil {
		return iei, ServiceLevelAAContainer{}, 0, err
	}
	return iei, c, 3 + length, nil
}

// decodeType4Param builds the concrete parameter for a type 4 IEI from its
// value part (the octets after the parameter's type and length).
func decodeType4Param(iei uint8, value []byte) (Parameter, error) {
	switch iei {
	case IEIServiceLevelDeviceID:
		return &ServiceLevelDeviceID{ID: string(value)}, nil

	case IEIServiceLevelAAServerAddress:
		if len(value) < 1 {
			return nil, fmt.Errorf("nas5g: service-level-AA server address: missing address type")
		}
		return &ServiceLevelAAServerAddress{
			AddressType: value[0],
			Address:     cloneBytes(value[1:]),
		}, nil

	case IEIServiceLevelAAResponse:
		if len(value) < 1 {
			return nil, fmt.Errorf("nas5g: service-level-AA response: missing octet 3")
		}
		return &ServiceLevelAAResponse{
			SLAR: value[0] & 0x03,
			C2AR: (value[0] >> 2) & 0x03,
		}, nil

	case IEIServiceLevelAAPayloadType:
		if len(value) < 1 {
			return nil, fmt.Errorf("nas5g: service-level-AA payload type: missing octet 3")
		}
		return &ServiceLevelAAPayloadType{PayloadType: value[0]}, nil

	case IEIServiceLevelAAServiceStatusInd:
		if len(value) < 1 {
			return nil, fmt.Errorf("nas5g: service-level-AA service status: missing octet 3")
		}
		return &ServiceLevelAAServiceStatusIndication{
			UASEnabled: value[0]&0x01 != 0,
		}, nil

	default:
		return nil, fmt.Errorf("%w 0x%02x", ErrUnknownParam, iei)
	}
}

// appendType4 appends a type 4 parameter (IEI, one octet length, value).
func appendType4(dst []byte, iei uint8, value []byte) ([]byte, error) {
	if len(value) > 0xFF {
		return nil, fmt.Errorf("%w: parameter 0x%02x value is %d octets (max 255)", ErrTooLong, iei, len(value))
	}
	dst = append(dst, iei, byte(len(value)))
	dst = append(dst, value...)
	return dst, nil
}

// appendType6 appends a type 6 parameter (IEI, two octet length, value).
func appendType6(dst []byte, iei uint8, value []byte) ([]byte, error) {
	if len(value) > 0xFFFF {
		return nil, fmt.Errorf("%w: parameter 0x%02x value is %d octets (max 65535)", ErrTooLong, iei, len(value))
	}
	dst = append(dst, iei, byte(len(value)>>8), byte(len(value)))
	dst = append(dst, value...)
	return dst, nil
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// ---------------------------------------------------------------------------
// Service-level device ID (clause 9.11.2.11)
// ---------------------------------------------------------------------------

// ServiceLevelDeviceID carries the identity used for authentication and
// authorization by the external DN. The value is a UTF-8 string.
type ServiceLevelDeviceID struct {
	ID string
}

// IEI returns IEIServiceLevelDeviceID.
func (p *ServiceLevelDeviceID) IEI() uint8 { return IEIServiceLevelDeviceID }

func (p *ServiceLevelDeviceID) appendParam(dst []byte) ([]byte, error) {
	return appendType4(dst, IEIServiceLevelDeviceID, []byte(p.ID))
}

// ---------------------------------------------------------------------------
// Service-level-AA server address (clause 9.11.2.12)
// ---------------------------------------------------------------------------

// ServiceLevelAAServerAddress carries the address of the service level
// authentication and authorization server. Address holds the raw address
// octets (after the address type octet): 4 octets for IPv4, 16 for IPv6,
// 20 for IPv4v6 (IPv4 followed by IPv6) and, for FQDN, the octets encoded as
// defined in clause 19.4.2.1 of 3GPP TS 23.003.
type ServiceLevelAAServerAddress struct {
	AddressType uint8
	Address     []byte
}

// IEI returns IEIServiceLevelAAServerAddress.
func (p *ServiceLevelAAServerAddress) IEI() uint8 { return IEIServiceLevelAAServerAddress }

func (p *ServiceLevelAAServerAddress) appendParam(dst []byte) ([]byte, error) {
	value := make([]byte, 0, 1+len(p.Address))
	value = append(value, p.AddressType)
	value = append(value, p.Address...)
	return appendType4(dst, IEIServiceLevelAAServerAddress, value)
}

// NewIPv4ServerAddress builds a ServiceLevelAAServerAddress for an IPv4 address.
func NewIPv4ServerAddress(ip net.IP) *ServiceLevelAAServerAddress {
	return &ServiceLevelAAServerAddress{AddressType: ServerAddressTypeIPv4, Address: cloneBytes(ip.To4())}
}

// NewIPv6ServerAddress builds a ServiceLevelAAServerAddress for an IPv6 address.
func NewIPv6ServerAddress(ip net.IP) *ServiceLevelAAServerAddress {
	return &ServiceLevelAAServerAddress{AddressType: ServerAddressTypeIPv6, Address: cloneBytes(ip.To16())}
}

// NewFQDNServerAddress builds a ServiceLevelAAServerAddress for a raw
// (already 3GPP TS 23.003 clause 19.4.2.1 encoded) FQDN.
func NewFQDNServerAddress(encoded []byte) *ServiceLevelAAServerAddress {
	return &ServiceLevelAAServerAddress{AddressType: ServerAddressTypeFQDN, Address: cloneBytes(encoded)}
}

// ---------------------------------------------------------------------------
// Service-level-AA response (clause 9.11.2.14)
// ---------------------------------------------------------------------------

// ServiceLevelAAResponse conveys the result of the service level
// authentication and authorization request. SLAR and C2AR each hold a 2-bit
// field; use the SLAR* and C2AR* constants for their values.
type ServiceLevelAAResponse struct {
	SLAR uint8 // octet 3, bits 1-2
	C2AR uint8 // octet 3, bits 3-4
}

// IEI returns IEIServiceLevelAAResponse.
func (p *ServiceLevelAAResponse) IEI() uint8 { return IEIServiceLevelAAResponse }

func (p *ServiceLevelAAResponse) appendParam(dst []byte) ([]byte, error) {
	octet3 := (p.SLAR & 0x03) | ((p.C2AR & 0x03) << 2)
	return appendType4(dst, IEIServiceLevelAAResponse, []byte{octet3})
}

// ---------------------------------------------------------------------------
// Service-level-AA payload type (clause 9.11.2.15)
// ---------------------------------------------------------------------------

// ServiceLevelAAPayloadType indicates the type of the payload carried in the
// following Service-level-AA payload parameter. It is always followed by a
// ServiceLevelAAPayload (see the NOTE in table 9.11.2.10.1).
type ServiceLevelAAPayloadType struct {
	PayloadType uint8
}

// IEI returns IEIServiceLevelAAPayloadType.
func (p *ServiceLevelAAPayloadType) IEI() uint8 { return IEIServiceLevelAAPayloadType }

func (p *ServiceLevelAAPayloadType) appendParam(dst []byte) ([]byte, error) {
	return appendType4(dst, IEIServiceLevelAAPayloadType, []byte{p.PayloadType})
}

// ---------------------------------------------------------------------------
// Service-level-AA payload (clause 9.11.2.13)
// ---------------------------------------------------------------------------

// ServiceLevelAAPayload carries the upper layer payload transported
// transparently between the UE and the service-level-AA server. It is a type 6
// parameter (two octet length).
type ServiceLevelAAPayload struct {
	Payload []byte
}

// IEI returns IEIServiceLevelAAPayload.
func (p *ServiceLevelAAPayload) IEI() uint8 { return IEIServiceLevelAAPayload }

func (p *ServiceLevelAAPayload) appendParam(dst []byte) ([]byte, error) {
	return appendType6(dst, IEIServiceLevelAAPayload, p.Payload)
}

// ---------------------------------------------------------------------------
// Service-level-AA pending indication (clause 9.11.2.17)
// ---------------------------------------------------------------------------

// ServiceLevelAAPendingIndication indicates that the service level
// authentication and authorization procedure is to be performed. It is a
// type 1 parameter encoded in a single octet.
type ServiceLevelAAPendingIndication struct {
	SLAPI bool // octet 1, bit 1
}

// IEI returns IEIServiceLevelAAPendingIndication.
func (p *ServiceLevelAAPendingIndication) IEI() uint8 { return IEIServiceLevelAAPendingIndication }

func (p *ServiceLevelAAPendingIndication) appendParam(dst []byte) ([]byte, error) {
	octet := IEIServiceLevelAAPendingIndication // high nibble is the IEI
	if p.SLAPI {
		octet |= 0x01
	}
	return append(dst, octet), nil
}

// ---------------------------------------------------------------------------
// Service-level-AA service status indication (clause 9.11.2.18)
// ---------------------------------------------------------------------------

// ServiceLevelAAServiceStatusIndication indicates the service availability to
// the UE.
type ServiceLevelAAServiceStatusIndication struct {
	UASEnabled bool // octet 3, bit 1 (UAS)
}

// IEI returns IEIServiceLevelAAServiceStatusInd.
func (p *ServiceLevelAAServiceStatusIndication) IEI() uint8 {
	return IEIServiceLevelAAServiceStatusInd
}

func (p *ServiceLevelAAServiceStatusIndication) appendParam(dst []byte) ([]byte, error) {
	var octet3 byte
	if p.UASEnabled {
		octet3 |= 0x01
	}
	return appendType4(dst, IEIServiceLevelAAServiceStatusInd, []byte{octet3})
}
