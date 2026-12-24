package ikev2

import (
	"context"
	"encoding/binary"
	"fmt"

	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
)

const (
	ikeHeaderLen            = 28
	ikeGenericPayloadHdrLen = 4

	ikePayloadNone   uint8 = 0
	ikePayloadNonce  uint8 = 40
	ikePayloadNotify uint8 = 41
)

type (
	// IKEMessage is the IKEv2 message
	//
	// IKEv2 implements a limited subset of IKEv2 Protocol, specifically
	// the IKE_NOTIFY and IKE_NONCE payloads and the IKE_SA_INIT exchange.
	IKEMessage struct {
		InitiatorSPI uint64
		Version      uint8
		ExchangeType uint8
		Flags        uint8
		payloads     []IKEPayload
	}
)

// AppendPayload appends a payload to the IKE message
// payload can be any of the payloads like IKENotification, IKENonce, etc.
// @example
// ```javascript
// const ikev2 = require('nuclei/ikev2');
// const message = new ikev2.IKEMessage();
// const nonce = new ikev2.IKENonce();
// nonce.NonceData = [1, 2, 3];
// message.AppendPayload(nonce);
// ```
func (m *IKEMessage) AppendPayload(payload any) error {
	p, ok := payload.(IKEPayload)
	if !ok {
		return fmt.Errorf("invalid payload type only types defined in ikev module like IKENotification, IKENonce, etc. are allowed")
	}
	m.payloads = append(m.payloads, p)
	return nil
}

// Encode encodes the final IKE message and returns it as a Uint8Array
// @example
// ```javascript
// const ikev2 = require('nuclei/ikev2');
// const message = new ikev2.IKEMessage();
// const nonce = new ikev2.IKENonce();
// nonce.NonceData = [1, 2, 3];
// message.AppendPayload(nonce);
// log(message.Encode());
// ```
func (m *IKEMessage) Encode(ctx context.Context) (jsutils.Uint8Array, error) {
	encoded, err := m.encode()
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, encoded)
}

func (m *IKEMessage) encode() ([]byte, error) {
	firstNext := ikePayloadNone
	if len(m.payloads) > 0 {
		firstNext = m.payloads[0].payloadType()
	}

	var body []byte
	for idx, p := range m.payloads {
		nextType := ikePayloadNone
		if idx+1 < len(m.payloads) {
			nextType = m.payloads[idx+1].payloadType()
		}
		data, err := p.marshal()
		if err != nil {
			return nil, err
		}
		hdr := make([]byte, ikeGenericPayloadHdrLen)
		hdr[0] = nextType
		binary.BigEndian.PutUint16(hdr[2:4], uint16(ikeGenericPayloadHdrLen+len(data)))
		body = append(body, hdr...)
		body = append(body, data...)
	}

	totalLen := ikeHeaderLen + len(body)
	out := make([]byte, ikeHeaderLen, totalLen)
	binary.BigEndian.PutUint64(out[0:8], m.InitiatorSPI)
	out[16] = firstNext
	out[17] = m.Version
	out[18] = m.ExchangeType
	out[19] = m.Flags
	binary.BigEndian.PutUint32(out[24:28], uint32(totalLen))
	out = append(out, body...)
	return out, nil
}

// IKEPayload is the IKEv2 payload interface
// All the payloads like IKENotification, IKENonce, etc. implement
// this interface.
type IKEPayload interface {
	payloadType() uint8
	marshal() ([]byte, error)
}

type (
	// IKENotification is the IKEv2 Notification payload
	// this implements the IKEPayload interface
	// @example
	// ```javascript
	// const ikev2 = require('nuclei/ikev2');
	// const notify = new ikev2.IKENotification();
	// notify.NotifyMessageType = ikev2.IKE_NOTIFY_NO_PROPOSAL_CHOSEN;
	// notify.NotificationData = [1, 2, 3];
	// ```
	IKENotification struct {
		NotifyMessageType uint16
		NotificationData  []byte
	}
)

func (i *IKENotification) payloadType() uint8 { return ikePayloadNotify }

func (i *IKENotification) marshal() ([]byte, error) {
	buf := make([]byte, 4+len(i.NotificationData))
	binary.BigEndian.PutUint16(buf[2:4], i.NotifyMessageType)
	copy(buf[4:], i.NotificationData)
	return buf, nil
}

const (
	IKE_NOTIFY_NO_PROPOSAL_CHOSEN = 14
	IKE_NOTIFY_USE_TRANSPORT_MODE = 16391

	IKE_VERSION_2 = 0x20

	IKE_EXCHANGE_SA_INIT         = 34
	IKE_EXCHANGE_AUTH            = 35
	IKE_EXCHANGE_CREATE_CHILD_SA = 36
	IKE_EXCHANGE_INFORMATIONAL   = 37

	IKE_FLAGS_InitiatorBitCheck = 0x08
)

type (
	// IKENonce is the IKEv2 Nonce payload
	// this implements the IKEPayload interface
	// @example
	// ```javascript
	// const ikev2 = require('nuclei/ikev2');
	// const nonce = new ikev2.IKENonce();
	// nonce.NonceData = [1, 2, 3];
	// ```
	IKENonce struct {
		NonceData []byte
	}
)

func (i *IKENonce) payloadType() uint8 { return ikePayloadNonce }

func (i *IKENonce) marshal() ([]byte, error) {
	return i.NonceData, nil
}
