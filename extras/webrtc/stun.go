package webrtc

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"

	"github.com/pion/stun/v3"
)

func randomICEUsername() string {
	var ufragBytes [8]byte
	_, _ = rand.Read(ufragBytes[:])
	return hex.EncodeToString(ufragBytes[0:4]) + ":" + hex.EncodeToString(ufragBytes[4:8])
}

func randomICEHostPriority() uint32 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	localPref := uint32(65535 - int(b[0]&0x07))
	return (126 << 24) | (localPref << 8) | 255
}

func randomICETiebreaker() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

func buildSTUNBindingRequest(username, stunSecret string) ([]byte, error) {
	return buildSTUNBindingRequestWithICE(username, stunSecret, randomICEHostPriority(), randomICETiebreaker())
}

func buildSTUNBindingRequestWithICE(username, stunSecret string, priority uint32, controlling uint64) ([]byte, error) {
	var priBuf [4]byte
	binary.BigEndian.PutUint32(priBuf[:], priority)
	var ctrlBuf [8]byte
	binary.BigEndian.PutUint64(ctrlBuf[:], controlling)
	setters := []stun.Setter{
		stun.TransactionID,
		stun.BindingRequest,
		stun.NewUsername(username),
		&stun.RawAttribute{Type: stun.AttrPriority, Value: priBuf[:]},
		&stun.RawAttribute{Type: stun.AttrICEControlling, Value: ctrlBuf[:]},
	}
	if stunSecret != "" {
		setters = append(setters, stun.NewShortTermIntegrity(stunSecret))
	}
	setters = append(setters, stun.Fingerprint)
	msg, err := stun.Build(setters...)
	if err != nil {
		return nil, err
	}
	return msg.Raw, nil
}
