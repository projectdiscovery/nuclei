package telnetmini

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
)

func utf16le(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

func avPair(typ uint16, value []byte) []byte {
	out := binary.LittleEndian.AppendUint16(nil, typ)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

// challenge builds a type 2 message with a target name and target info.
func challenge(flags uint32, name []byte, info []byte) []byte {
	msg := make([]byte, 48)
	copy(msg, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:], 2)
	binary.LittleEndian.PutUint16(msg[12:], uint16(len(name)))
	binary.LittleEndian.PutUint32(msg[16:], 48)
	binary.LittleEndian.PutUint32(msg[20:], flags)
	binary.LittleEndian.PutUint16(msg[40:], uint16(len(info)))
	binary.LittleEndian.PutUint32(msg[44:], uint32(48+len(name)))
	msg = append(msg, name...)
	return append(msg, info...)
}

// onTheWire escapes 0xFF the way telnet does and ends with IAC SE.
func onTheWire(msg []byte) []byte {
	var out []byte
	for _, b := range msg {
		out = append(out, b)
		if b == 0xFF {
			out = append(out, 0xFF)
		}
	}
	return append(out, 0xFF, 0xF0)
}

func TestParseNTLMResponseDecodesUTF16Names(t *testing.T) {
	info := append(avPair(1, utf16le("WIN-HOST")), avPair(2, utf16le("CORP"))...)
	info = append(info, avPair(3, utf16le("win-host.corp.example"))...)
	info = append(info, avPair(4, utf16le("corp.example"))...)
	info = append(info, avPair(5, utf16le("example"))...)
	info = append(info, avPair(0, nil)...)
	resp, err := ParseNTLMResponse(onTheWire(challenge(1, utf16le("CORP"), info)))
	require.NoError(t, err)
	require.Equal(t, "CORP", resp.TargetName)
	require.Equal(t, "WIN-HOST", resp.NetBIOSComputerName)
	require.Equal(t, "CORP", resp.NetBIOSDomainName)
	require.Equal(t, "win-host.corp.example", resp.DNSComputerName)
	require.Equal(t, "corp.example", resp.DNSDomainName)
	require.Equal(t, "example", resp.DNSTreeName)
}

func TestParseNTLMResponseReadsOEMTargetNameButUTF16AVPairs(t *testing.T) {
	resp, err := ParseNTLMResponse(onTheWire(challenge(0, []byte("CORP"), avPair(1, utf16le("WIN-HOST")))))
	require.NoError(t, err)
	require.Equal(t, "CORP", resp.TargetName)
	require.Equal(t, "WIN-HOST", resp.NetBIOSComputerName)
}

func TestParseNTLMResponseKeepsAnEscapedIACInsideTheChallenge(t *testing.T) {
	// the server challenge holds 0xFF 0xF0: escaped on the wire, it must not end the message
	msg := challenge(1, utf16le("CORP"), avPair(1, utf16le("WIN")))
	copy(msg[24:], []byte{0x01, 0xFF, 0xF0, 0x02, 0x03, 0x04, 0x05, 0x06})
	resp, err := ParseNTLMResponse(onTheWire(msg))
	require.NoError(t, err)
	require.Equal(t, "WIN", resp.NetBIOSComputerName)
}

func TestParseNTLMResponseReadsTheTimestampFromAVID7(t *testing.T) {
	ts := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	info := append(avPair(6, []byte{0x02, 0x00, 0x00, 0x00}), avPair(7, ts)...) // MsvAvFlags, then MsvAvTimestamp
	resp, err := ParseNTLMResponse(onTheWire(challenge(1, utf16le("CORP"), info)))
	require.NoError(t, err)
	require.Equal(t, binary.LittleEndian.Uint64(ts), resp.Timestamp)
}

func TestParseNTLMResponseReadsTheOSVersionFromTheHeader(t *testing.T) {
	msg := challenge(1|ntlmNegotiateVersion, utf16le("CORP"), avPair(1, utf16le("WIN")))
	// make room for the 8-byte Version field after the 48-byte header
	withVersion := append([]byte{}, msg[:48]...)
	withVersion = append(withVersion, 10, 0, 0x63, 0x45, 0, 0, 0, 15) // 10.0 build 17763
	withVersion = append(withVersion, msg[48:]...)
	binary.LittleEndian.PutUint32(withVersion[16:], 56)
	binary.LittleEndian.PutUint32(withVersion[44:], binary.LittleEndian.Uint32(msg[44:])+8)
	resp, err := ParseNTLMResponse(onTheWire(withVersion))
	require.NoError(t, err)
	require.Equal(t, "10.0.17763", resp.ProductVersion)
	require.Equal(t, "WIN", resp.NetBIOSComputerName)
	require.Equal(t, "CORP", resp.TargetName)
}

func TestParseNTLMResponseIgnoresTheTargetNameAVPair(t *testing.T) {
	info := append(avPair(1, utf16le("WIN")), avPair(9, utf16le("cifs/win.corp.example"))...)
	resp, err := ParseNTLMResponse(onTheWire(challenge(1, utf16le("CORP"), info)))
	require.NoError(t, err)
	require.Equal(t, "CORP", resp.TargetName)
	require.Empty(t, resp.ProductVersion)
}
