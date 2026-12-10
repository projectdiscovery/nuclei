package telnetmini

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// ntlmNegotiateUnicode is the Negotiate Flags bit for UTF-16LE strings.
const ntlmNegotiateUnicode = 0x00000001

// ntlmNegotiateVersion is the Negotiate Flags bit for the Version field.
const ntlmNegotiateVersion = 0x02000000

// unescapeUntilSE copies data up to the telnet Sub-option End (IAC SE),
// turning each escaped IAC IAC into one 0xFF byte. It reports whether the end
// marker was found.
func unescapeUntilSE(data []byte) ([]byte, bool) {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] != 0xFF {
			out = append(out, data[i])
			continue
		}
		if i+1 >= len(data) {
			return out, false
		}
		switch data[i+1] {
		case 0xFF:
			out = append(out, 0xFF)
			i++
		case 0xF0:
			return out, true
		default:
			out = append(out, data[i])
		}
	}
	return out, false
}

// decodeNTLMString turns an NTLM string field into UTF-8. Unicode fields are
// UTF-16LE; OEM fields are taken byte for byte as Latin-1.
func decodeNTLMString(b []byte, unicode bool) string {
	if !unicode {
		runes := make([]rune, len(b))
		for i, c := range b {
			runes[i] = rune(c)
		}
		return string(runes)
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units))
}

// NTLMInfoResponse represents the response from NTLM information gathering
// This matches exactly the output structure from the Nmap telnet-ntlm-info.nse script
type NTLMInfoResponse struct {
	TargetName          string // Target_Name from script
	NetBIOSDomainName   string // NetBIOS_Domain_Name from script
	NetBIOSComputerName string // NetBIOS_Computer_Name from script
	DNSDomainName       string // DNS_Domain_Name from script
	DNSComputerName     string // DNS_Computer_Name from script
	DNSTreeName         string // DNS_Tree_Name from script
	ProductVersion      string // Product_Version from script
	Timestamp           uint64 // Raw timestamp for skew calculation
}

// ParseNTLMResponse parses the NTLM response to extract system information
// This implements the exact parsing logic from the Nmap telnet-ntlm-info.nse script
func ParseNTLMResponse(data []byte) (*NTLMInfoResponse, error) {
	// Continue only if NTLMSSP response is returned.
	// Verify that the response is terminated with Sub-option End values as various
	// non Microsoft telnet implementations support NTLM but do not return valid data.
	// This matches the script's: local data = string.match(response, "(NTLMSSP.*)\xff\xf0")
	ntlmStart := bytes.Index(data, []byte("NTLMSSP"))
	if ntlmStart == -1 {
		return nil, fmt.Errorf("NTLMSSP signature not found in response")
	}

	// Extract the NTLM data up to the Sub-option End (0xFF 0xF0). Telnet sends a
	// literal 0xFF data byte as 0xFF 0xFF, so unescape those and do not mistake
	// an escaped 0xFF followed by 0xF0 for the end marker.
	ntlmData, terminated := unescapeUntilSE(data[ntlmStart:])
	if !terminated {
		return nil, fmt.Errorf("NTLM response not properly terminated with Sub-option End")
	}

	// Check message type (should be 2 for Challenge).
	// The fixed header runs to offset 48 (target-info offset field ends at byte 48),
	// so reject anything shorter before touching any field offsets.
	if len(ntlmData) < 48 {
		return nil, fmt.Errorf("NTLM response too short: need at least 48 bytes, got %d", len(ntlmData))
	}

	messageType := binary.LittleEndian.Uint32(ntlmData[8:12])
	if messageType != 2 {
		return nil, fmt.Errorf("expected NTLM challenge message, got type %d", messageType)
	}

	// The Negotiate Flags say how names are encoded: UTF-16LE with the Unicode
	// flag, the OEM code page (read as Latin-1 here) without it.
	unicode := binary.LittleEndian.Uint32(ntlmData[20:24])&ntlmNegotiateUnicode != 0

	// Parse target name fields
	targetNameLen := binary.LittleEndian.Uint16(ntlmData[12:14])
	targetNameOffset := binary.LittleEndian.Uint32(ntlmData[16:20])

	// Parse target info fields
	targetInfoLen := binary.LittleEndian.Uint16(ntlmData[40:42])
	targetInfoOffset := binary.LittleEndian.Uint32(ntlmData[44:48])

	// Extract target name (Target Name will always be returned under any implementation)
	var targetName string
	if targetNameLen > 0 && int(targetNameOffset) < len(ntlmData) {
		end := int(targetNameOffset) + int(targetNameLen)
		if end <= len(ntlmData) {
			targetName = decodeNTLMString(ntlmData[targetNameOffset:end], unicode)
		}
	}

	// Extract target info (contains detailed system information)
	var ntlmInfo NTLMInfoResponse
	ntlmInfo.TargetName = targetName

	// Parse target info structure if available
	if targetInfoLen > 0 && int(targetInfoOffset) < len(ntlmData) {
		end := int(targetInfoOffset) + int(targetInfoLen)
		if end <= len(ntlmData) {
			parseTargetInfo(ntlmData[targetInfoOffset:end], &ntlmInfo)
		}
	}

	// The OS version is not an AV_PAIR: with the Version flag the challenge
	// header carries it in the 8 bytes after the target info fields (MS-NLMP 2.2.1.2).
	if flags := binary.LittleEndian.Uint32(ntlmData[20:24]); flags&ntlmNegotiateVersion != 0 &&
		len(ntlmData) >= 56 && targetNameOffset >= 56 && targetInfoOffset >= 56 {
		ntlmInfo.ProductVersion = fmt.Sprintf("%d.%d.%d", ntlmData[48], ntlmData[49], binary.LittleEndian.Uint16(ntlmData[50:52]))
	}

	return &ntlmInfo, nil
}

// CalculateTimestampSkew calculates the time skew from NTLM timestamp
// This implements the timestamp calculation from the Nmap script:
// local unixstamp = ntlm_decoded.timestamp // 10000000 - 11644473600
func CalculateTimestampSkew(ntlmTimestamp uint64) int64 {
	if ntlmTimestamp == 0 {
		return 0
	}

	// Convert 100ns clicks since 1/1/1601 to Unix timestamp
	// Formula: (ntlmTimestamp / 10000000) - 11644473600
	unixTimestamp := int64(ntlmTimestamp/10000000) - 11644473600
	return unixTimestamp
}

// parseTargetInfo parses the NTLM target info structure to extract system details.
// AV_PAIR text values are UTF-16LE whatever the Unicode flag says (MS-NLMP 2.2.2.1);
// only the target name in the challenge header follows the flag.
func parseTargetInfo(data []byte, info *NTLMInfoResponse) {
	// Target info is a series of type-length-value pairs
	// Each entry starts with a 2-byte type and 2-byte length
	for i := 0; i < len(data)-4; {
		if i+4 > len(data) {
			break
		}

		infoType := binary.LittleEndian.Uint16(data[i : i+2])
		infoLen := binary.LittleEndian.Uint16(data[i+2 : i+4])

		if i+4+int(infoLen) > len(data) {
			break
		}

		infoData := data[i+4 : i+4+int(infoLen)]

		switch infoType {
		case 1: // NetBIOS Computer Name
			// Display information returned & ignore responses with null values
			if len(infoData) > 0 {
				info.NetBIOSComputerName = decodeNTLMString(infoData, true)
			}
		case 2: // NetBIOS Domain Name
			if len(infoData) > 0 {
				info.NetBIOSDomainName = decodeNTLMString(infoData, true)
			}
		case 3: // DNS Computer Name (fqdn in script)
			if len(infoData) > 0 {
				info.DNSComputerName = decodeNTLMString(infoData, true)
			}
		case 4: // DNS Domain Name
			if len(infoData) > 0 {
				info.DNSDomainName = decodeNTLMString(infoData, true)
			}
		case 5: // DNS Tree Name (dns_forest_name in script)
			if len(infoData) > 0 {
				info.DNSTreeName = decodeNTLMString(infoData, true)
			}
		case 6: // MsvAvFlags
			// Skip flags
		case 7: // MsvAvTimestamp - 64-bit number of 100ns clicks since 1/1/1601
			if len(infoData) >= 8 {
				info.Timestamp = binary.LittleEndian.Uint64(infoData)
			}
		case 8: // Single Host
			// Skip single host
		case 9: // MsvAvTargetName is the service principal name, not the realm; the
			// realm is the target name in the challenge header
		case 10: // Channel Bindings
			// Skip channel bindings
		}

		i += 4 + int(infoLen)
	}
}

// CreateNTLMNegotiateBlob creates the NTLM negotiate blob with specific flags
// This matches the flags used in the Nmap script
func CreateNTLMNegotiateBlob() []byte {
	var buf bytes.Buffer

	// NTLMSSP signature
	buf.WriteString("NTLMSSP")
	buf.WriteByte(0x00)

	// Message type (1 = Negotiate)
	messageTypeBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(messageTypeBytes, 1)
	buf.Write(messageTypeBytes)

	// Negotiate flags (matching Nmap script exactly)
	flags := uint32(0x00000001 + // Negotiate Unicode
		0x00000002 + // Negotiate OEM strings
		0x00000004 + // Request Target
		0x00000200 + // Negotiate NTLM
		0x00008000 + // Negotiate Always Sign
		0x00080000 + // Negotiate NTLM2 Key
		0x20000000 + // Negotiate 128
		0x80000000) // Negotiate 56
	flagsBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(flagsBytes, flags)
	buf.Write(flagsBytes)

	// Domain name fields (empty for negotiate)
	domainNameLenBytes := make([]byte, 2)
	binary.LittleEndian.PutUint16(domainNameLenBytes, 0)
	buf.Write(domainNameLenBytes)

	domainNameMaxLenBytes := make([]byte, 2)
	binary.LittleEndian.PutUint16(domainNameMaxLenBytes, 0)
	buf.Write(domainNameMaxLenBytes)

	domainNameOffsetBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(domainNameOffsetBytes, 0)
	buf.Write(domainNameOffsetBytes)

	// Workstation name fields (empty for negotiate)
	workstationNameLenBytes := make([]byte, 2)
	binary.LittleEndian.PutUint16(workstationNameLenBytes, 0)
	buf.Write(workstationNameLenBytes)

	workstationNameMaxLenBytes := make([]byte, 2)
	binary.LittleEndian.PutUint16(workstationNameMaxLenBytes, 0)
	buf.Write(workstationNameMaxLenBytes)

	workstationNameOffsetBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(workstationNameOffsetBytes, 0)
	buf.Write(workstationNameOffsetBytes)

	// Version (empty for negotiate)
	buf.Write(make([]byte, 8))

	return buf.Bytes()
}

// CreateTNAPLoginPacket creates the MS-TNAP Login Packet (Option Command IS)
// This implements the exact packet structure from the Nmap script
func CreateTNAPLoginPacket() []byte {
	var buf bytes.Buffer

	// TNAP Option Command IS (0x01)
	buf.WriteByte(0x01)

	// Length (will be updated later)
	buf.WriteByte(0x00)

	// NTLM authentication blob
	ntlmBlob := CreateNTLMNegotiateBlob()

	// Update length
	data := buf.Bytes()
	data[1] = byte(len(ntlmBlob)) // Length of the NTLM blob

	// Append NTLM blob
	buf.Write(ntlmBlob)

	return buf.Bytes()
}
