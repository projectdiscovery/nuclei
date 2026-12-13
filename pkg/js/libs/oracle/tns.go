package oracle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"time"
)

const (
	tnsHeaderLen        = 8
	tnsConnectHeaderLen = 58
	tnsMaxPacketLen     = 64 * 1024

	tnsPacketConnect = 0x01
	tnsPacketAccept  = 0x02
	tnsPacketRefuse  = 0x04
	tnsPacketResend  = 0x0b

	// tnsMaxResends bounds how often the connect is sent again when the listener asks for it
	tnsMaxResends = 3
)

var (
	// every listener answers a connect for an unknown service with a variation of
	// (DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=...))
	tnsListenerMarker = []byte("(DESCRIPTION=(TMP=)(VSNNUM=")
	tnsVSNNUMRegex    = regexp.MustCompile(`\(VSNNUM=([0-9]+)\)`)
	tnsErrRegex       = regexp.MustCompile(`\(ERR=([0-9]+)\)`)
)

// tnsListenerInfo is what a TNS listener tells about itself when it refuses a connect.
type tnsListenerInfo struct {
	VSNNUM    string
	ErrorCode string
	// Version is empty when the listener does not announce one (VSNNUM=0, as 23ai does by default).
	Version string
}

// banner keeps the format the fingerprintx based probe produced, so templates extracting
// "Oracle TNS Listener Version:([0-9.]+)" from it keep working.
func (i tnsListenerInfo) banner() string {
	info := map[string]any{"VSNNUM": i.VSNNUM, "ERROR_CODE": i.ErrorCode}
	if i.Version != "" {
		info["Oracle TNS Listener Version"] = i.Version
	}
	return fmt.Sprintf("%v", info)
}

// buildTNSConnect builds a TNS connect packet asking for a service that does not exist,
// which every Oracle listener refuses with its version number.
func buildTNSConnect(host, port string) []byte {
	connectData := []byte("(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=nuclei-non-existent-service)" +
		"(CID=(PROGRAM=nuclei)(HOST=nuclei)(USER=nuclei)))" +
		"(ADDRESS=(PROTOCOL=tcp)(HOST=" + host + ")(PORT=" + port + ")))")

	packet := make([]byte, tnsConnectHeaderLen, tnsConnectHeaderLen+len(connectData))
	binary.BigEndian.PutUint16(packet[0:], uint16(tnsConnectHeaderLen+len(connectData))) // packet length
	packet[4] = tnsPacketConnect
	binary.BigEndian.PutUint16(packet[8:], 0x013c)                    // version
	binary.BigEndian.PutUint16(packet[10:], 0x012c)                   // lowest compatible version
	binary.BigEndian.PutUint16(packet[14:], 0x0800)                   // session data unit size
	binary.BigEndian.PutUint16(packet[16:], 0x7fff)                   // maximum transmission data unit size
	binary.BigEndian.PutUint16(packet[18:], 0x7f08)                   // NT protocol characteristics
	binary.BigEndian.PutUint16(packet[22:], 0x0001)                   // value of 1 in hardware
	binary.BigEndian.PutUint16(packet[24:], uint16(len(connectData))) // connect data length
	binary.BigEndian.PutUint16(packet[26:], tnsConnectHeaderLen)      // connect data offset
	binary.BigEndian.PutUint32(packet[28:], 0x00000400)               // maximum receivable connect data
	return append(packet, connectData...)
}

// errNotTNSPacket reports a header that is not a TNS packet of an expected type.
var errNotTNSPacket = errors.New("not an expected tns packet")

// readTNSPacket reads one TNS packet as announced by the length in its header.
// It returns errNotTNSPacket, without waiting for a body, when the header is not
// a TNS packet of one of the given types.
func readTNSPacket(r io.Reader, packetTypes ...byte) ([]byte, error) {
	header := make([]byte, tnsHeaderLen)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header))
	if length < tnsHeaderLen || !slices.Contains(packetTypes, header[4]) {
		return nil, errNotTNSPacket
	}
	packet := make([]byte, length)
	copy(packet, header)
	if _, err := io.ReadFull(r, packet[tnsHeaderLen:]); err != nil {
		return nil, err
	}
	return packet, nil
}

// parseTNSListenerResponse reports whether the packet is an Oracle TNS listener answer
// and what it says about the listener.
func parseTNSListenerResponse(packet []byte) (tnsListenerInfo, bool) {
	if len(packet) < tnsHeaderLen {
		return tnsListenerInfo{}, false
	}
	switch packet[4] {
	case tnsPacketRefuse, tnsPacketAccept, tnsPacketResend:
	default:
		return tnsListenerInfo{}, false
	}
	data := packet[tnsHeaderLen:]
	if !bytes.Contains(data, tnsListenerMarker) {
		return tnsListenerInfo{}, false
	}

	info := tnsListenerInfo{}
	if m := tnsVSNNUMRegex.FindSubmatch(data); m != nil {
		info.VSNNUM = string(m[1])
		if vsnnum, err := strconv.ParseUint(info.VSNNUM, 10, 32); err == nil {
			info.Version = formatVSNNUM(uint32(vsnnum))
		}
	}
	if m := tnsErrRegex.FindSubmatch(data); m != nil {
		info.ErrorCode = string(m[1])
	}
	return info, true
}

// formatVSNNUM decodes the listener version number the way nmap's oracle-tns-version does:
// 8 bits major, 4 bits maintenance, 8 bits application server, 4 bits component, 8 bits platform.
// 0x0c100200 is 12.1.0.2.0 and 0x13000000 is 19.0.0.0.0. Zero means no version was announced.
func formatVSNNUM(vsnnum uint32) string {
	if vsnnum == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d.%d",
		vsnnum>>24,
		(vsnnum>>20)&0x0f,
		(vsnnum>>12)&0xff,
		(vsnnum>>8)&0x0f,
		vsnnum&0xff,
	)
}

// probeTNSListener sends a TNS connect over conn and reads the listener answer.
// It returns false without an error when the peer answers but is not an Oracle listener.
func probeTNSListener(conn net.Conn, timeout time.Duration) (tnsListenerInfo, bool, error) {
	host, port, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return tnsListenerInfo{}, false, err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return tnsListenerInfo{}, false, err
	}
	connect := buildTNSConnect(host, port)
	var packet []byte
	// a listener may answer RESEND and wait for the same connect again before refusing it
	for resends := 0; ; resends++ {
		if _, err := conn.Write(connect); err != nil {
			return tnsListenerInfo{}, false, err
		}
		packet, err = readTNSPacket(io.LimitReader(conn, tnsMaxPacketLen), tnsPacketRefuse, tnsPacketAccept, tnsPacketResend)
		if err != nil || packet[4] != tnsPacketResend || resends == tnsMaxResends {
			break
		}
	}
	if err != nil {
		// a peer that is not a listener may answer something else, close or stay silent
		var netErr net.Error
		if errors.Is(err, errNotTNSPacket) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
			(errors.As(err, &netErr) && netErr.Timeout()) {
			return tnsListenerInfo{}, false, nil
		}
		return tnsListenerInfo{}, false, err
	}
	info, ok := parseTNSListenerResponse(packet)
	return info, ok, nil
}
