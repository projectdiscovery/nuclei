


export const MaxRaceConnections = 100;

/**
 * Listen opens a TCP listener on address (e.g. "0.0.0.0:0" for any
 * interface and a random port). Use it for targets that connect back to the
 * scanner. Loopback addresses are always allowed; any other address exposes
 * a port to the network and needs -allow-local-file-access. It fails when a
 * proxy is configured, since a callback would reveal the scanner's own
 * address.
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const listener = net.Listen('tcp', '0.0.0.0:0');
 * // ... make the target connect to <scanner ip>:listener.Port() ...
 * const callback = listener.Accept();
 * log(callback.RemoteAddress(), callback.RecvLine());
 * ```
 */
export function Listen(protocol: string, address: string): Listener | null {
    return null;
}



/**
 * ListenUDP opens a UDP socket for sending to and receiving from any
 * address. localAddress optionally sets the local address (default: any
 * interface, random port). An explicit address that is not loopback needs
 * -allow-local-file-access, like Listen, since the socket accepts packets
 * from any sender. Targets are checked against the network policy on every
 * send. It fails when a proxy is configured, since UDP packets cannot go
 * through it.
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const udp = net.ListenUDP();
 * udp.SetTimeoutMs(500);
 * udp.SendTo(bytes.FromHex('000000000001000000000000'), Host + ':5353');
 * const reply = udp.RecvFrom(1500);
 * ```
 */
export function ListenUDP(...localAddress: string[]): UDPConn | null {
    return null;
}



/**
 * Open opens a new connection to the address with a timeout.
 * supported protocols: tcp, udp
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.Open('tcp', 'acme.com:80');
 * ```
 */
export function Open(protocol: string, address: string): NetConn | null {
    return null;
}



/**
 * OpenTLS opens a new TLS connection to the address with a timeout.
 * Optional TLS options set the server name (SNI), ALPN protocols, TLS
 * versions, certificate verification (off by default) and a client
 * certificate.
 * supported protocols: tcp, udp
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.OpenTLS('tcp', 'acme.com:443');
 * ```
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.OpenTLS('tcp', 'acme.com:443', { ServerName: 'internal.acme.com', ALPN: ['h2'], MinVersion: '1.2' });
 * log(conn.TLSInfo().ALPN);
 * ```
 */
export function OpenTLS(protocol: string, address: string, ...options: TLSOptions[]): NetConn | null {
    return null;
}



/**
 * OpenTLSWithOptions opens a new TLS connection to the address using the
 * given options (ALPN protocols, TLS version range, SNI, ...). It is the
 * same as OpenTLS with an options object.
 * Use NegotiatedProtocol, TLSVersion and CipherSuite (or TLSInfo) on the
 * returned connection to inspect what the server selected.
 * supported protocols: tcp
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.OpenTLSWithOptions('tcp', 'acme.com:443', {ALPN: ['h2', 'http/1.1']});
 * if (conn.NegotiatedProtocol() === 'h2') { log('server speaks HTTP/2'); }
 * ```
 */
export function OpenTLSWithOptions(protocol: string, address: string, opts: TLSOptions): NetConn | null {
    return null;
}



/**
 * Race sends payloads over parallel connections so they reach the server at
 * nearly the same time, for race condition checks. By default every payload
 * except its last byte is sent first and all last bytes are released
 * together (last-byte synchronization). Connection failures are reported in
 * each result instead of failing the call.
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const req = 'POST /api/redeem HTTP/1.1\r\nHost: acme.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n';
 * const results = net.Race('tcp', 'acme.com:443', [req], { Count: 20, TLS: true });
 * const accepted = results.filter(r => bytes.ToString(r.Data).includes('200 OK')).length;
 * ```
 */
export function Race(protocol: string, address: string, payloads: (Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string)[], ...options: RaceOptions[]): RaceResult[] | null {
    return null;
}



/**
 * Listener accepts TCP connections, for example callbacks from a target.
 * It is closed automatically when the script ends. Create it with Listen.
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const listener = net.Listen('tcp', '0.0.0.0:0');
 * log(listener.Port());
 * ```
 */
export class Listener {
    

    // Constructor of Listener
    constructor() {}
    /**
    * Accept waits up to the timeout for the next connection.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const listener = net.Listen('tcp', '0.0.0.0:0');
    * listener.SetTimeout(30);
    * const conn = listener.Accept();
    * ```
    */
    public Accept(): NetConn | null {
        return null;
    }
    

    /**
    * Address returns the listening address as host:port.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const listener = net.Listen('tcp', '127.0.0.1:0');
    * log(listener.Address());
    * ```
    */
    public Address(): string {
        return "";
    }
    

    /**
    * Port returns the listening port.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const listener = net.Listen('tcp', '0.0.0.0:0');
    * log(listener.Port());
    * ```
    */
    public Port(): number {
        return 0;
    }
    

    /**
    * SetTimeout sets how long Accept waits, in seconds.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const listener = net.Listen('tcp', '0.0.0.0:0');
    * listener.SetTimeout(30);
    * ```
    */
    public SetTimeout(seconds: number): void {
        return;
    }
    

    /**
    * SetTimeoutMs sets how long Accept waits, in milliseconds.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const listener = net.Listen('tcp', '0.0.0.0:0');
    * listener.SetTimeoutMs(500);
    * ```
    */
    public SetTimeoutMs(ms: number): void {
        return;
    }
    

    /**
    * Close stops listening.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const listener = net.Listen('tcp', '0.0.0.0:0');
    * listener.Close();
    * ```
    */
    public Close(): void {
        return;
    }
    

}



/**
 * NetConn is a connection to a remote host.
 * this is returned/create by Open and OpenTLS functions.
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.Open('tcp', 'acme.com:80');
 * ```
 */
export class NetConn {
    

    // Constructor of NetConn
    constructor() {}
    /**
    * SetTimeoutMs sets the timeout for reads and writes in milliseconds.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.SetTimeoutMs(500);
    * ```
    */
    public SetTimeoutMs(value: number): void {
        return;
    }
    

    /**
    * Buffered returns the number of received bytes that have not been read yet.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.RecvUntil('\r\n');
    * log(conn.Buffered());
    * ```
    */
    public Buffered(): number {
        return 0;
    }
    

    /**
    * RecvUntil reads until delimiter is received and returns the data before
    * it as a Uint8Array; the delimiter is consumed. Data after the delimiter
    * is kept for the next read. It fails after the timeout, or when the
    * delimiter does not end within the first maxBytes bytes (default 8MB);
    * received data is kept in both cases.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const bytes = require('nuclei/bytes');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.Send('GET / HTTP/1.0\r\n\r\n');
    * const headers = bytes.ToString(conn.RecvUntil('\r\n\r\n'));
    * ```
    */
    public RecvUntil(delimiter: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, ...maxBytes: number[]): Uint8Array | null {
        return null;
    }
    

    /**
    * RecvLine reads a line ending in \n and returns it as a UTF-8 string
    * without the line ending (\r\n or \n).
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:21');
    * const banner = conn.RecvLine(); // '220 FTP server ready'
    * ```
    */
    public RecvLine(): string | null {
        return null;
    }
    

    /**
    * RecvExactly reads exactly n bytes and returns them as a Uint8Array. Unlike
    * RecvFull it fails when fewer bytes arrive before the timeout; the bytes
    * that did arrive are kept for the next read.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:445');
    * const header = conn.RecvExactly(4);
    * ```
    */
    public RecvExactly(n: number): Uint8Array | null {
        return null;
    }
    

    /**
    * Peek returns the next n bytes as a Uint8Array without consuming them,
    * waiting up to the timeout for them to arrive.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:443');
    * const first = conn.Peek(1);
    * ```
    */
    public Peek(n: number): Uint8Array | null {
        return null;
    }
    

    /**
    * Expect reads until one of the regular expression patterns matches the
    * received data and consumes the data up to the end of the match. Data is
    * matched as latin1 (one character per byte) so patterns such as '\xff'
    * match single bytes. It fails after the timeout, keeping the data.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:23');
    * const r = conn.Expect('login: ', 'Password: ');
    * if (r.Index === 0) conn.Send('admin\r\n');
    * ```
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:21');
    * const r = conn.Expect('^220[ -](.*)\r\n');
    * log(r.Groups[0]); // server banner
    * ```
    */
    public Expect(...patterns: string[]): ExpectResult | null {
        return null;
    }
    

    /**
    * RecvFrame receives one complete length-prefixed message and returns it,
    * header included. lengthFormat is a single integer field: a struct format
    * such as 'B', '>H', '<I' or a wide integer such as 'u24be'.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:3389');
    * // TPKT: version, reserved, 16-bit length of the whole packet
    * const pdu = conn.RecvFrame('>H', { Offset: 2, HeaderSize: 4, IncludesHeader: true, Magic: [3, 0] });
    * // DCE/RPC: fragment length at offset 8 of a 16 byte header
    * const frag = conn.RecvFrame('<H', { Offset: 8, HeaderSize: 16, IncludesHeader: true });
    * // NetBIOS session: 24-bit length after the type byte
    * const smb = conn.RecvFrame('u24be', { Offset: 1 });
    * ```
    */
    public RecvFrame(lengthFormat: string, ...options: FrameOptions[]): Uint8Array | null {
        return null;
    }
    

    /**
    * Poll waits up to timeoutMs for data and reports whether a read would not
    * block: true when data is buffered or arrives, or the peer closed the
    * connection (the following read then reports it). Nothing is consumed.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:5672');
    * const frame = conn.Poll(1500) ? conn.RecvFrame('>I', { Offset: 3, HeaderSize: 7, Adjust: 1 }) : null;
    * ```
    */
    public Poll(timeoutMs: number): boolean | null {
        return null;
    }
    

    /**
    * RemoteAddress returns the address of the other end of the connection as host:port.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * log(conn.RemoteAddress());
    * ```
    */
    public RemoteAddress(): string {
        return "";
    }
    

    /**
    * LocalAddress returns the local address of the connection as host:port.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * log(conn.LocalAddress());
    * ```
    */
    public LocalAddress(): string {
        return "";
    }
    

    /**
    * NegotiatedProtocol returns the ALPN protocol the server selected (e.g.
    * h2 or http/1.1), or an empty string when none was negotiated or the
    * connection is not TLS.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.OpenTLSWithOptions('tcp', 'acme.com:443', {ALPN: ['h2', 'http/1.1']});
    * log(conn.NegotiatedProtocol());
    * ```
    */
    public NegotiatedProtocol(): string {
        return "";
    }
    

    /**
    * TLSVersion returns the negotiated TLS version (e.g. "TLS 1.3"), or an
    * empty string when the connection is not TLS.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.OpenTLS('tcp', 'acme.com:443');
    * log(conn.TLSVersion());
    * ```
    */
    public TLSVersion(): string {
        return "";
    }
    

    /**
    * CipherSuite returns the negotiated cipher suite name (e.g.
    * "TLS_AES_128_GCM_SHA256"), or an empty string when the connection is not
    * TLS.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.OpenTLS('tcp', 'acme.com:443');
    * log(conn.CipherSuite());
    * ```
    */
    public CipherSuite(): string {
        return "";
    }
    

    /**
    * Close closes the connection.
    * Close does nothing if no connection is open.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.Close();
    * ```
    */
    public Close(): void {
        return;
    }
    

    /**
    * SetTimeout sets read/write timeout for the connection (in seconds).
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.SetTimeout(10);
    * ```
    */
    public SetTimeout(value: number): void {
        return;
    }
    

    /**
    * SendArray sends an array to the connection. Each element is written in
    * order: numbers as single bytes (0-255), strings as UTF-8 and byte values
    * (Uint8Array, Buffer, nested arrays) as raw bytes.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.SendArray(['hello', 'world']);
    * ```
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.SendArray([0x16, 0x03, 0x01, 'payload']);
    * ```
    */
    public SendArray(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): void {
        return;
    }
    

    /**
    * SendHex decodes a hex string (whitespace is ignored) and sends it to the
    * connection.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.SendHex('68656c6c6f');
    * ```
    */
    public SendHex(data: string): void {
        return;
    }
    

    /**
    * Send sends data to the connection with a timeout. Strings are sent as
    * UTF-8; byte values (Uint8Array, number[], ArrayBuffer, Buffer) are sent
    * as raw bytes.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.Send('hello');
    * ```
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const bytes = require('nuclei/bytes');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.Send(new bytes.Buffer().WriteU32BE(1).WriteString('hi'));
    * ```
    */
    public Send(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): void {
        return;
    }
    

    /**
    * RecvFull receives data from the connection with a timeout.
    * If N is 0, it will read all data sent by the server with 8MB limit.
    * it tries to read until N bytes or timeout is reached.
    * The data is returned as a Uint8Array.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * const data = conn.RecvFull(1024);
    * ```
    */
    public RecvFull(N: number): Uint8Array | null {
        return null;
    }
    

    /**
    * Recv is similar to RecvFull but does not guarantee full read instead
    * it creates a buffer of N bytes (capped at 8MB, the RecvFull limit) and returns whatever is returned by the connection
    * for reading headers or initial bytes from the server this is usually used.
    * for reading a fixed number of already known bytes (ex: body based on content-length) use RecvFull.
    * The data is returned as a Uint8Array.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * const data = conn.Recv(1024);
    * log(`Received ${data.length} bytes from the server`)
    * ```
    */
    public Recv(N: number): Uint8Array | null {
        return null;
    }
    

    /**
    * RecvFullString receives data from the connection with a timeout
    * output is returned as a UTF-8 decoded string. For binary data use
    * RecvFull, or bytes.ToString(data, 'latin1') which keeps every byte.
    * If N is 0, it will read all data sent by the server with 8MB limit.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * const data = conn.RecvFullString(1024);
    * ```
    */
    public RecvFullString(N: number): string | null {
        return null;
    }
    

    /**
    * RecvString is similar to RecvFullString but does not guarantee full read, instead
    * it creates a buffer of N bytes (capped at 8MB, the RecvFull limit) and returns whatever is returned by the connection
    * for reading headers or initial bytes from the server this is usually used.
    * for reading a fixed number of already known bytes (ex: body based on content-length) use RecvFullString.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * const data = conn.RecvString(1024);
    * ```
    */
    public RecvString(N: number): string | null {
        return null;
    }
    

    /**
    * RecvFullHex receives data from the connection with a timeout and returns
    * it as a lowercase hex string.
    * If N is 0,it will read all data sent by the server with 8MB limit.
    * until N bytes or timeout is reached.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * const data = conn.RecvFullHex(1024);
    * ```
    */
    public RecvFullHex(N: number): string | null {
        return null;
    }
    

    /**
    * RecvHex is similar to RecvFullHex but does not guarantee full read instead
    * it creates a buffer of N bytes (capped at 8MB, the RecvFull limit) and returns whatever is returned by the connection
    * as a lowercase hex string.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * const data = conn.RecvHex(1024);
    * ```
    */
    public RecvHex(N: number): string | null {
        return null;
    }
    

    /**
    * RecvFullHexdump is like RecvFullHex but returns a hexdump (offsets, hex
    * and printable characters), as RecvFullHex did previously.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('udp', 'acme.com:5353');
    * log(conn.RecvFullHexdump(512));
    * ```
    */
    public RecvFullHexdump(N: number): string | null {
        return null;
    }
    

    /**
    * RecvHexdump is like RecvHex but returns a hexdump (offsets, hex and
    * printable characters), as RecvHex did previously.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * log(conn.RecvHexdump(1024));
    * ```
    */
    public RecvHexdump(N: number): string | null {
        return null;
    }
    

    /**
    * UpgradeTLS starts TLS on an open connection, e.g. after a STARTTLS
    * command. All received data must have been read first.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:25');
    * conn.Expect('(?m)^220 .*\r\n');                  // greeting, through its last line
    * conn.Send('EHLO nuclei\r\n');
    * conn.Expect('(?m)^250 .*\r\n');                  // EHLO reply, through its last line
    * conn.Send('STARTTLS\r\n');
    * const reply = conn.Expect('(?m)^(\\d{3}) .*\r\n');
    * if (reply.Groups[0] !== '220') throw 'STARTTLS refused: ' + reply.Match;
    * conn.UpgradeTLS();
    * log(conn.TLSInfo().Version);
    * ```
    */
    public UpgradeTLS(...options: TLSOptions[]): void {
        return;
    }
    

    /**
    * TLSInfo returns the negotiated TLS parameters and the server certificates.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.OpenTLS('tcp', 'acme.com:443');
    * const info = conn.TLSInfo();
    * log(info.Version, info.PeerCertificates[0].Subject, info.PeerCertificates[0].NotAfter);
    * ```
    */
    public TLSInfo(): TLSInfo | null {
        return null;
    }
    

}



/**
 * UDPConn is a UDP socket that can send to any address and reports where
 * each received packet came from. Create it with ListenUDP.
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const udp = net.ListenUDP();
 * udp.SendTo(query, 'acme.com:5353');
 * const reply = udp.RecvFrom(4096);
 * log(reply.Address, reply.Data.length);
 * ```
 */
export class UDPConn {
    

    // Constructor of UDPConn
    constructor() {}
    /**
    * SendTo sends one packet (Uint8Array, number[], Buffer or string) to
    * address (host:port). The host is checked against the network policy.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const udp = net.ListenUDP();
    * udp.SendTo([0x17, 0x00, 0x03, 0x2a], 'acme.com:123');
    * ```
    */
    public SendTo(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string, address: string): void {
        return;
    }
    

    /**
    * RecvFrom waits for the next packet, up to the timeout, and returns its
    * data (at most N bytes, default 65535) and the sender address.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const udp = net.ListenUDP();
    * udp.SendTo(probe, 'acme.com:161');
    * const packet = udp.RecvFrom(1500);
    * log(packet.Address);
    * ```
    */
    public RecvFrom(N: number): UDPPacket | null {
        return null;
    }
    

    /**
    * LocalAddress returns the local address of the socket as host:port.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const udp = net.ListenUDP();
    * log(udp.LocalAddress());
    * ```
    */
    public LocalAddress(): string {
        return "";
    }
    

    /**
    * SetTimeout sets the send and receive timeout in seconds.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const udp = net.ListenUDP();
    * udp.SetTimeout(2);
    * ```
    */
    public SetTimeout(seconds: number): void {
        return;
    }
    

    /**
    * SetTimeoutMs sets the send and receive timeout in milliseconds.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const udp = net.ListenUDP();
    * udp.SetTimeoutMs(250);
    * ```
    */
    public SetTimeoutMs(ms: number): void {
        return;
    }
    

    /**
    * Close closes the socket.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const udp = net.ListenUDP();
    * udp.Close();
    * ```
    */
    public Close(): void {
        return;
    }
    

}



/**
 * CertificateInfo describes an X.509 certificate.
 */
export interface CertificateInfo {
    
    Subject?: string,
    
    Issuer?: string,
    
    SerialNumber?: string,
    
    DNSNames?: string[],
    
    IPAddresses?: string[],
    
    EmailAddresses?: string[],
    
    NotBefore?: string,
    
    NotAfter?: string,
    
    SignatureAlgorithm?: string,
    
    PublicKeyAlgorithm?: string,
    
    IsCA?: boolean,
    
    /**
    * SHA256 is the certificate fingerprint as lowercase hex.
    */
    
    SHA256?: string,
    
    /**
    * PEM is the PEM encoded certificate.
    */
    
    PEM?: string,
}



/**
 * ExpectResult is the result of NetConn.Expect.
 * Strings hold one character per byte (latin1), so binary data is kept.
 */
export interface ExpectResult {
    
    /**
    * Index of the pattern that matched.
    */
    
    Index?: number,
    
    /**
    * Match is the text matched by the pattern.
    */
    
    Match?: string,
    
    /**
    * Groups are the capture groups of the pattern (empty when a group did not match).
    */
    
    Groups?: string[],
    
    /**
    * Before is the data received before the match.
    */
    
    Before?: string,
}



/**
 * FrameOptions describes where the length of a message is found and what
 * it counts, for NetConn.RecvFrame.
 */
export interface FrameOptions {
    
    /**
    * Offset is the position of the length field in the header (0).
    */
    
    Offset?: number,
    
    /**
    * HeaderSize is the number of header bytes, including the length
    * field (default Offset + the field size).
    */
    
    HeaderSize?: number,
    
    /**
    * IncludesHeader is true when the length counts the header bytes too.
    */
    
    IncludesHeader?: boolean,
    
    /**
    * Adjust is added to the length value, for lengths that count from a
    * different point than the end of the header.
    */
    
    Adjust?: number,
    
    /**
    * MaxSize is the largest accepted frame, header included (16 MiB).
    */
    
    MaxSize?: number,
    
    /**
    * Magic, when set, are the bytes every frame must start with (e.g.
    * [3, 0] for TPKT, [5] for DCE/RPC). Other data fails fast instead
    * of being read as a length.
    */
    
    Magic?: any,
}



/**
 * RaceOptions configures Race. Every field is optional.
 */
export interface RaceOptions {
    
    /**
    * Count opens this many connections when a single payload is given.
    */
    
    Count?: number,
    
    /**
    * Mode is "last-byte" (default): every payload except its last byte
    * is sent first, then all last bytes are released together. With
    * "simultaneous" whole payloads are released together once every
    * connection is open.
    */
    
    Mode?: string,
    
    /**
    * TLS wraps each connection in TLS (certificates are not verified).
    */
    
    TLS?: boolean,
    
    /**
    * ReadSize is the most bytes read for each response (default 65536).
    */
    
    ReadSize?: number,
    
    /**
    * TimeoutMs bounds connecting and reading each response (default: the scan's TCP timeout).
    */
    
    TimeoutMs?: number,
    
    /**
    * IdleMs stops reading a response once no more data arrived for
    * this long after the first bytes (default 300). Servers that keep
    * connections open (HTTP keep-alive, Redis) would otherwise be read
    * until the timeout. Set -1 to read until the server closes.
    */
    
    IdleMs?: number,
}



/**
 * RaceResult is the outcome of one connection opened by Race.
 */
export interface RaceResult {
    
    /**
    * Index is the position of the payload (or connection) this result belongs to.
    */
    
    Index?: number,
    
    /**
    * Data is the response received, empty when none.
    */
    
    Data?: any,
    
    /**
    * Error describes a connection, send or read failure; empty on success.
    */
    
    Error?: string,
    
    /**
    * SentMs is when the final bytes were written, in ms after the release.
    */
    
    SentMs?: number,
    
    /**
    * FirstByteMs is when the first response byte arrived, in ms after the release (-1 when none).
    */
    
    FirstByteMs?: number,
}



/**
 * TLSInfo describes a TLS connection.
 */
export interface TLSInfo {
    
    /**
    * Version is the negotiated version, e.g. "TLS 1.3".
    */
    
    Version?: string,
    
    /**
    * CipherSuite is the negotiated cipher suite name.
    */
    
    CipherSuite?: string,
    
    /**
    * ALPN is the negotiated application protocol, empty when none.
    */
    
    ALPN?: string,
    
    /**
    * ServerName is the server name sent by the client.
    */
    
    ServerName?: string,
    
    /**
    * Resumed reports whether the session was resumed.
    */
    
    Resumed?: boolean,
    
    /**
    * PeerCertificates is the certificate chain sent by the server, leaf first.
    */
    
    PeerCertificates?: CertificateInfo[],
}



/**
 * TLSOptions configures OpenTLS, OpenTLSWithOptions and UpgradeTLS.
 * Every field is optional.
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.OpenTLSWithOptions('tcp', 'acme.com:443', {ALPN: ['h2'], MaxVersion: 'tls12'});
 * log(conn.NegotiatedProtocol());
 * ```
 */
export interface TLSOptions {
    
    /**
    * ServerName overrides the SNI sent in the ClientHello. Empty uses
    * the host part of the address when that is a hostname.
    */
    
    ServerName?: string,
    
    /**
    * ALPN is the list of protocols offered in the ALPN extension, in
    * order of preference (e.g. ['h2', 'http/1.1']). Empty sends no ALPN.
    */
    
    ALPN?: string[],
    
    /**
    * MinVersion is the lowest TLS version to accept: "1.0", "1.1", "1.2"
    * or "1.3" (tls10 to tls13 also work). Empty defaults to 1.0.
    */
    
    MinVersion?: string,
    
    /**
    * MaxVersion is the highest TLS version to offer: "1.0", "1.1", "1.2"
    * or "1.3" (tls10 to tls13 also work). Empty uses the Go default (1.3).
    */
    
    MaxVersion?: string,
    
    /**
    * VerifyCertificate enables certificate verification (off by default).
    */
    
    VerifyCertificate?: boolean,
    
    /**
    * ClientCertificate is a PEM certificate to present to the server.
    */
    
    ClientCertificate?: string,
    
    /**
    * ClientKey is the PEM private key for ClientCertificate.
    */
    
    ClientKey?: string,
}



/**
 * UDPPacket is a packet received by UDPConn.RecvFrom.
 */
export interface UDPPacket {
    
    /**
    * Data is the packet payload.
    */
    
    Data?: any,
    
    /**
    * Address is the sender as host:port.
    */
    
    Address?: string,
}

