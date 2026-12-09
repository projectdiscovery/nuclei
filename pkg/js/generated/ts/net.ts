

/**
 * Open opens a new connection to the address with a timeout.
 * supported protocols: tcp, udp
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.Open('tcp', 'acme.com:80');
 * ```
 */
export function Open(protocol: string): NetConn | null {
    return null;
}



/**
 * Open opens a new connection to the address with a timeout.
 * supported protocols: tcp, udp
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.OpenTLS('tcp', 'acme.com:443');
 * ```
 */
export function OpenTLS(protocol: string): NetConn | null {
    return null;
}



/**
 * OpenTLSWithOptions opens a new TLS connection to the address using the
 * given ALPN protocols, TLS version range and SNI.
 * Use NegotiatedProtocol, TLSVersion and CipherSuite on the returned
 * connection to inspect what the server selected.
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
    * SendArray sends array data to connection
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.SendArray(['hello', 'world']);
    * ```
    */
    public SendArray(data: any): void {
        return;
    }
    

    /**
    * SendHex sends hex data to connection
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
    * Send sends data to the connection with a timeout.
    * @example
    * ```javascript
    * const net = require('nuclei/net');
    * const conn = net.Open('tcp', 'acme.com:80');
    * conn.Send('hello');
    * ```
    */
    public Send(data: string): void {
        return;
    }
    

    /**
    * RecvFull receives data from the connection with a timeout.
    * If N is 0, it will read all data sent by the server with 8MB limit.
    * it tries to read until N bytes or timeout is reached.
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
    * When a read returns data together with an error (e.g. the server closed
    * the connection right after its last bytes), the data is returned first
    * and the error is returned by the next call.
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
    * output is returned as a string.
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
    * Like Recv, data that arrives with a read error is returned first and
    * the error is returned by the next call.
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
    * RecvFullHex receives data from the connection with a timeout
    * in hex format.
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
    * for reading headers or initial bytes from the server this is usually used.
    * for reading a fixed number of already known bytes (ex: body based on content-length) use RecvFull.
    * Like Recv, data that arrives with a read error is returned first and
    * the error is returned by the next call.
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
    

}



/**
 * TLSOptions configures OpenTLSWithOptions. All fields are optional.
 * @example
 * ```javascript
 * const net = require('nuclei/net');
 * const conn = net.OpenTLSWithOptions('tcp', 'acme.com:443', {ALPN: ['h2'], MaxVersion: 'tls12'});
 * log(conn.NegotiatedProtocol());
 * const opts = new net.TLSOptions();
 * opts.ALPN = ['h2'];
 * const conn2 = net.OpenTLSWithOptions('tcp', 'acme.com:443', opts);
 * ```
 */
export class TLSOptions {

    /**
    * ALPN is the list of protocols offered in the ALPN extension, in
    * order of preference (e.g. ['h2', 'http/1.1']). Empty sends no ALPN.
    */
    public ALPN?: string[];

    /**
    * MinVersion is the lowest TLS version to accept: tls10, tls11,
    * tls12 or tls13. Empty defaults to tls10.
    */
    public MinVersion?: string;

    /**
    * MaxVersion is the highest TLS version to offer: tls10, tls11,
    * tls12 or tls13. Empty uses the Go default (tls13).
    */
    public MaxVersion?: string;

    /**
    * ServerName overrides the SNI sent in the ClientHello. Empty uses
    * the host part of the address.
    */
    public ServerName?: string;

    // Constructor of TLSOptions
    constructor() {}
}

