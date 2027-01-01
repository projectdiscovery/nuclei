

/**
 * Client is a WebSocket client for nuclei JS templates.
 * @example
 * ```javascript
 * const websocket = require('nuclei/websocket');
 * const client = new websocket.Client('ws://acme.com/socket');
 * client.Send('hello');
 * const reply = client.Receive();
 * client.Close();
 * ```
 */
export class Client {
    

    
    /**
    * URL is the ws:// or wss:// endpoint.
    */
    
    public URL?: string;
    

    
    /**
    * Protocol is the subprotocol the server accepted, set after connecting.
    */
    
    public Protocol?: string;
    

    
    /**
    * ResponseHeaders are the handshake response headers, set after connecting.
    * Upgrade, Connection and Sec-WebSocket-* headers are validated by the
    * handshake and not included; Protocol holds the negotiated subprotocol.
    */
    
    public ResponseHeaders?: Record<string, string>;
    

    // Constructor of Client
    constructor(public url: string, public options?: Options ) {}
    

    /**
    * Connect performs the opening handshake. It is optional; Send and Receive
    * connect on demand.
    * @example
    * ```javascript
    * const websocket = require('nuclei/websocket');
    * const client = new websocket.Client('ws://acme.com/socket');
    * client.Connect();
    * log(client.Protocol);
    * ```
    */
    public Connect(): void {
        return;
    }
    

    /**
    * Send sends a text message.
    * @example
    * ```javascript
    * const websocket = require('nuclei/websocket');
    * const client = new websocket.Client('ws://acme.com/socket');
    * client.Send('hello');
    * ```
    */
    public Send(data: string): void {
        return;
    }
    

    /**
    * SendHex sends a binary message given as hex.
    * @example
    * ```javascript
    * const websocket = require('nuclei/websocket');
    * const client = new websocket.Client('ws://acme.com/socket');
    * client.SendHex('68656c6c6f');
    * ```
    */
    public SendHex(data: string): void {
        return;
    }
    

    /**
    * SendBinary sends a binary message (Uint8Array, number[], ArrayBuffer,
    * Buffer or string).
    * @example
    * ```javascript
    * const websocket = require('nuclei/websocket');
    * const client = new websocket.Client('ws://acme.com/socket');
    * client.SendBinary(new Uint8Array([0x01, 0xff]));
    * ```
    */
    public SendBinary(data: Uint8Array | ArrayBuffer | ArrayBufferView | number[] | string): void {
        return;
    }
    

    /**
    * ReceiveBytes returns the next text or binary message as a Uint8Array,
    * keeping every byte. Pings are answered automatically.
    * @example
    * ```javascript
    * const websocket = require('nuclei/websocket');
    * const client = new websocket.Client('ws://acme.com/socket');
    * const message = client.ReceiveBytes();
    * ```
    */
    public ReceiveBytes(): Uint8Array {
        return new Uint8Array(8);
    }
    

    /**
    * Receive returns the next text or binary message as a UTF-8 string (use
    * ReceiveBytes for binary data). Pings are
    * answered automatically.
    * @example
    * ```javascript
    * const websocket = require('nuclei/websocket');
    * const client = new websocket.Client('ws://acme.com/socket');
    * const message = client.Receive();
    * ```
    */
    public Receive(): string {
        return "";
    }
    

    /**
    * ReceiveHex returns the next text or binary message as hex.
    * @example
    * ```javascript
    * const websocket = require('nuclei/websocket');
    * const client = new websocket.Client('ws://acme.com/socket');
    * const message = client.ReceiveHex();
    * ```
    */
    public ReceiveHex(): string {
        return "";
    }
    

    /**
    * Close sends a close frame and closes the connection.
    * @example
    * ```javascript
    * const websocket = require('nuclei/websocket');
    * const client = new websocket.Client('ws://acme.com/socket');
    * client.Close();
    * ```
    */
    public Close(): void {
        return;
    }
    

}



/**
 * Options configures a WebSocket Client. All fields are optional.
 * @example
 * ```javascript
 * const websocket = require('nuclei/websocket');
 * const opts = new websocket.Options();
 * opts.Headers = {'Origin': 'https://acme.com'};
 * opts.Protocols = ['chat'];
 * const client = new websocket.Client('wss://acme.com/socket', opts);
 * ```
 */
export interface Options {
    
    /**
    * Headers are extra HTTP headers sent with the opening handshake.
    */
    
    Headers?: Record<string, string>,
    
    /**
    * Protocols are the subprotocols offered in the handshake, in preference order.
    */
    
    Protocols?: string[],
    
    /**
    * TimeoutSeconds bounds the handshake and each send or receive.
    * 0 uses the scan's TCP read timeout.
    */
    
    TimeoutSeconds?: number,
    
    /**
    * ServerName overrides the TLS server name for wss:// URLs.
    */
    
    ServerName?: string,
}

