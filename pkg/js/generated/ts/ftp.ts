
/**
 * FTPResponse is the reply to a single FTP command.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const client = new ftp.Client('acme.com', 21);
 * const response = client.IsFTP();
 * log(toJSON(response));
 * ```
 */
export class FTPResponse {
    public IsFTP: boolean;
    public Banner: string;
    public Code: number;
}

/**
 * FTPLoginResponse is the outcome of a login attempt.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const client = new ftp.Client('acme.com', 21);
 * const login = client.Login('anonymous', 'anonymous@');
 * log(toJSON(login));
 * ```
 */
export class FTPLoginResponse {
    public Success: boolean;
    public Code: number;
    public Message: string;
    public Banner: string;
    public TLS: boolean;
}

/**
 * Client is a client for an FTP or FTPS server.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const client = new ftp.Client('acme.com', 21);
 * ```
 */
export class Client {

    // Constructor of Client
    constructor(public host: string, public port: string | number) {}

    /**
     * IsFTP checks whether the host answers with an FTP greeting.
     * @example
     * ```javascript
     * const ftp = require('nuclei/ftp');
     * const client = new ftp.Client('acme.com', 21);
     * const response = client.IsFTP();
     * log(toJSON(response));
     * ```
     */
    public IsFTP(): FTPResponse | null {
        return null;
    }

    /**
     * Login logs in with the given credentials over plain FTP.
     * @example
     * ```javascript
     * const ftp = require('nuclei/ftp');
     * const client = new ftp.Client('acme.com', 21);
     * const login = client.Login('anonymous', 'anonymous@');
     * log(toJSON(login));
     * ```
     */
    public Login(user: string, password: string): FTPLoginResponse | null {
        return null;
    }

    /**
     * LoginTLS logs in over FTPS. With implicit set the connection is TLS from the
     * first byte, as on port 990; otherwise it starts plain and is upgraded with
     * AUTH TLS, as on port 21.
     * @example
     * ```javascript
     * const ftp = require('nuclei/ftp');
     * const client = new ftp.Client('acme.com', 990);
     * const login = client.LoginTLS('anonymous', 'anonymous@', true);
     * log(toJSON(login));
     * ```
     */
    public LoginTLS(user: string, password: string, implicit: boolean): FTPLoginResponse | null {
        return null;
    }
}
