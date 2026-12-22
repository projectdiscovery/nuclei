

/**
 * CheckLogin connects to an FTP server and tests authentication with the given credentials.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const ok = ftp.CheckLogin('ftp.example.com', 21, 'admin', 'password');
 * log(ok);
 * ```
 */
export function CheckLogin(ctx: any, host: string, port: number, username: string): boolean | null {
    return null;
}



/**
 * GrabBanner connects to an FTP server and returns its 220 greeting banner.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const banner = ftp.GrabBanner('ftp.example.com', 21);
 * log(banner);
 * ```
 */
export function GrabBanner(ctx: any, host: string, port: number): string | null {
    return null;
}



/**
 * IsAnonymousAllowed checks whether an FTP server permits anonymous login.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const allowed = ftp.IsAnonymousAllowed('ftp.example.com', 21);
 * log(allowed);
 * ```
 */
export function IsAnonymousAllowed(ctx: any, host: string, port: number): boolean | null {
    return null;
}



/**
 * IsFTP checks whether the target host:port is running an FTP service.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const isFtp = ftp.IsFTP('ftp.example.com', 21);
 * log(isFtp);
 * ```
 */
export function IsFTP(ctx: any, host: string, port: number): boolean | null {
    return null;
}



/**
 * Client is an FTP/FTPS client for checking FTP banners, anonymous access, authentication, and server capabilities.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const client = new ftp.Client();
 * const res = client.Connect('ftp.example.com', 21);
 * if (res.Success && client.Login('anonymous', 'anonymous@example.com')) {
 *     const feats = client.Features();
 *     log(feats);
 * }
 * client.Close();
 * ```
 */
export class Client {
    

    // Constructor of Client
    constructor() {}
    /**
    * Connect establishes a connection to an FTP/FTPS server and reads its greeting banner.
    * @example
    * ```javascript
    * const ftp = require('nuclei/ftp');
    * const client = new ftp.Client();
    * const res = client.Connect('ftp.example.com', 21);
    * log(res.Success, res.Banner);
    * ```
    */
    public Connect(ctx: any, host: string, port: number, opts: any): ConnectResult | null {
        return null;
    }
    

    /**
    * Login authenticates to the connected FTP server using USER and PASS.
    * @example
    * ```javascript
    * const ftp = require('nuclei/ftp');
    * const client = new ftp.Client();
    * client.Connect('ftp.example.com', 21);
    * const ok = client.Login('anonymous', 'anonymous@example.com');
    * log(ok);
    * ```
    */
    public Login(ctx: any, username: string): boolean | null {
        return null;
    }
    

    /**
    * Features queries the server's supported extensions using the FEAT command (RFC 2389).
    * @example
    * ```javascript
    * const ftp = require('nuclei/ftp');
    * const client = new ftp.Client();
    * client.Connect('ftp.example.com', 21);
    * const feats = client.Features();
    * log(feats);
    * ```
    */
    public Features(ctx: any): string[] | null {
        return null;
    }
    

    /**
    * Syst queries the server's operating system type using the SYST command.
    * @example
    * ```javascript
    * const ftp = require('nuclei/ftp');
    * const client = new ftp.Client();
    * client.Connect('ftp.example.com', 21);
    * const sys = client.Syst();
    * log(sys);
    * ```
    */
    public Syst(ctx: any): string | null {
        return null;
    }
    

    /**
    * Command sends a single raw FTP command and returns the parsed reply.
    * @example
    * ```javascript
    * const ftp = require('nuclei/ftp');
    * const client = new ftp.Client();
    * client.Connect('ftp.example.com', 21);
    * const res = client.Command('STAT');
    * log(res.Code, res.Message);
    * ```
    */
    public Command(ctx: any, cmd: string): ConnectResult | null {
        return null;
    }
    

    /**
    * Close sends QUIT best-effort and closes the underlying FTP connection.
    * @example
    * ```javascript
    * const ftp = require('nuclei/ftp');
    * const client = new ftp.Client();
    * client.Connect('ftp.example.com', 21);
    * client.Close();
    * ```
    */
    public Close(): void {
        return;
    }
    

}



/**
 * ConnectOptions contains connection options for an FTP server.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const opts = new ftp.ConnectOptions();
 * opts.StartTLS = true;
 * opts.Timeout = 5;
 * ```
 */
export interface ConnectOptions {
    
    TLS?: boolean,
    
    StartTLS?: boolean,
    
    InsecureSkipVerify?: boolean,
    
    Timeout?: number,
}



/**
 * ConnectResult is the response returned by an FTP connection or command.
 * @example
 * ```javascript
 * const ftp = require('nuclei/ftp');
 * const client = new ftp.Client();
 * const res = client.Connect('ftp.example.com', 21);
 * log(res.Success, res.Code, res.Banner);
 * ```
 */
export interface ConnectResult {
    
    Success?: boolean,
    
    Code?: number,
    
    Banner?: string,
    
    Message?: string,
    
    TLSEnabled?: boolean,
}

