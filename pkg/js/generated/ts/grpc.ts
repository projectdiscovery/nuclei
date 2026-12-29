

/**
 * Client is a gRPC client for nuclei JS templates backed by grpcurl.
 * @example
 * ```javascript
 * const grpc = require('nuclei/grpc');
 * const client = new grpc.Client('grpc.acme.com:443');
 * const resp = client.Invoke('grpc.health.v1.Health/Check', '{}');
 * ```
 */
export class Client {
    

    
    /**
    * Target is the gRPC endpoint in host:port form.
    */
    
    public Target?: string;
    

    // Constructor of Client
    constructor(public target: string, public options?: Options ) {}
    

    /**
    * Connect eagerly establishes the connection and descriptor source. It is
    * optional; other methods connect on demand.
    * @example
    * ```javascript
    * const grpc = require('nuclei/grpc');
    * const client = new grpc.Client('grpc.acme.com:443');
    * client.Connect();
    * ```
    */
    public Connect(): boolean {
        return false;
    }
    

    /**
    * ListServices returns the fully-qualified names of all services exposed by the
    * target (via reflection) or defined in the configured protoset.
    * @example
    * ```javascript
    * const grpc = require('nuclei/grpc');
    * const client = new grpc.Client('grpc.acme.com:443');
    * const services = client.ListServices();
    * ```
    */
    public ListServices(): string[] {
        return [];
    }
    

    /**
    * ListMethods returns the fully-qualified method names of the given service.
    * @example
    * ```javascript
    * const grpc = require('nuclei/grpc');
    * const client = new grpc.Client('grpc.acme.com:443');
    * const methods = client.ListMethods('grpc.health.v1.Health');
    * ```
    */
    public ListMethods(service: string): string[] {
        return [];
    }
    

    /**
    * DescribeSymbol returns the textual descriptor of a fully-qualified symbol
    * (service, method or message type).
    * @example
    * ```javascript
    * const grpc = require('nuclei/grpc');
    * const client = new grpc.Client('grpc.acme.com:443');
    * const text = client.DescribeSymbol('grpc.health.v1.Health');
    * ```
    */
    public DescribeSymbol(symbol: string): string {
        return "";
    }
    

    /**
    * Invoke calls a unary gRPC method with a JSON request and returns the JSON
    * response. The method must be in 'package.Service/Method' or
    * 'package.Service.Method' form. An empty message is treated as '{}'.
    * @example
    * ```javascript
    * const grpc = require('nuclei/grpc');
    * const client = new grpc.Client('grpc.acme.com:443');
    * const resp = client.Invoke('grpc.health.v1.Health/Check', '{"service":""}');
    * ```
    */
    public Invoke(method: string, message: string): string {
        return "";
    }
    

    /**
    * InvokeWithHeaders behaves like Invoke but also sends the given request
    * metadata. Each header must be in 'key: value' form.
    * @example
    * ```javascript
    * const grpc = require('nuclei/grpc');
    * const client = new grpc.Client('grpc.acme.com:443');
    * const resp = client.InvokeWithHeaders('acme.v1.Svc/Get', '{}', ['authorization: Bearer x']);
    * ```
    */
    public InvokeWithHeaders(method: string, message: string, headers: string[]): string {
        return "";
    }
    

    /**
    * Close releases the connection and any descriptor source resources.
    * @example
    * ```javascript
    * const grpc = require('nuclei/grpc');
    * const client = new grpc.Client('grpc.acme.com:443');
    * client.Close();
    * ```
    */
    public Close(): boolean {
        return false;
    }
    

}



/**
 * Options configures a gRPC Client. All fields are optional; the zero value
 * connects over TLS using the target host as the server name and resolves
 * the schema via server reflection.
 * @example
 * ```javascript
 * const grpc = require('nuclei/grpc');
 * const opts = new grpc.Options();
 * opts.Plaintext = true;
 * opts.TimeoutSeconds = 10;
 * const client = new grpc.Client('grpc.acme.com:443', opts);
 * ```
 */
export interface Options {
    
    /**
    * Plaintext disables TLS and uses cleartext HTTP/2 (h2c).
    */
    
    Plaintext?: boolean,
    
    /**
    * InsecureSkipVerify disables TLS certificate verification.
    */
    
    InsecureSkipVerify?: boolean,
    
    /**
    * ServerName overrides the TLS SNI / certificate server name.
    */
    
    ServerName?: string,
    
    /**
    * TimeoutSeconds is the per-call timeout. 0 means no explicit timeout.
    */
    
    TimeoutSeconds?: number,
    
    /**
    * ProtosetFile is the path to a compiled FileDescriptorSet (protoset).
    * When set, server reflection is not used. The file is read through the
    * local-file-access allowlist.
    */
    
    ProtosetFile?: string,
    
    /**
    * MaxRecvMsgSize overrides the maximum received message size in bytes.
    */
    
    MaxRecvMsgSize?: number,
}

