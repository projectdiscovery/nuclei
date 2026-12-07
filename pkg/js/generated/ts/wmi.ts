


export const Auth = undefined;

/**
 */
export class Client {
    

    // Constructor of Client
    constructor(target: string, auth: any ) {}
    

    /**
    * SetOptions updates default execution options for future client calls.
    */
    public SetOptions(opts: any): void {
        return;
    }
    

    /**
    * Command runs a Windows command line through WMI Win32_Process.Create.
    */
    public Command(command: string, opts: any): Record<string, any> {
        return new Record<string, any>();
    }
    

    /**
    * Proc runs an executable and argument string through WMI Win32_Process.Create.
    */
    public Proc(executable: string, args: string, opts: any): Record<string, any> {
        return new Record<string, any>();
    }
    

    /**
    * Call invokes a WMI class method and returns the serialized method response.
    */
    public Call(namespace: string, className: string, method: string, argsJSON: string, opts: any): Record<string, any> {
        return new Record<string, any>();
    }
    

}

