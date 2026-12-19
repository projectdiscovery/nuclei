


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
    * Demand registers and demand-runs a temporary scheduled task.
    */
    public Demand(taskName: string, executable: string, args: string, opts: any): Record<string, any> {
        return new Record<string, any>();
    }
    

    /**
    * Create registers a scheduled task and starts it according to GoExec defaults.
    */
    public Create(taskName: string, executable: string, args: string, opts: any): Record<string, any> {
        return new Record<string, any>();
    }
    

}

