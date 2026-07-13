import * as net from "net";

export type EventData = {
    event: string;
    guid?: string;
    data?: any;
    [key: string]: any;
};

export interface PrivateApiEventHandler {
    types: string[];

    allowedProcesses: readonly string[];

    handle(data: EventData, socket: net.Socket): Promise<void>;
}

export type PrivateApiEventDispatchResult = "handled" | "rejected" | "ignored";

export async function dispatchPrivateApiEvent(
    handlers: PrivateApiEventHandler[],
    data: EventData,
    socket: net.Socket,
    authenticatedProcess: string | undefined
): Promise<PrivateApiEventDispatchResult> {
    const matchingHandlers = handlers.filter(handler => handler.types.includes(data.event));
    if (matchingHandlers.length === 0) return "ignored";
    if (
        !authenticatedProcess ||
        matchingHandlers.some(handler => !handler.allowedProcesses.includes(authenticatedProcess))
    ) {
        return "rejected";
    }

    for (const handler of matchingHandlers) {
        await handler.handle(data, socket);
    }
    return "handled";
}
