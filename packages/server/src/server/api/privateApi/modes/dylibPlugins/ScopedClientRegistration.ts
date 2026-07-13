import { EventEmitter } from "events";

export type PrivateApiClientRegistration = {
    process?: string;
};

export function attachScopedClientRegistration(
    emitter: Pick<EventEmitter, "on" | "removeListener">,
    expectedProcess: string,
    onRegistered: (info: PrivateApiClientRegistration) => void
): () => void {
    let isAttached = true;

    const detach = () => {
        if (!isAttached) return;
        isAttached = false;
        emitter.removeListener("client-registered", listener);
    };

    const listener = (info: PrivateApiClientRegistration) => {
        if (info?.process !== expectedProcess) return;
        detach();
        onRegistered(info);
    };

    emitter.on("client-registered", listener);
    return detach;
}
