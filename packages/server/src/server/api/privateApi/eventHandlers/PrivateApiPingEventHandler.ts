import { Server } from "@server";
import { PrivateApiEventHandler, EventData } from ".";
import { Socket } from "@server/api/types";
import { isNotEmpty } from "@server/helpers/utils";
import { Loggable } from "@server/lib/logging/Loggable";
import { PRIVATE_API_FACETIME_PROCESS, PRIVATE_API_MESSAGES_PROCESS } from "../PrivateApiClientRouting";

export class PrivateApiPingEventHandler extends Loggable implements PrivateApiEventHandler {
    tag = "PrivateApiPingEventHandler";

    types: string[] = ["ping"];

    readonly allowedProcesses = [PRIVATE_API_MESSAGES_PROCESS, PRIVATE_API_FACETIME_PROCESS] as const;

    async handle(event: EventData, socket: Socket) {
        const proc = event?.process;
        this.log.info(`Received Ping from Private API Helper via ${proc ?? "Anonymous"}!`);
        if (isNotEmpty(proc)) {
            Server().privateApi.registerClient(proc, socket);
        }
    }
}
