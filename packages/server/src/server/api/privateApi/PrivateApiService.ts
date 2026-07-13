import * as os from "os";
import * as net from "net";
import { Sema } from "async-sema";
import { clamp, isEmpty, isNotEmpty } from "@server/helpers/utils";
import { TransactionPromise, TransactionResult } from "@server/managers/transactionManager/transactionPromise";
import { TransactionManager } from "@server/managers/transactionManager";

import { MAX_PORT, MIN_PORT } from "./Constants";
import { PrivateApiEventHandler, dispatchPrivateApiEvent } from "./eventHandlers";
import { PrivateApiTypingEventHandler } from "./eventHandlers/PrivateApiTypingEventHandler";
import { PrivateApiMessage } from "./apis/PrivateApiMessage";
import { PrivateApiChat } from "./apis/PrivateApiChat";
import { PrivateApiHandle } from "./apis/PrivateApiHandle";
import { PrivateApiAttachment } from "./apis/PrivateApiAttachment";
import { PrivateApiMode, PrivateApiModeConstructor } from "./modes";
import { ProcessDylibMode } from "./modes/ProcessDylibMode";
import { PrivateApiPingEventHandler } from "./eventHandlers/PrivateApiPingEventHandler";
import { PrivateApiFindMy } from "./apis/PrivateApiFindMy";
import { PrivateApiAddressEventHandler } from "./eventHandlers/PrivateApiAddressEventHandler";
import { PrivateApiFaceTimeStatusHandler } from "./eventHandlers/PrivateApiFaceTimeStatusHandler";
import { PrivateApiCloud } from "./apis/PrivateApiCloud";
import { PrivateApiFaceTime } from "./apis/PrivateApiFaceTime";
import { PrivateApiFindMyEventHandler } from "./eventHandlers/PrivateApiFindMyEventHandler";
import { Socket } from "../types";
import { v4 } from "uuid";
import { Loggable } from "../../lib/logging/Loggable";
import { assertPrivateApiFrameWithinLimit, sanitizePrivateApiError } from "@server/api/security/G002Security";
import {
    PRIVATE_API_AUTH_ACTION,
    PrivateApiFrameDecoder,
    constantTimeSecretEqual,
    generatePrivateApiHandshakeSecret
} from "@server/api/security/PrivateApiSocketSecurity";
import { PRIVATE_API_MESSAGES_PROCESS, selectPrivateApiClient } from "./PrivateApiClientRouting";
import { rejectPrivateApiTransactionFromFrame } from "./PrivateApiPartialMutationError";

// We only want to allow one write at a time
const writeLock = new Sema(1);

export class PrivateApiService extends Loggable {
    tag = "PrivateApiService";

    server: net.Server;

    clients: Socket[] = [];

    activeClients: Record<string, Socket> = {};

    restartCounter = 0;

    transactionManager: TransactionManager;

    eventHandlers: PrivateApiEventHandler[];

    mode: PrivateApiMode;

    modeType: PrivateApiModeConstructor;

    private handshakeSecrets = new Map<string, string>();

    private frameDecoders = new WeakMap<net.Socket, PrivateApiFrameDecoder>();

    private authenticatedProcesses = new WeakMap<net.Socket, string>();

    static get port(): number {
        return clamp(MIN_PORT + os.userInfo().uid - 501, MIN_PORT, MAX_PORT);
    }

    // Backwards compatibility getter.
    // Eventually, we probably want to remove this alias
    get helper(): boolean {
        return this.clients.length > 0;
    }

    get message(): PrivateApiMessage {
        return new PrivateApiMessage(this);
    }

    get chat(): PrivateApiChat {
        return new PrivateApiChat(this);
    }

    get handle(): PrivateApiHandle {
        return new PrivateApiHandle(this);
    }

    get attachment(): PrivateApiAttachment {
        return new PrivateApiAttachment(this);
    }

    get findmy(): PrivateApiFindMy {
        return new PrivateApiFindMy(this);
    }

    get cloud(): PrivateApiCloud {
        return new PrivateApiCloud(this);
    }

    get facetime(): PrivateApiFaceTime {
        return new PrivateApiFaceTime(this);
    }

    constructor() {
        super();
        this.restartCounter = 0;
        this.transactionManager = new TransactionManager();

        // Register the event handlers
        this.eventHandlers = [
            new PrivateApiTypingEventHandler(),
            new PrivateApiPingEventHandler(),
            new PrivateApiAddressEventHandler(),
            new PrivateApiFaceTimeStatusHandler(),
            new PrivateApiFindMyEventHandler()
        ];
    }

    async start(): Promise<void> {
        this.handshakeSecrets = new Map<string, string>();

        // Configure & start the listener
        this.log.debug("Starting Private API Helper Services...");
        await this.configureServer();

        // we need to get the port to open the server on (to allow multiple users to use the bundle)
        // we'll base this off the users uid (a unique id for each user, starting from 501)
        // we'll subtract 501 to get an id starting at 0, incremented for each user
        // then we add this to the base port to get a unique port for the socket
        this.log.info(`Starting socket server on port ${PrivateApiService.port}`);
        this.server.listen(PrivateApiService.port, "localhost", 511, () => {
            this.restartCounter = 0;
        });

        await this.startPerMode();
    }

    issueHandshakeSecret(process: string): string {
        if (!process) throw new Error("Private API Helper process is unavailable");
        const secret = generatePrivateApiHandshakeSecret();
        this.handshakeSecrets.set(process, secret);
        return secret;
    }

    async startPerMode(): Promise<void> {
        try {
            const mode = "process-dylib";
            if (mode === "process-dylib") {
                this.modeType = ProcessDylibMode;
            } else {
                this.log.info(`Invalid Private API mode: ${mode}`);
                return;
            }

            await this.modeType.install();
            this.mode = new this.modeType();
            await this.mode.start();
        } catch (ex: any) {
            this.log.error(`Failed to start Private API: ${ex?.message ?? String(ex)}`);
            return;
        }
    }

    private getProcessByClientId(socketId: string): string | null {
        for (const key of Object.keys(this.activeClients)) {
            if (this.activeClients[key].id === socketId) {
                return key;
            }
        }

        return null;
    }

    registerClient(process: string, socket: Socket) {
        if (this.authenticatedProcesses.get(socket) !== process) {
            this.log.warn("Rejected Private API process registration mismatch");
            socket.destroy();
            return;
        }
        this.activeClients[process] = socket;
        this.emit("client-registered", { process, socket });
    }

    addClient(client: Socket) {
        this.clients.push(client);
        this.log.info(`Added socket client (Total: ${this.clients.length})`);
    }

    removeClient(client: Socket) {
        const proc = this.getProcessByClientId(client.id);
        this.log.debug(`Private API Helper (${proc ?? "Anonymous"}) disconnected!`);

        const idx = this.clients.indexOf(client);
        if (idx !== -1) {
            this.clients.splice(idx, 1);
            this.log.info(`Removed socket client (Total: ${this.clients.length})`);
        }

        if (proc) {
            delete this.activeClients[proc];
        }
    }

    async configureServer(): Promise<void> {
        return new Promise<void>((resolve, _) => {
            this.server = net.createServer((client: net.Socket) => {
                // Apply a UUID to the connection
                const socketId = v4();
                const socket = client as Socket;
                socket.setDefaultEncoding("utf8");
                socket.id = socketId;

                this.frameDecoders.set(socket, new PrivateApiFrameDecoder());
                this.setupListeners(socket);

                socket.on("close", hadError => {
                    this.log.debug(`Socket Closed (${socketId}). Had Error: ${hadError}`);
                    this.removeClient(socket);
                });

                socket.on("end", () => {
                    this.log.debug(`Socket Ended by Client (${socketId})`);
                });

                socket.on("error", err => {
                    this.log.debug("An error occured in a BlueBubbles Private API Helper connection! Closing...");
                    this.log.debug(String(err));
                    socket.destroy();
                });
            });

            this.server.on("error", err => {
                this.log.warn("An error occured in the TCP Socket! Restarting");
                this.log.warn(err.toString());

                if (this.restartCounter <= 5) {
                    this.restartCounter += 1;
                    this.restart();
                } else {
                    this.log.info("Max restart count reached for Private API listener...");
                    this.stop();
                }
            });

            resolve();
        });
    }

    async onEvent(eventRaw: string, socket: Socket): Promise<void> {
        if (eventRaw == null) {
            this.log.info(`Received null data from BlueBubblesHelper!`);
            return;
        }

        // Data can contain multiple events, each split by the demiliter (\n)
        const eventData: string[] = String(eventRaw).split("\n");
        const uniqueEvents = [...new Set(eventData)];
        for (const event of uniqueEvents) {
            if (!event || event.trim().length === 0) continue;
            if (event == null) {
                this.log.info(`Failed to decode null BlueBubblesHelper data!`);
                continue;
            }

            let data;

            // Handle in a timeout so that we handle each event asyncronously
            try {
                data = JSON.parse(event);
            } catch (e) {
                const errorMessage = sanitizePrivateApiError(e instanceof Error ? e.message : e);
                const eventBytes = Buffer.byteLength(event, "utf8");
                this.log.info(`Failed to decode BlueBubblesHelper data bytes=${eventBytes} ${errorMessage}`);
                return;
            }

            if (data == null) {
                this.log.warn("BlueBubblesHelper sent null data");
                return;
            }

            if (data.transactionId) {
                try {
                    // Resolve the promise from the transaction manager
                    const transaction = this.transactionManager.find(data.transactionId);
                    if (transaction) {
                        const authenticatedProcess = this.authenticatedProcesses.get(socket);
                        if (!authenticatedProcess || !transaction.acceptsResponse(socket.id, authenticatedProcess)) {
                            this.log.warn("Rejected Private API transaction response from unexpected client");
                            return;
                        }
                        if (isNotEmpty(data?.error ?? "")) {
                            const errorMessage = sanitizePrivateApiError(data.error);
                            rejectPrivateApiTransactionFromFrame(transaction, {
                                ...data,
                                error: errorMessage
                            });
                        } else {
                            const result = this.readTransactionData(data);
                            transaction.resolve(data.identifier, result);
                        }
                    }
                } catch (ex: any) {
                    this.log.info(`Failed to handle transaction! Error: ${sanitizePrivateApiError(ex?.message ?? ex)}`);
                }
            } else if (data.event) {
                try {
                    const authenticatedProcess = this.authenticatedProcesses.get(socket);
                    const dispatchResult = await dispatchPrivateApiEvent(
                        this.eventHandlers,
                        data,
                        socket,
                        authenticatedProcess
                    );
                    if (dispatchResult === "rejected") {
                        const eventName = sanitizePrivateApiError(data.event, 128);
                        this.log.warn(`Rejected Private API event '${eventName}' from unexpected client`);
                    }
                } catch (ex: any) {
                    const eventName = sanitizePrivateApiError(data.event, 128);
                    const errorMessage = sanitizePrivateApiError(ex?.message ?? ex);
                    this.log.info(`Failed to handle event, '${eventName}'! Error: ${errorMessage}`);
                }
            }
        }
    }

    setupListeners(socket: net.Socket) {
        socket.on("data", event => {
            void this.onSocketData(socket as Socket, event);
        });
    }

    private authenticateClient(socket: Socket, frame: string): boolean {
        let data: NodeJS.Dict<any>;
        try {
            data = JSON.parse(frame);
        } catch {
            return false;
        }

        const process = typeof data?.process === "string" ? data.process : "";
        const expectedSecret = this.handshakeSecrets.get(process);
        if (data?.action !== PRIVATE_API_AUTH_ACTION || !expectedSecret) return false;
        if (!constantTimeSecretEqual(expectedSecret, data?.secret)) return false;
        this.authenticatedProcesses.set(socket, process);
        return true;
    }

    private async onSocketData(socket: Socket, chunk: Buffer | string): Promise<void> {
        const decoder = this.frameDecoders.get(socket);
        if (!decoder) {
            socket.destroy();
            return;
        }

        let frames: string[];
        try {
            frames = decoder.push(chunk);
        } catch {
            this.log.warn("Rejected oversized Private API socket frame");
            socket.destroy();
            return;
        }

        for (const frame of frames) {
            if (!this.clients.includes(socket)) {
                if (!this.authenticateClient(socket, frame)) {
                    this.log.warn("Rejected unauthenticated Private API socket client");
                    socket.destroy();
                    return;
                }
                this.addClient(socket);
                this.log.info("Authenticated Private API Helper connected");
                continue;
            }

            await this.onEvent(frame, socket);
        }
    }

    private readTransactionData(response: NodeJS.Dict<any>) {
        // If there is a non-empty data key, return that
        if (isNotEmpty(response?.data)) return response.data;

        // Otherwise, strip the "standard" keys and return the rest as the data
        const data = { ...response };
        const stripKeys = ["transactionId", "error", "identifier"];
        for (const key of stripKeys) {
            if (Object.keys(data).includes(key)) {
                delete data[key];
            }
        }

        // Return null if there is no data
        if (isEmpty(data)) return null;
        return data;
    }

    async writeData(
        action: string,
        data: NodeJS.Dict<any>,
        transaction?: TransactionPromise,
        targetProcess = PRIVATE_API_MESSAGES_PROCESS
    ): Promise<TransactionResult> {
        const msg = "Failed to send request to Private API!";
        await writeLock.acquire();

        try {
            const request: NodeJS.Dict<any> = { action, data };
            if (transaction) request.transactionId = transaction.transactionId;
            const frame = `${JSON.stringify(request)}\n`;
            assertPrivateApiFrameWithinLimit(frame);

            if (transaction) {
                transaction.bindProcess(targetProcess);
                this.transactionManager.add(transaction);
            }
            const success = await this.writeToClients(frame, targetProcess, transaction);
            if (!success) throw new Error("Private API socket write failed");

            // If we have a transaction, wait until the transaction is fulfilled to return
            if (transaction) {
                return transaction.promise;
            }
        } catch (ex: any) {
            const errorMessage = sanitizePrivateApiError(ex?.message ?? ex);
            this.log.debug(`${msg} ${errorMessage}`);
            if (transaction && !transaction.isResolved) {
                transaction.reject(errorMessage);
                return transaction.promise;
            }
        } finally {
            // Release the lock after a short delay.
            // This gives the other side a chance to process the data.
            setTimeout(() => writeLock.release(), 200);
        }

        return null;
    }

    private async writeToClients(
        data: string,
        targetProcess: string,
        transaction?: TransactionPromise
    ): Promise<boolean> {
        assertPrivateApiFrameWithinLimit(data);
        const client = selectPrivateApiClient(this.activeClients, targetProcess);
        if (!client) return false;

        try {
            if (transaction) transaction.bindSocket(client.id);
            await this.writeToClient(client, data);
            return true;
        } catch {
            if (transaction) transaction.unbindSocket(client.id);
            return false;
        }
    }

    private async writeToClient(client: net.Socket, data: string): Promise<void> {
        assertPrivateApiFrameWithinLimit(data);
        return new Promise((resolve, reject) => {
            client.write(data, (err: Error) => {
                if (err) {
                    this.log.info(`Socket write error: ${sanitizePrivateApiError(err?.message ?? err)}`);
                    reject(err);
                } else {
                    resolve();
                }
            });
        });
    }

    destroySocketClients() {
        for (const client of this.clients) {
            if (client.destroyed) continue;
            client.destroy();
        }

        this.clients = [];
    }

    async restart(): Promise<void> {
        await this.stop();
        await this.start();
    }

    async stop() {
        this.log.info(`Stopping Private API Helper...`);

        try {
            this.destroySocketClients();
        } catch (ex: any) {
            this.log.debug(`Failed to stop Private API Helpers! Error: ${ex.toString()}`);
        }

        try {
            if (this.server && this.server.listening) {
                this.server.removeAllListeners();
                this.server.close();
                this.server = null;
            }
        } catch (ex: any) {
            this.log.debug(`Failed to stop Private API Helper! Error: ${ex.toString()}`);
        }

        await this.mode?.stop();
        this.handshakeSecrets = new Map<string, string>();
        this.frameDecoders = new WeakMap<net.Socket, PrivateApiFrameDecoder>();
        this.authenticatedProcesses = new WeakMap<net.Socket, string>();
        this.log.info(`Private API Helper Stopped...`);
    }
}
