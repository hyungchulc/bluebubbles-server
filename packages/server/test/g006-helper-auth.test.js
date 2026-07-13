import fs from "fs";
import path from "path";

jest.mock("@server/helpers/utils", () => ({ generateUuid: () => "g006-transaction" }));
jest.mock("@server", () => ({ Server: () => ({ log: () => undefined }) }), { virtual: true });

import {
    PRIVATE_API_AUTH_ACTION,
    PRIVATE_API_AUTH_FD_ENV,
    PRIVATE_API_MAX_FRAME_BYTES,
    PrivateApiFrameDecoder,
    constantTimeSecretEqual,
    generatePrivateApiHandshakeSecret
} from "../src/server/api/security/PrivateApiSocketSecurity";
import { attachScopedClientRegistration } from "../src/server/api/privateApi/modes/dylibPlugins/ScopedClientRegistration";
import { selectPrivateApiClient } from "../src/server/api/privateApi/PrivateApiClientRouting";
import { TransactionPromise, TransactionType } from "../src/server/managers/transactionManager/transactionPromise";
import { EventEmitter } from "events";
import { ProcessSpawner } from "../src/server/lib/ProcessSpawner";
import { dispatchPrivateApiEvent } from "../src/server/api/privateApi/eventHandlers";
import {
    PrivateApiPartialMutationError,
    rejectPrivateApiTransactionFromFrame
} from "../src/server/api/privateApi/PrivateApiPartialMutationError";
import { ErrorMiddleware } from "../src/server/api/http/api/v1/middleware/errorMiddleware";

describe("G006 Private API handshake secret", () => {
    test("generates a fresh 256-bit hex secret without weakening comparison", () => {
        const first = generatePrivateApiHandshakeSecret();
        const second = generatePrivateApiHandshakeSecret();

        expect(first).toMatch(/^[0-9a-f]{64}$/u);
        expect(second).toMatch(/^[0-9a-f]{64}$/u);
        expect(first).not.toBe(second);
        expect(constantTimeSecretEqual(first, first)).toBe(true);
        expect(constantTimeSecretEqual(first, second)).toBe(false);
        expect(constantTimeSecretEqual(first, `${first}00`)).toBe(false);
        expect(constantTimeSecretEqual(first, null)).toBe(false);
    });

    test("keeps the handshake wire and inherited-FD locator name fixed", () => {
        expect(PRIVATE_API_AUTH_ACTION).toBe("authenticate");
        expect(PRIVATE_API_AUTH_FD_ENV).toBe("BLUEBUBBLES_PRIVATE_API_SECRET_FD");
    });
});

describe("G006 inherited one-shot authentication pipe", () => {
    test("delivers exactly one secret outside argv/env and clears the parent buffer", async () => {
        const secretInput = Buffer.from("a".repeat(64), "ascii");
        const childScript = [
            "const fs = require('fs')",
            "const secret = fs.readFileSync(3, 'utf8')",
            "process.stdout.write(JSON.stringify({",
            "length: secret.length,",
            "isHex: /^[0-9a-f]{64}$/.test(secret),",
            "secretEnv: process.env.BLUEBUBBLES_PRIVATE_API_SECRET || null,",
            "argvHasSecret: process.argv.includes(secret)",
            "}))"
        ].join("\n");
        const spawner = new ProcessSpawner({
            command: process.execPath,
            args: ["-e", childScript],
            options: {
                env: {
                    ...process.env,
                    [PRIVATE_API_AUTH_FD_ENV]: "3"
                }
            },
            inheritedInput: secretInput
        });

        await spawner.execute();

        expect(JSON.parse(spawner.stdout)).toEqual({
            length: 64,
            isHex: true,
            secretEnv: null,
            argvHasSecret: false
        });
        expect(secretInput.every(value => value === 0)).toBe(true);
        expect(spawner.inheritedInput).toBeNull();
    });
});

describe("G006 scoped client registration", () => {
    test("captures a matching synchronous registration before execute returns and then detaches", () => {
        const emitter = new EventEmitter();
        const registrations = [];
        const cleanup = attachScopedClientRegistration(emitter, "com.apple.MobileSMS", info => {
            registrations.push(info.process);
        });

        emitter.emit("client-registered", { process: "com.apple.MobileSMS" });
        emitter.emit("client-registered", { process: "com.apple.MobileSMS" });

        expect(registrations).toEqual(["com.apple.MobileSMS"]);
        expect(emitter.listenerCount("client-registered")).toBe(0);
        cleanup();
        expect(emitter.listenerCount("client-registered")).toBe(0);
    });

    test("ignores other clients until retry or stop cleanup removes the listener", () => {
        const emitter = new EventEmitter();
        const callback = jest.fn();
        const cleanup = attachScopedClientRegistration(emitter, "com.apple.FaceTime", callback);

        emitter.emit("client-registered", { process: "com.apple.MobileSMS" });
        expect(callback).not.toHaveBeenCalled();
        expect(emitter.listenerCount("client-registered")).toBe(1);

        cleanup();
        cleanup();
        expect(emitter.listenerCount("client-registered")).toBe(0);
    });
});

describe("G006 bounded newline framing", () => {
    test("reassembles fragmented frames and returns each complete frame once", () => {
        const decoder = new PrivateApiFrameDecoder(64);

        expect(decoder.push(Buffer.from('{"a":'))).toEqual([]);
        expect(decoder.push(Buffer.from('1}\n{"b":2}\r\n'))).toEqual(['{"a":1}', '{"b":2}']);
        expect(decoder.bufferedBytes).toBe(0);
    });

    test("accepts an exact-limit frame and rejects an over-limit partial frame before JSON parse", () => {
        const exact = new PrivateApiFrameDecoder(8);
        expect(exact.push(Buffer.from("1234567\n"))).toEqual(["1234567"]);

        const oversized = new PrivateApiFrameDecoder(8);
        expect(() => oversized.push(Buffer.from("123456789"))).toThrow("Private API frame exceeds byte limit");
        expect(oversized.bufferedBytes).toBe(0);
    });

    test("preserves the existing three MiB protocol ceiling", () => {
        expect(PRIVATE_API_MAX_FRAME_BYTES).toBe(3 * 1024 * 1024);
    });
});

describe("G006 transaction socket binding", () => {
    test("accepts only responses from sockets bound to the transaction", () => {
        const transaction = new TransactionPromise(TransactionType.OTHER, 1000);
        transaction.bindSocket("socket-a");

        expect(transaction.isSocketBound("socket-a")).toBe(true);
        expect(transaction.isSocketBound("socket-b")).toBe(false);
        transaction.unbindSocket("socket-a");
        expect(transaction.isSocketBound("socket-a")).toBe(false);
        transaction.reject("test cleanup");
        return transaction.promise.catch(() => undefined);
    });

    test("requires both the bound socket and expected authenticated process", () => {
        const transaction = new TransactionPromise(TransactionType.MESSAGE, 1000);
        transaction.bindSocket("messages-socket");
        transaction.bindProcess("com.apple.MobileSMS");

        expect(transaction.acceptsResponse("messages-socket", "com.apple.MobileSMS")).toBe(true);
        expect(transaction.acceptsResponse("messages-socket", "com.apple.FaceTime")).toBe(false);
        expect(transaction.acceptsResponse("facetime-socket", "com.apple.MobileSMS")).toBe(false);
        transaction.reject("test cleanup");
        return transaction.promise.catch(() => undefined);
    });

    test("preserves only allowlisted partial-mutation evidence from an authenticated Helper frame", async () => {
        const transaction = new TransactionPromise(TransactionType.CHAT, 1000);
        rejectPrivateApiTransactionFromFrame(transaction, {
            transactionId: transaction.transactionId,
            error: "Exact read receipt selector failed!",
            partial: true,
            readStateChanged: true,
            receiptSent: false,
            payload: "must-not-propagate"
        });

        await expect(transaction.promise).rejects.toMatchObject({
            name: "PrivateApiPartialMutationError",
            message: "Exact read receipt selector failed!",
            data: {
                partial: true,
                readStateChanged: true,
                receiptSent: false
            }
        });
        await transaction.promise.catch(error => {
            expect(error.data.payload).toBeUndefined();
        });
    });

    test("normalizes partial-mutation evidence into the HTTP error data field", async () => {
        const ctx = {};
        const error = new PrivateApiPartialMutationError("Exact read receipt selector failed!", {
            readStateChanged: true,
            receiptSent: false
        });

        await ErrorMiddleware(ctx, async () => {
            throw error;
        });

        expect(ctx.status).toBe(500);
        expect(ctx.body).toMatchObject({
            status: 500,
            error: { message: "Exact read receipt selector failed!" },
            data: {
                partial: true,
                readStateChanged: true,
                receiptSent: false
            }
        });
    });
});

describe("G006 Helper capability isolation", () => {
    test("selects only the required bundle client instead of broadcasting", () => {
        const messagesClient = { id: "messages-socket" };
        const faceTimeClient = { id: "facetime-socket" };
        const activeClients = {
            "com.apple.MobileSMS": messagesClient,
            "com.apple.FaceTime": faceTimeClient
        };

        expect(selectPrivateApiClient(activeClients, "com.apple.MobileSMS")).toBe(messagesClient);
        expect(selectPrivateApiClient(activeClients, "com.apple.FaceTime")).toBe(faceTimeClient);
        expect(selectPrivateApiClient(activeClients, "com.apple.findmy")).toBeNull();
    });

    test("rejects a cross-process unsolicited event before invoking its handler", async () => {
        const handler = {
            types: ["ft-call-status-changed"],
            allowedProcesses: ["com.apple.FaceTime"],
            handle: jest.fn(async () => undefined)
        };

        const result = await dispatchPrivateApiEvent(
            [handler],
            { event: "ft-call-status-changed" },
            {},
            "com.apple.MobileSMS"
        );

        expect(result).toBe("rejected");
        expect(handler.handle).not.toHaveBeenCalled();
    });

    test("dispatches an unsolicited event from its permitted authenticated process", async () => {
        const socket = {};
        const event = { event: "started-typing", guid: "iMessage;-;test" };
        const handler = {
            types: ["started-typing"],
            allowedProcesses: ["com.apple.MobileSMS"],
            handle: jest.fn(async () => undefined)
        };

        const result = await dispatchPrivateApiEvent([handler], event, socket, "com.apple.MobileSMS");

        expect(result).toBe("handled");
        expect(handler.handle).toHaveBeenCalledTimes(1);
        expect(handler.handle).toHaveBeenCalledWith(event, socket);
    });
});

describe("G006 Server and Helper integration contract", () => {
    const serverRoot = path.resolve(__dirname, "../src/server");
    const helperRoot = path.resolve(__dirname, "../../../../bluebubbles-helper-played-receipts");
    const serviceSource = fs.readFileSync(path.join(serverRoot, "api/privateApi/PrivateApiService.ts"), "utf8");
    const actionSource = fs.readFileSync(path.join(serverRoot, "api/privateApi/apis/index.ts"), "utf8");
    const faceTimeActionSource = fs.readFileSync(
        path.join(serverRoot, "api/privateApi/apis/PrivateApiFaceTime.ts"),
        "utf8"
    );
    const eventHandlerRoot = path.join(serverRoot, "api/privateApi/eventHandlers");
    const eventHandlerSources = {
        address: fs.readFileSync(path.join(eventHandlerRoot, "PrivateApiAddressEventHandler.ts"), "utf8"),
        facetime: fs.readFileSync(path.join(eventHandlerRoot, "PrivateApiFaceTimeStatusHandler.ts"), "utf8"),
        findmy: fs.readFileSync(path.join(eventHandlerRoot, "PrivateApiFindMyEventHandler.ts"), "utf8"),
        ping: fs.readFileSync(path.join(eventHandlerRoot, "PrivateApiPingEventHandler.ts"), "utf8"),
        typing: fs.readFileSync(path.join(eventHandlerRoot, "PrivateApiTypingEventHandler.ts"), "utf8")
    };
    const pluginSource = fs.readFileSync(path.join(serverRoot, "api/privateApi/modes/dylibPlugins/index.ts"), "utf8");
    const spawnerSource = fs.readFileSync(path.join(serverRoot, "lib/ProcessSpawner.ts"), "utf8");
    const transactionSource = fs.readFileSync(
        path.join(serverRoot, "managers/transactionManager/transactionPromise.ts"),
        "utf8"
    );
    const messageBranches = [
        path.join(helperRoot, "Messages/MacOS-10/BlueBubblesHelper/NetworkController.m"),
        path.join(helperRoot, "Messages/MacOS-11+/BlueBubblesHelper/NetworkController.m")
    ];
    const helperInitializers = [
        path.join(helperRoot, "Messages/MacOS-10/BlueBubblesHelper/BlueBubblesHelper.m"),
        path.join(helperRoot, "Messages/MacOS-11+/BlueBubblesHelper/BlueBubblesHelper.m"),
        path.join(helperRoot, "FaceTime/MacOS-11+/BlueBubblesFaceTimeHelper/BlueBubblesFaceTimeHelper.m")
    ];
    const faceTimeController = path.join(
        helperRoot,
        "FaceTime/MacOS-11+/BlueBubblesFaceTimeHelper/NetworkController.m"
    );
    const faceTimeSessionSource = fs.readFileSync(path.join(serverRoot, "api/lib/facetime/FaceTimeSession.ts"), "utf8");

    test("Server authenticates before registration and records transaction recipients", () => {
        expect(serviceSource).toContain("authenticateClient(socket, frame)");
        expect(serviceSource).toContain("this.addClient(socket)");
        expect(serviceSource.indexOf("authenticateClient(socket, frame)")).toBeLessThan(
            serviceSource.indexOf("this.addClient(socket)")
        );
        expect(serviceSource).toContain("transaction.bindSocket(client.id)");
        expect(serviceSource).toContain("transaction.bindProcess(targetProcess)");
        expect(serviceSource).toContain("transaction.acceptsResponse(socket.id, authenticatedProcess)");
        expect(serviceSource).toMatch(/rejectPrivateApiTransactionFromFrame\(transaction,\s*\{/u);
        expect(serviceSource).toContain("selectPrivateApiClient(this.activeClients, targetProcess)");
        expect(serviceSource).toContain("new PrivateApiFrameDecoder()");
        expect(serviceSource).toContain("this.authenticatedProcesses.get(socket) !== process");
        expect(serviceSource).toContain("const secret = generatePrivateApiHandshakeSecret()");
    });

    test("Server sends the secret through one inherited pipe and exposes only its FD locator", () => {
        expect(pluginSource).toContain("[PRIVATE_API_AUTH_FD_ENV]: String(PRIVATE_API_AUTH_FD)");
        expect(pluginSource).toContain('inheritedInput: Buffer.from(handshakeSecret, "ascii")');
        expect(pluginSource).not.toContain("BLUEBUBBLES_PRIVATE_API_SECRET:");
        expect(pluginSource).not.toMatch(/args:\s*\[[^\]]*handshakeSecret/isu);
        expect(pluginSource).not.toMatch(/env:\s*\{[^}]*handshakeSecret/isu);
        expect(pluginSource).not.toMatch(/log[^\n]*issueHandshakeSecret/iu);
        expect(spawnerSource).toContain('["pipe", "pipe", "pipe", "pipe"]');
        expect(spawnerSource).toContain("inheritedPipe.end(inheritedInput,");
        expect(spawnerSource).toContain("inheritedInput.fill(0)");
    });

    test("Server attaches registration listener before spawn and clears it on settle and stop", () => {
        const attachIndex = pluginSource.indexOf("attachScopedClientRegistration(");
        const executeIndex = pluginSource.indexOf("spawner.execute()");
        expect(attachIndex).toBeGreaterThan(-1);
        expect(executeIndex).toBeGreaterThan(-1);
        expect(attachIndex).toBeLessThan(executeIndex);
        expect(pluginSource).toContain("finally {");
        expect(pluginSource).toContain("this.detachClientRegistrationListener()");
        expect(pluginSource.lastIndexOf("this.detachClientRegistrationListener()")).toBeGreaterThan(
            pluginSource.indexOf("async stop()")
        );
    });

    test("transaction implementation contains no process-global recipient fallback", () => {
        expect(transactionSource).toContain("private boundSocketIds = new Set<string>()");
        expect(transactionSource).toContain("isSocketBound(socketId: string)");
    });

    test("API actions preserve their required Helper process", () => {
        expect(actionSource).toContain("protected targetProcess = PRIVATE_API_MESSAGES_PROCESS");
        expect(actionSource).toContain("this.api.writeData(action, data, transaction, this.targetProcess)");
        expect(faceTimeActionSource).toContain("protected targetProcess = PRIVATE_API_FACETIME_PROCESS");
    });

    test("unsolicited event handlers declare exact authenticated-process capabilities", () => {
        expect(eventHandlerSources.address).toContain("allowedProcesses = [PRIVATE_API_MESSAGES_PROCESS]");
        expect(eventHandlerSources.findmy).toContain("allowedProcesses = [PRIVATE_API_MESSAGES_PROCESS]");
        expect(eventHandlerSources.typing).toContain("allowedProcesses = [PRIVATE_API_MESSAGES_PROCESS]");
        expect(eventHandlerSources.facetime).toContain("allowedProcesses = [PRIVATE_API_FACETIME_PROCESS]");
        expect(eventHandlerSources.ping).toContain(
            "allowedProcesses = [PRIVATE_API_MESSAGES_PROCESS, PRIVATE_API_FACETIME_PROCESS]"
        );
        expect(serviceSource).toMatch(
            /dispatchPrivateApiEvent\(\s*this\.eventHandlers,\s*data,\s*socket,\s*authenticatedProcess\s*\)/su
        );
        expect(serviceSource).toContain("Rejected Private API event '${eventName}' from unexpected client");
    });

    test.each(messageBranches)("%s authenticates first and uses bounded LF framing", controllerPath => {
        const source = fs.readFileSync(controllerPath, "utf8");
        expect(source).toContain("BLUEBUBBLES_PRIVATE_API_SECRET_FD");
        expect(source).toContain('unsetenv("BLUEBUBBLES_PRIVATE_API_SECRET_FD")');
        expect(source).toContain("close(secretFileDescriptor)");
        expect(source).toContain("secretBytes[65]");
        expect(source).toContain("authenticationSecret =");
        expect(source).not.toContain('objectForKey:@"BLUEBUBBLES_PRIVATE_API_SECRET"');
        expect(source).toContain('@"action": @"authenticate"');
        expect(source).toContain("[GCDAsyncSocket LFData]");
        expect(source).toContain("maxLength:BBHMaxRequestFrameBytes");
        expect(source).not.toContain("readDataWithTimeout:(-1) tag:(1)");
    });

    test("FaceTime client shares the authenticated listener contract", () => {
        const source = fs.readFileSync(faceTimeController, "utf8");
        expect(source).toContain("BLUEBUBBLES_PRIVATE_API_SECRET_FD");
        expect(source).toContain('unsetenv("BLUEBUBBLES_PRIVATE_API_SECRET_FD")');
        expect(source).toContain("close(secretFileDescriptor)");
        expect(source).toContain("secretBytes[65]");
        expect(source).toContain("authenticationSecret =");
        expect(source).not.toContain('objectForKey:@"BLUEBUBBLES_PRIVATE_API_SECRET"');
        expect(source).toContain('@"action": @"authenticate"');
        expect(source).toContain("[GCDAsyncSocket LFData]");
        expect(source).toContain("maxLength:BBHMaxRequestFrameBytes");
    });

    test.each(helperInitializers)("%s does not queue a pre-authentication ping", initializerPath => {
        const source = fs.readFileSync(initializerPath, "utf8");
        expect(source).not.toContain('@"message": @"Helper Connected!"');
    });

    test.each(helperInitializers.slice(0, 2))(
        "%s preflights the exact read-receipt selector before mutating read state",
        initializerPath => {
            const source = fs.readFileSync(initializerPath, "utf8");
            const receiptPreflight = source.indexOf(
                "respondsToSelector:@selector(_chat:sendReadReceiptForMessages:)"
            );
            const firstReadMutation = Math.min(
                ...["[chat markMessageAsRead:", "[chat markMessagesAsRead:"].map(marker => {
                    const index = source.indexOf(marker);
                    return index === -1 ? Number.POSITIVE_INFINITY : index;
                })
            );
            expect(receiptPreflight).toBeGreaterThan(-1);
            expect(firstReadMutation).toBeLessThan(Number.POSITIVE_INFINITY);
            expect(receiptPreflight).toBeLessThan(firstReadMutation);
            expect(source).toContain('@"partial": @YES');
            expect(source).toContain('@"readStateChanged": @YES');
            expect(source).toContain('@"receiptSent": @NO');
        }
    );

    test("capability and Helper diagnostics omit raw URLs, JSON, and payload data", () => {
        expect(faceTimeSessionSource).not.toContain("New FaceTime Link Generated: ${this.url}");
        expect(faceTimeSessionSource).toMatch(/New FaceTime Link Generated origin=.*urlHash=/u);

        for (const sourcePath of [...messageBranches, ...helperInitializers, faceTimeController]) {
            const source = fs.readFileSync(sourcePath, "utf8");
            expect(source).not.toMatch(/(?:Received raw json|Message received:|generated link[^\n]*%\{public\}@)/iu);
        }
    });
});
