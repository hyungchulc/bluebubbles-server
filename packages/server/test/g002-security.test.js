import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { Readable } from "stream";

import {
    ATTACHMENT_CHANGED,
    ATTACHMENT_PATH_UNSAFE,
    ATTACHMENT_SIZE_LIMIT,
    PRIVATE_API_FRAME_TOO_LARGE,
    assertPrivateApiFrameWithinLimit,
    resolveSafeRecoveryPath,
    sanitizePrivateApiError,
    stageRecoveryFile,
    sha256ReadableBounded
} from "../src/server/api/security/G002Security";
import { MessageValidator } from "../src/server/api/http/api/v1/validators/messageValidator";

const readAll = stream =>
    new Promise((resolve, reject) => {
        const chunks = [];
        stream.on("data", chunk => chunks.push(Buffer.from(chunk)));
        stream.once("end", () => resolve(Buffer.concat(chunks)));
        stream.once("error", reject);
    });

const sha256 = value => crypto.createHash("sha256").update(value).digest("hex");

const listObjectiveCSources = root =>
    fs.readdirSync(root, { withFileTypes: true }).flatMap(entry => {
        const entryPath = path.join(root, entry.name);
        if (entry.isDirectory()) return listObjectiveCSources(entryPath);
        return /\.(?:m|mm)$/u.test(entry.name) ? [entryPath] : [];
    });

const extractLoggingCalls = source => {
    const calls = [];
    const sinkPattern = /\b(DLog|NSLog|os_log(?:_[a-z_]+)?)\s*\(/gu;
    let match;
    while ((match = sinkPattern.exec(source)) !== null) {
        let depth = 1;
        let escaped = false;
        let quote = null;
        let index = sinkPattern.lastIndex;
        for (; index < source.length && depth > 0; index += 1) {
            const character = source[index];
            if (quote !== null) {
                if (escaped) escaped = false;
                else if (character === "\\") escaped = true;
                else if (character === quote) quote = null;
                continue;
            }
            if (character === '"' || character === "'") quote = character;
            else if (character === "(") depth += 1;
            else if (character === ")") depth -= 1;
        }
        calls.push({ callee: match[1], body: source.slice(sinkPattern.lastIndex, index - 1), offset: match.index });
        sinkPattern.lastIndex = index;
    }
    return calls;
};

const splitTopLevelArguments = body => {
    const argumentsList = [];
    let current = "";
    let depth = 0;
    let escaped = false;
    let quote = null;
    for (const character of body) {
        if (quote !== null) {
            current += character;
            if (escaped) escaped = false;
            else if (character === "\\") escaped = true;
            else if (character === quote) quote = null;
            continue;
        }
        if (character === '"' || character === "'") {
            quote = character;
            current += character;
        } else if ("([{".includes(character)) {
            depth += 1;
            current += character;
        } else if (")]}".includes(character)) {
            depth -= 1;
            current += character;
        } else if (character === "," && depth === 0) {
            argumentsList.push(current.trim());
            current = "";
        } else {
            current += character;
        }
    }
    if (current.trim().length > 0) argumentsList.push(current.trim());
    return argumentsList;
};

const safeHelperLogArguments = new Set([
    "port",
    "tag",
    "methodCount",
    "(long)status",
    "(long)available",
    "(long)[error code]",
    "(unsigned long)[aliases count]",
    "(unsigned long)[boundedData count]",
    "(unsigned long)[data length]",
    "(unsigned long)[data count]",
    "(unsigned long)[finalData length]",
    "(unsigned long)[handles count]",
    "(unsigned long)[jsonData length]",
    "(unsigned long)[locations count]",
    "(unsigned long)[logString length]"
]);

const inspectHelperLogCall = call => {
    if (call.callee.startsWith("os_log")) return "direct os_log sink";
    const args = splitTopLevelArguments(call.body);
    const formatArgument = args.shift() ?? "";
    if (!/^@?"(?:\\.|[^"\\])*"$/su.test(formatArgument)) return "dynamic format";
    const format = formatArgument.replace(/^@?"/u, "").slice(0, -1);
    if (/%(?:\{public\})?[@sp]/u.test(format)) return "string or pointer format";
    const numericFormats = format.match(/%(?:\{public\})?(?:hh|h|ll|l|z|t|j)?[diu]/gu) ?? [];
    const unsupportedFormats = format.replace(/%%/gu, "").replace(/%(?:\{public\})?(?:hh|h|ll|l|z|t|j)?[diu]/gu, "");
    if (unsupportedFormats.includes("%")) return "unsupported format";
    if (numericFormats.length !== args.length) return "format argument count";
    const unsafeArgument = args
        .map(argument => argument.replace(/\s+/gu, " ").trim())
        .find(argument => !safeHelperLogArguments.has(argument));
    return unsafeArgument === undefined ? null : `unsafe argument ${unsafeArgument}`;
};

describe("G007 exact status authentication query boundary", () => {
    test("allows the protected credential beside the one exact chat GUID", async () => {
        const next = jest.fn();

        await MessageValidator.validateExactStatus(
            {
                params: { guid: "message-guid" },
                request: { query: { chatGuid: "chat-guid", guid: "server-credential" } }
            },
            next
        );

        expect(next).toHaveBeenCalledTimes(1);
    });

    test("rejects any query key outside the exact chat GUID and protected credential", async () => {
        const next = jest.fn();

        await expect(
            MessageValidator.validateExactStatus(
                {
                    params: { guid: "message-guid" },
                    request: { query: { chatGuid: "chat-guid", guid: "server-credential", offset: "1" } }
                },
                next
            )
        ).rejects.toThrow();
        expect(next).not.toHaveBeenCalled();
    });
});

describe("G002 recovery path boundary", () => {
    let fixtureRoot;

    beforeEach(() => {
        fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), "g002-path-"));
    });

    afterEach(() => {
        fs.rmSync(fixtureRoot, { recursive: true, force: true });
    });

    test("accepts a regular nested file within the configured root", () => {
        const allowedRoot = path.join(fixtureRoot, "attachments");
        const nested = path.join(allowedRoot, "a", "b");
        fs.mkdirSync(nested, { recursive: true });
        const candidate = path.join(nested, "payload.txt");
        fs.writeFileSync(candidate, "ok");

        expect(resolveSafeRecoveryPath(allowedRoot, candidate)).toBe(fs.realpathSync(candidate));
    });

    test("rejects an intermediate directory symlink even when its target exists", () => {
        const allowedRoot = path.join(fixtureRoot, "attachments");
        const outside = path.join(fixtureRoot, "outside");
        fs.mkdirSync(allowedRoot);
        fs.mkdirSync(outside);
        fs.writeFileSync(path.join(outside, "payload.txt"), "outside");
        fs.symlinkSync(outside, path.join(allowedRoot, "linked"), "dir");

        expect(() => resolveSafeRecoveryPath(allowedRoot, path.join(allowedRoot, "linked", "payload.txt"))).toThrow(
            ATTACHMENT_PATH_UNSAFE
        );
    });

    test("rejects a symlink configured as the allowed root", () => {
        const realRoot = path.join(fixtureRoot, "real-root");
        const linkedRoot = path.join(fixtureRoot, "linked-root");
        fs.mkdirSync(realRoot);
        fs.writeFileSync(path.join(realRoot, "payload.txt"), "ok");
        fs.symlinkSync(realRoot, linkedRoot, "dir");

        expect(() => resolveSafeRecoveryPath(linkedRoot, path.join(linkedRoot, "payload.txt"))).toThrow(
            ATTACHMENT_PATH_UNSAFE
        );
    });

    test("rejects a final file symlink even when it points inside the root", () => {
        const allowedRoot = path.join(fixtureRoot, "attachments");
        fs.mkdirSync(allowedRoot);
        const realFile = path.join(allowedRoot, "real.txt");
        const linkedFile = path.join(allowedRoot, "linked.txt");
        fs.writeFileSync(realFile, "ok");
        fs.symlinkSync(realFile, linkedFile, "file");

        expect(() => resolveSafeRecoveryPath(allowedRoot, linkedFile)).toThrow(ATTACHMENT_PATH_UNSAFE);
    });

    test("rejects a lexical or realpath escape from the configured root", () => {
        const allowedRoot = path.join(fixtureRoot, "attachments");
        const outside = path.join(fixtureRoot, "outside.txt");
        fs.mkdirSync(allowedRoot);
        fs.writeFileSync(outside, "outside");

        expect(() => resolveSafeRecoveryPath(allowedRoot, outside)).toThrow(ATTACHMENT_PATH_UNSAFE);
    });
});

describe("G002 bounded streams and socket frames", () => {
    test("hashes a legitimate stream at the exact byte limit", async () => {
        const payload = Buffer.from("0123456789abcdef", "utf8");
        const expected = crypto.createHash("sha256").update(payload).digest("hex");

        await expect(sha256ReadableBounded(Readable.from([payload]), payload.length)).resolves.toBe(expected);
    });

    test("aborts as soon as a later stream chunk crosses the hard limit", async () => {
        const stream = Readable.from([Buffer.alloc(8), Buffer.alloc(9)]);
        await expect(sha256ReadableBounded(stream, 16)).rejects.toThrow(ATTACHMENT_SIZE_LIMIT);
        expect(stream.destroyed).toBe(true);
    });

    test("counts UTF-8 bytes rather than JavaScript code units", () => {
        const frame = "🙂🙂";
        expect(assertPrivateApiFrameWithinLimit(frame, 8)).toBe(8);
        expect(() => assertPrivateApiFrameWithinLimit(frame, 7)).toThrow(PRIVATE_API_FRAME_TOO_LARGE);
    });

    test("bounds error text and strips control characters", () => {
        const sanitized = sanitizePrivateApiError(`  first\nsecond\u0000${"x".repeat(800)}  `, 32);
        expect(Array.from(sanitized)).toHaveLength(32);
        expect(sanitized).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/);
        expect(sanitized.startsWith("first second")).toBe(true);
    });
});

describe("G002 recovery staging binds verified bytes to the response", () => {
    let fixtureRoot;
    let allowedRoot;
    let stagingRoot;
    let candidate;

    beforeEach(() => {
        fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), "g002-stage-"));
        allowedRoot = path.join(fixtureRoot, "attachments");
        stagingRoot = path.join(fixtureRoot, "server-staging");
        candidate = path.join(allowedRoot, "payload.bin");
        fs.mkdirSync(allowedRoot);
        fs.mkdirSync(stagingRoot);
    });

    afterEach(() => {
        jest.restoreAllMocks();
        fs.rmSync(fixtureRoot, { recursive: true, force: true });
    });

    test("keeps the verified bytes when the source path is swapped before response consumption", async () => {
        const original = Buffer.from("verified-original", "utf8");
        const replacement = Buffer.from("attacker-replaced", "utf8");
        fs.writeFileSync(candidate, original);

        const staged = await stageRecoveryFile(allowedRoot, candidate, 1024, stagingRoot);
        fs.renameSync(candidate, path.join(allowedRoot, "old-payload.bin"));
        fs.writeFileSync(candidate, replacement);

        const responseBytes = await readAll(staged.stream);
        expect(responseBytes).toEqual(original);
        expect(staged.size).toBe(original.length);
        expect(staged.checksum).toBe(sha256(responseBytes));
    });

    test("does not send a same-size same-mtime replacement after verification", async () => {
        const original = Buffer.from("trusted-contents", "utf8");
        const replacement = Buffer.from("changed-contents", "utf8");
        fs.writeFileSync(candidate, original);
        const originalStat = fs.statSync(candidate);

        const staged = await stageRecoveryFile(allowedRoot, candidate, 1024, stagingRoot);
        const replacementPath = path.join(allowedRoot, "replacement.bin");
        fs.writeFileSync(replacementPath, replacement);
        fs.utimesSync(replacementPath, originalStat.atime, originalStat.mtime);
        fs.renameSync(replacementPath, candidate);

        const responseBytes = await readAll(staged.stream);
        expect(responseBytes).toEqual(original);
        expect(staged.checksum).toBe(sha256(responseBytes));
    });

    test("does not send an in-place mutation made after staging", async () => {
        const original = Buffer.from("stable-payload", "utf8");
        const mutation = Buffer.from("mutated-bytes!", "utf8");
        expect(mutation).toHaveLength(original.length);
        fs.writeFileSync(candidate, original);

        const staged = await stageRecoveryFile(allowedRoot, candidate, 1024, stagingRoot);
        fs.writeFileSync(candidate, mutation);

        const responseBytes = await readAll(staged.stream);
        expect(responseBytes).toEqual(original);
        expect(staged.checksum).toBe(sha256(responseBytes));
    });

    test("rejects a same-inode mutation while the source is being staged", async () => {
        const payload = Buffer.alloc(128 * 1024, 0x61);
        fs.writeFileSync(candidate, payload);
        const originalRead = fs.read.bind(fs);
        let mutated = false;
        jest.spyOn(fs, "read").mockImplementation((fd, buffer, offset, length, position, callback) =>
            originalRead(fd, buffer, offset, length, position, (error, bytesRead, resultBuffer) => {
                if (!mutated && !error && bytesRead > 0) {
                    mutated = true;
                    const mutationFd = fs.openSync(candidate, "r+");
                    fs.writeSync(mutationFd, Buffer.from("Z"), 0, 1, 0);
                    fs.fsyncSync(mutationFd);
                    fs.closeSync(mutationFd);
                    fs.utimesSync(candidate, new Date(1000), new Date(2000));
                }
                callback(error, bytesRead, resultBuffer);
            })
        );

        await expect(stageRecoveryFile(allowedRoot, candidate, payload.length, stagingRoot)).rejects.toThrow(
            ATTACHMENT_CHANGED
        );
        expect(fs.readdirSync(stagingRoot)).toEqual([]);
    });

    test("rejects a final symlink installed between validation and O_NOFOLLOW open", async () => {
        const outside = path.join(fixtureRoot, "outside.bin");
        fs.writeFileSync(candidate, "inside");
        fs.writeFileSync(outside, "outside");
        const originalOpen = fs.open.bind(fs);
        let swapped = false;
        jest.spyOn(fs, "open").mockImplementation((openPath, flags, mode, callback) => {
            if (!swapped && path.basename(String(openPath)) === path.basename(candidate)) {
                swapped = true;
                fs.unlinkSync(candidate);
                fs.symlinkSync(outside, candidate, "file");
            }
            return originalOpen(openPath, flags, mode, callback);
        });

        await expect(stageRecoveryFile(allowedRoot, candidate, 1024, stagingRoot)).rejects.toThrow(
            ATTACHMENT_PATH_UNSAFE
        );
        expect(fs.readdirSync(stagingRoot)).toEqual([]);
    });

    test("rejects source growth beyond the byte cap during staging", async () => {
        const payload = Buffer.alloc(128 * 1024, 0x62);
        fs.writeFileSync(candidate, payload);
        const originalRead = fs.read.bind(fs);
        let grown = false;
        jest.spyOn(fs, "read").mockImplementation((fd, buffer, offset, length, position, callback) =>
            originalRead(fd, buffer, offset, length, position, (error, bytesRead, resultBuffer) => {
                if (!grown && !error && bytesRead > 0) {
                    grown = true;
                    fs.appendFileSync(candidate, Buffer.from("!"));
                }
                callback(error, bytesRead, resultBuffer);
            })
        );

        await expect(stageRecoveryFile(allowedRoot, candidate, payload.length, stagingRoot)).rejects.toThrow(
            ATTACHMENT_SIZE_LIMIT
        );
        expect(fs.readdirSync(stagingRoot)).toEqual([]);
    });

    test("preserves the exact byte-limit good path and cleans the staged artifact on close", async () => {
        const exactLimit = 20 * 1024 * 1024;
        const payload = Buffer.alloc(exactLimit, 0x64);
        fs.writeFileSync(candidate, payload);

        const staged = await stageRecoveryFile(allowedRoot, candidate, exactLimit, stagingRoot);
        const [stageDirectoryName] = fs.readdirSync(stagingRoot);
        const stageDirectory = path.join(stagingRoot, stageDirectoryName);
        const stagePath = path.join(stageDirectory, "payload");
        expect(fs.statSync(stageDirectory).mode & 0o777).toBe(0o700);
        expect(fs.statSync(stagePath).mode & 0o777).toBe(0o600);
        const responseBytes = await readAll(staged.stream);

        expect(responseBytes).toEqual(payload);
        expect(staged.size).toBe(payload.length);
        expect(staged.checksum).toBe(sha256(responseBytes));
        expect(fs.readdirSync(stagingRoot)).toEqual([]);
    });

    test("cleans only its request-scoped staged artifact when the response stream aborts", async () => {
        fs.writeFileSync(candidate, Buffer.alloc(1024, 0x63));
        const unrelated = path.join(stagingRoot, "unrelated.txt");
        fs.writeFileSync(unrelated, "keep");

        const staged = await stageRecoveryFile(allowedRoot, candidate, 2048, stagingRoot);
        const closed = new Promise(resolve => staged.stream.once("close", resolve));
        staged.stream.once("error", () => undefined);
        staged.stream.destroy(new Error("client aborted"));
        await closed;

        expect(fs.readFileSync(unrelated, "utf8")).toBe("keep");
        expect(fs.readdirSync(stagingRoot)).toEqual(["unrelated.txt"]);
    });
});

describe("G002 recovery route integration", () => {
    test("sends the staged stream rather than reopening the attachment source path", () => {
        const routerPath = path.resolve(__dirname, "../src/server/api/http/api/v1/routers/attachmentRouter.ts");
        const source = fs.readFileSync(routerPath, "utf8");
        const recoverStart = source.indexOf("static async recover");
        const recoverEnd = source.indexOf("static async forceDownload", recoverStart);
        const recoverSource = source.slice(recoverStart, recoverEnd);

        expect(recoverSource).toContain("stageRecoveryFile");
        expect(recoverSource).toContain("new FileStream(ctx, staged.stream, mimeType)");
        expect(recoverSource).toContain('ctx.res.once("close", staged.cleanup)');
        expect(recoverSource).toContain('ctx.res.once("error", staged.cleanup)');
        expect(recoverSource).not.toContain("new FileStream(ctx, filePath, mimeType)");
    });
});

describe("G002 Helper outbound guard parity", () => {
    const helperRoot = path.resolve(__dirname, "../../../../bluebubbles-helper-played-receipts/Messages");
    const sources = [
        path.join(helperRoot, "MacOS-10/BlueBubblesHelper/NetworkController.m"),
        path.join(helperRoot, "MacOS-11+/BlueBubblesHelper/NetworkController.m")
    ];

    test.each(sources)("%s has a fixed, bounded oversized-frame fallback", sourcePath => {
        const source = fs.readFileSync(sourcePath, "utf8");
        expect(source).toContain("BBHMaxOutboundFrameBytes = 3 * 1024 * 1024");
        expect(source).toContain("BBHMaxErrorMessageChars = 512");
        expect(source).toContain("BBHOutboundFrameTooLargeError");
        expect(source).toContain("[finalData length] > BBHMaxOutboundFrameBytes");
        expect(source).toContain("BBHBoundedOutboundDictionary");
        expect(source).toContain("BBHFixedErrorEnvelope(data, BBHOutboundFrameTooLargeError)");
        expect(source).toContain("[asyncSocket disconnect]");
    });
});

describe("G002 Helper logging policy", () => {
    const helperRoot = path.resolve(__dirname, "../../../../bluebubbles-helper-played-receipts/Messages");
    const branchRoots = [
        path.join(helperRoot, "MacOS-10/BlueBubblesHelper"),
        path.join(helperRoot, "MacOS-11+/BlueBubblesHelper")
    ];

    test.each(branchRoots)("%s logs only fixed labels and allowlisted numeric metadata", branchRoot => {
        const violations = [];
        let fixedLabelCount = 0;
        let numericMetadataCount = 0;
        for (const sourcePath of listObjectiveCSources(branchRoot)) {
            const source = fs.readFileSync(sourcePath, "utf8");
            for (const call of extractLoggingCalls(source)) {
                const violation = inspectHelperLogCall(call);
                const relativePath = path.relative(branchRoot, sourcePath);
                const line = source.slice(0, call.offset).split("\n").length;
                if (violation !== null) violations.push(`${relativePath}:${line} ${violation}`);
                const argumentCount = splitTopLevelArguments(call.body).length;
                if (violation === null && argumentCount === 1) fixedLabelCount += 1;
                if (violation === null && argumentCount > 1) numericMetadataCount += 1;
            }
        }

        expect(violations).toEqual([]);
        expect(fixedLabelCount).toBeGreaterThan(0);
        expect(numericMetadataCount).toBeGreaterThan(0);
    });
});

describe("G002 server outbound guard integration", () => {
    test("checks the serialized UTF-8 frame before any socket write", () => {
        const servicePath = path.resolve(__dirname, "../src/server/api/privateApi/PrivateApiService.ts");
        const source = fs.readFileSync(servicePath, "utf8");
        const guardIndex = source.indexOf("assertPrivateApiFrameWithinLimit(frame)");
        const writeIndex = source.indexOf("this.writeToClients(frame, targetProcess, transaction)");

        expect(guardIndex).toBeGreaterThan(-1);
        expect(writeIndex).toBeGreaterThan(guardIndex);
        expect(source).toContain("transaction.reject(errorMessage)");
        expect(source).toContain("sanitizePrivateApiError(data.error)");
    });
});
