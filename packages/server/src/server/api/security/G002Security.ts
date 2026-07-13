import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { Readable } from "stream";

export const ATTACHMENT_CHANGED = "ATTACHMENT_CHANGED";
export const ATTACHMENT_FILE_MISSING = "ATTACHMENT_FILE_MISSING";
export const ATTACHMENT_PATH_UNSAFE = "ATTACHMENT_PATH_UNSAFE";
export const ATTACHMENT_SIZE_LIMIT = "ATTACHMENT_SIZE_LIMIT";
export const PRIVATE_API_FRAME_TOO_LARGE = "Private API frame exceeds outbound byte limit";
export const PRIVATE_API_ERROR_FALLBACK = "Private API error";
export const PRIVATE_API_MAX_FRAME_BYTES = 3 * 1024 * 1024;
export const PRIVATE_API_MAX_ERROR_CHARS = 512;

const isPathEscape = (relativePath: string) =>
    relativePath === ".." || relativePath.startsWith(`..${path.sep}`) || path.isAbsolute(relativePath);

const openFile = (filePath: string, flags: number, mode = 0o600) =>
    new Promise<number>((resolve, reject) => {
        fs.open(filePath, flags, mode, (error, fd) => {
            if (error) reject(error);
            else resolve(fd);
        });
    });

const closeFile = (fd: number) =>
    new Promise<void>((resolve, reject) => {
        fs.close(fd, error => {
            if (error) reject(error);
            else resolve();
        });
    });

const fstatFile = (fd: number) =>
    new Promise<fs.Stats>((resolve, reject) => {
        fs.fstat(fd, (error, stats) => {
            if (error) reject(error);
            else resolve(stats);
        });
    });

const fsyncFile = (fd: number) =>
    new Promise<void>((resolve, reject) => {
        fs.fsync(fd, error => {
            if (error) reject(error);
            else resolve();
        });
    });

const readFileChunk = (fd: number, buffer: Buffer, length: number) =>
    new Promise<number>((resolve, reject) => {
        fs.read(fd, buffer, 0, length, null, (error, bytesRead) => {
            if (error) reject(error);
            else resolve(bytesRead);
        });
    });

const writeFileChunk = (fd: number, buffer: Buffer) =>
    new Promise<void>((resolve, reject) => {
        let written = 0;
        const writeNext = () => {
            fs.write(fd, buffer, written, buffer.length - written, null, (error, bytesWritten) => {
                if (error) {
                    reject(error);
                    return;
                }
                if (bytesWritten <= 0) {
                    reject(new Error(ATTACHMENT_CHANGED));
                    return;
                }
                written += bytesWritten;
                if (written === buffer.length) resolve();
                else writeNext();
            });
        };
        writeNext();
    });

const sameFileIdentity = (left: fs.Stats, right: fs.Stats) =>
    left.dev === right.dev && left.ino === right.ino && left.isFile() && right.isFile();

const sameSourceMetadata = (left: fs.Stats, right: fs.Stats) =>
    sameFileIdentity(left, right) &&
    left.size === right.size &&
    left.mtimeMs === right.mtimeMs &&
    left.ctimeMs === right.ctimeMs;

const removeStagedArtifacts = (stagePath?: string, stageDirectory?: string) => {
    if (stagePath) {
        try {
            fs.unlinkSync(stagePath);
        } catch (error) {
            if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") return;
        }
    }
    if (stageDirectory) {
        try {
            fs.rmdirSync(stageDirectory);
        } catch (error) {
            if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return;
        }
    }
};

const recoveryError = (error: unknown) => {
    if (error instanceof Error && error.message.startsWith("ATTACHMENT_")) return error;
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT") return new Error(ATTACHMENT_FILE_MISSING);
    if (code === "ELOOP" || code === "EMLINK") return new Error(ATTACHMENT_PATH_UNSAFE);
    return error instanceof Error ? error : new Error(ATTACHMENT_CHANGED);
};

export interface StagedRecoveryFile {
    checksum: string;
    cleanup: () => void;
    size: number;
    stream: fs.ReadStream;
}

export function resolveSafeRecoveryPath(configuredRoot: string, candidatePath: string): string {
    if (typeof configuredRoot !== "string" || typeof candidatePath !== "string" || candidatePath.length === 0) {
        throw new Error(ATTACHMENT_FILE_MISSING);
    }

    const allowedRoot = path.resolve(configuredRoot);
    let rootStat: fs.Stats;
    try {
        rootStat = fs.lstatSync(allowedRoot);
    } catch {
        throw new Error(ATTACHMENT_PATH_UNSAFE);
    }
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) throw new Error(ATTACHMENT_PATH_UNSAFE);

    const unresolvedPath = path.resolve(candidatePath);
    const relativePath = path.relative(allowedRoot, unresolvedPath);
    if (relativePath === "" || isPathEscape(relativePath)) throw new Error(ATTACHMENT_PATH_UNSAFE);

    const components = relativePath.split(path.sep).filter(Boolean);
    let currentPath = allowedRoot;
    for (const [index, component] of components.entries()) {
        if (component === "." || component === "..") throw new Error(ATTACHMENT_PATH_UNSAFE);
        currentPath = path.join(currentPath, component);

        let componentStat: fs.Stats;
        try {
            componentStat = fs.lstatSync(currentPath);
        } catch (error) {
            if ((error as NodeJS.ErrnoException)?.code === "ENOENT") throw new Error(ATTACHMENT_FILE_MISSING);
            throw new Error(ATTACHMENT_PATH_UNSAFE);
        }

        if (componentStat.isSymbolicLink()) throw new Error(ATTACHMENT_PATH_UNSAFE);
        const isFinalComponent = index === components.length - 1;
        if ((!isFinalComponent && !componentStat.isDirectory()) || (isFinalComponent && !componentStat.isFile())) {
            throw new Error(ATTACHMENT_PATH_UNSAFE);
        }
    }

    const resolvedRoot = fs.realpathSync(allowedRoot);
    const resolvedPath = fs.realpathSync(unresolvedPath);
    const resolvedRelativePath = path.relative(resolvedRoot, resolvedPath);
    if (resolvedRelativePath === "" || isPathEscape(resolvedRelativePath)) {
        throw new Error(ATTACHMENT_PATH_UNSAFE);
    }

    return resolvedPath;
}

export async function sha256ReadableBounded(stream: Readable, maxBytes: number): Promise<string> {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new Error(ATTACHMENT_SIZE_LIMIT);

    return new Promise((resolve, reject) => {
        const hash = crypto.createHash("sha256");
        let totalBytes = 0;
        let settled = false;

        const rejectOnce = (error: Error) => {
            if (settled) return;
            settled = true;
            stream.removeListener("data", onData);
            stream.removeListener("end", onEnd);
            stream.destroy();
            reject(error);
        };
        const onData = (chunk: Buffer | string) => {
            if (settled) return;
            const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            if (buffer.length > maxBytes - totalBytes) {
                rejectOnce(new Error(ATTACHMENT_SIZE_LIMIT));
                return;
            }
            totalBytes += buffer.length;
            hash.update(buffer);
        };
        const onEnd = () => {
            if (settled) return;
            settled = true;
            resolve(hash.digest("hex"));
        };

        stream.once("error", error => rejectOnce(error));
        stream.on("data", onData);
        stream.once("end", onEnd);
    });
}

export async function stageRecoveryFile(
    configuredRoot: string,
    candidatePath: string,
    maxBytes: number,
    stagingRoot = os.tmpdir()
): Promise<StagedRecoveryFile> {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new Error(ATTACHMENT_SIZE_LIMIT);

    const sourcePath = resolveSafeRecoveryPath(configuredRoot, candidatePath);
    const pathStatBefore = fs.lstatSync(sourcePath);
    let sourceFd: number | undefined;
    let stageFd: number | undefined;
    let stageDirectory: string | undefined;
    let stagePath: string | undefined;

    try {
        sourceFd = await openFile(sourcePath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
        const sourceStatBefore = await fstatFile(sourceFd);
        if (!sameFileIdentity(pathStatBefore, sourceStatBefore)) throw new Error(ATTACHMENT_CHANGED);
        if (sourceStatBefore.size <= 0) throw new Error(ATTACHMENT_FILE_MISSING);
        if (sourceStatBefore.size > maxBytes) throw new Error(ATTACHMENT_SIZE_LIMIT);

        stageDirectory = await fs.promises.mkdtemp(path.join(stagingRoot, "bluebubbles-recovery-"));
        await fs.promises.chmod(stageDirectory, 0o700);
        stagePath = path.join(stageDirectory, "payload");
        stageFd = await openFile(
            stagePath,
            fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_RDWR | fs.constants.O_NOFOLLOW,
            0o600
        );

        const hash = crypto.createHash("sha256");
        const readBuffer = Buffer.allocUnsafe(64 * 1024);
        let totalBytes = 0;
        let reachedEnd = false;
        while (!reachedEnd) {
            const remainingWithOverflowByte = maxBytes - totalBytes + 1;
            const readLength = Math.min(readBuffer.length, remainingWithOverflowByte);
            const bytesRead = await readFileChunk(sourceFd, readBuffer, readLength);
            if (bytesRead === 0) {
                reachedEnd = true;
                continue;
            }
            if (bytesRead > maxBytes - totalBytes) throw new Error(ATTACHMENT_SIZE_LIMIT);

            const chunk = readBuffer.subarray(0, bytesRead);
            totalBytes += bytesRead;
            hash.update(chunk);
            await writeFileChunk(stageFd, chunk);
        }

        if (totalBytes <= 0) throw new Error(ATTACHMENT_FILE_MISSING);
        const sourceStatAfter = await fstatFile(sourceFd);
        if (!sameSourceMetadata(sourceStatBefore, sourceStatAfter)) throw new Error(ATTACHMENT_CHANGED);

        let pathStatAfter: fs.Stats;
        try {
            const associatedPath = resolveSafeRecoveryPath(configuredRoot, candidatePath);
            pathStatAfter = fs.lstatSync(associatedPath);
        } catch {
            throw new Error(ATTACHMENT_CHANGED);
        }
        if (!sameFileIdentity(sourceStatAfter, pathStatAfter)) throw new Error(ATTACHMENT_CHANGED);

        await fsyncFile(stageFd);
        const stagedStat = await fstatFile(stageFd);
        if (!stagedStat.isFile() || stagedStat.size !== totalBytes) throw new Error(ATTACHMENT_CHANGED);

        await closeFile(sourceFd);
        sourceFd = undefined;

        const responseStream = fs.createReadStream(stagePath, { fd: stageFd, autoClose: true, start: 0 });
        stageFd = undefined;
        let cleaned = false;
        const removeArtifacts = () => {
            if (cleaned) return;
            cleaned = true;
            removeStagedArtifacts(stagePath, stageDirectory);
        };
        const cleanup = () => {
            if (!responseStream.destroyed) responseStream.destroy();
            removeArtifacts();
        };
        responseStream.once("end", removeArtifacts);
        responseStream.once("close", removeArtifacts);
        responseStream.once("error", cleanup);

        return {
            checksum: hash.digest("hex"),
            cleanup,
            size: totalBytes,
            stream: responseStream
        };
    } catch (error) {
        if (sourceFd !== undefined) await closeFile(sourceFd).catch(() => undefined);
        if (stageFd !== undefined) await closeFile(stageFd).catch(() => undefined);
        removeStagedArtifacts(stagePath, stageDirectory);
        throw recoveryError(error);
    }
}

export function assertPrivateApiFrameWithinLimit(frame: string, maxBytes = PRIVATE_API_MAX_FRAME_BYTES): number {
    const frameBytes = Buffer.byteLength(frame, "utf8");
    if (frameBytes > maxBytes) throw new Error(PRIVATE_API_FRAME_TOO_LARGE);
    return frameBytes;
}

export function sanitizePrivateApiError(value: unknown, maxChars = PRIVATE_API_MAX_ERROR_CHARS): string {
    if (typeof value !== "string" || !Number.isSafeInteger(maxChars) || maxChars <= 0) {
        return PRIVATE_API_ERROR_FALLBACK;
    }

    const bounded: string[] = [];
    let lastWasSpace = true;
    for (const character of value) {
        const codePoint = character.codePointAt(0) ?? 0;
        const replaceWithSpace = codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f) || /\s/u.test(character);
        const fragment = replaceWithSpace ? " " : character;
        if (fragment === " " && lastWasSpace) continue;
        if (bounded.length >= maxChars) break;
        bounded.push(fragment);
        lastWasSpace = fragment === " ";
    }
    if (bounded[bounded.length - 1] === " ") bounded.pop();
    return bounded.length === 0 ? PRIVATE_API_ERROR_FALLBACK : bounded.join("");
}
