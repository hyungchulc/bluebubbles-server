import { createHash, randomBytes, timingSafeEqual } from "crypto";

import { PRIVATE_API_MAX_FRAME_BYTES as G002_PRIVATE_API_MAX_FRAME_BYTES } from "./G002Security";

export const PRIVATE_API_AUTH_ACTION = "authenticate";
export const PRIVATE_API_AUTH_FD_ENV = "BLUEBUBBLES_PRIVATE_API_SECRET_FD";
export const PRIVATE_API_FRAME_TOO_LARGE = "Private API frame exceeds byte limit";
export const PRIVATE_API_MAX_FRAME_BYTES = G002_PRIVATE_API_MAX_FRAME_BYTES;

export function generatePrivateApiHandshakeSecret(): string {
    return randomBytes(32).toString("hex");
}

const digestSecret = (value: unknown): Buffer => {
    const normalized = typeof value === "string" ? value : "";
    return createHash("sha256").update(normalized, "utf8").digest();
};

export function constantTimeSecretEqual(expected: string, presented: unknown): boolean {
    const expectedDigest = digestSecret(expected);
    const presentedDigest = digestSecret(presented);
    const matches = timingSafeEqual(expectedDigest, presentedDigest);
    return typeof presented === "string" && presented.length === expected.length && matches;
}

export class PrivateApiFrameDecoder {
    private buffered = Buffer.alloc(0);

    constructor(private readonly maxFrameBytes = PRIVATE_API_MAX_FRAME_BYTES) {
        if (!Number.isSafeInteger(maxFrameBytes) || maxFrameBytes <= 0) {
            throw new Error("Private API frame limit is invalid");
        }
    }

    get bufferedBytes(): number {
        return this.buffered.length;
    }

    push(chunk: Buffer | string): string[] {
        const input = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
        const frames: string[] = [];
        let offset = 0;

        while (offset < input.length) {
            const newlineIndex = input.indexOf(0x0a, offset);
            const hasNewline = newlineIndex !== -1;
            const contentEnd = hasNewline ? newlineIndex : input.length;
            const contentLength = contentEnd - offset;
            const frameLength = this.buffered.length + contentLength + (hasNewline ? 1 : 0);
            if (frameLength > this.maxFrameBytes) {
                this.buffered = Buffer.alloc(0);
                throw new Error(PRIVATE_API_FRAME_TOO_LARGE);
            }

            if (contentLength > 0) {
                const content = input.subarray(offset, contentEnd);
                this.buffered =
                    this.buffered.length === 0 ? Buffer.from(content) : Buffer.concat([this.buffered, content]);
            }

            if (!hasNewline) break;

            let frame = this.buffered;
            if (frame.length > 0 && frame[frame.length - 1] === 0x0d) {
                frame = frame.subarray(0, frame.length - 1);
            }
            frames.push(frame.toString("utf8"));
            this.buffered = Buffer.alloc(0);
            offset = newlineIndex + 1;
        }

        return frames;
    }
}
