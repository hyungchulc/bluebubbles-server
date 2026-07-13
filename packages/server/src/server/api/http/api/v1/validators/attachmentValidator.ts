import { RouterContext } from "koa-router";
import { Next } from "koa";

import { ValidateInput } from "./index";
import { BadRequest } from "../responses/errors";

export class AttachmentValidator {
    static maxExactIdentifierChars = 512;

    static findParamRules = {
        guid: "required|string"
    };

    static async validateFind(ctx: RouterContext, next: Next) {
        ValidateInput(ctx.params, AttachmentValidator.findParamRules);
        await next();
    }

    static downloadRules = {
        height: "numeric|min:1",
        width: "numeric|min:1",
        quality: "string|in:good,better,best",
        force: "boolean",
        original: "boolean"
    };

    static async validateDownload(ctx: RouterContext, next: Next) {
        ValidateInput(ctx?.request?.query, AttachmentValidator.downloadRules);
        await next();
    }

    static recoveryParamRules = {
        guid: `required|string|max:${AttachmentValidator.maxExactIdentifierChars}`
    };

    static recoveryQueryRules = {
        messageGuid: `required|string|max:${AttachmentValidator.maxExactIdentifierChars}`,
        chatGuid: `required|string|max:${AttachmentValidator.maxExactIdentifierChars}`
    };

    static async validateRecovery(ctx: RouterContext, next: Next) {
        ValidateInput(ctx.params, AttachmentValidator.recoveryParamRules);
        ValidateInput(ctx.request.query, AttachmentValidator.recoveryQueryRules);
        const queryKeys = Object.keys(ctx.request.query ?? {});
        if (queryKeys.length !== 2 || !queryKeys.includes("messageGuid") || !queryKeys.includes("chatGuid")) {
            throw new BadRequest({ error: "Attachment recovery accepts exact chat and message GUIDs only" });
        }
        await next();
    }

    static async validateUpload(ctx: RouterContext, next: Next) {
        const { files } = ctx.request;

        // Make sure the message isn't already in the queue
        const attachment = files?.attachment as unknown as File;
        if (!attachment || attachment.size === 0) {
            throw new BadRequest({ error: "Attachment not provided or was empty!" });
        }

        await next();
    }
}
