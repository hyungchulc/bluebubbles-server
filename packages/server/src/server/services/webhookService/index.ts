import axios from "axios";
import { Server } from "@server";
import { Loggable } from "@server/lib/logging/Loggable";

export type WebhookEvent = {
    type: string;
    data: any;
};

/**
 * Handles dispatching webhooks
 */
export class WebhookService extends Loggable {
    tag = "WebhookService";

    async dispatch(event: WebhookEvent) {
        const webhooks = await Server().repo.getWebhooks();
        for (const i of webhooks) {
            const eventTypes = JSON.parse(i.events) as Array<string>;
            if (!eventTypes.includes("*") && !eventTypes.includes(event.type)) continue;
            const redactedUrl = this.redactedUrl(i.url);
            this.log.debug(`Dispatching event to webhook: ${redactedUrl}`);

            // We don't need to await this
            this.sendPost(i.url, event).catch(ex => {
                const status = Number.isInteger(ex?.response?.status) ? ` (HTTP ${ex.response.status})` : "";
                this.log.debug(`Failed to dispatch "${event.type}" event to webhook: ${redactedUrl}${status}`);
            });
        }
    }

    private async sendPost(url: string, event: WebhookEvent) {
        const target = new URL(url);
        const bridgeToken = target.hash.startsWith("#aria-bridge-token=")
            ? decodeURIComponent(target.hash.slice("#aria-bridge-token=".length))
            : "";
        target.hash = "";
        const isAriaBridge =
            target.hostname === "127.0.0.1" && target.port === "3099" && target.pathname === "/webhook/bluebubbles";
        if (isAriaBridge && !/^[A-Za-z0-9_-]{32,256}$/.test(bridgeToken)) {
            throw new Error("Aria bridge webhook token is missing or invalid");
        }
        return await axios.post(target.toString(), event, {
            headers: {
                "Content-Type": "application/json",
                ...(isAriaBridge ? { Authorization: `Bearer ${bridgeToken}` } : {})
            },
            ...(isAriaBridge ? { maxRedirects: 0, proxy: false as const } : {})
        });
    }

    private redactedUrl(url: string) {
        try {
            const target = new URL(url);
            return `${target.protocol}//${target.host}/[redacted]`;
        } catch {
            return "[invalid webhook URL]";
        }
    }
}
