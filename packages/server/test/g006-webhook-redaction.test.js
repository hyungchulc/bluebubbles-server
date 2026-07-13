import fs from "fs";
import path from "path";
import axios from "axios";
import { Server } from "@server";
import { WebhookService } from "../src/server/services/webhookService";

jest.mock("axios", () => ({ post: jest.fn() }));
jest.mock("@server/lib/logging/Loggable", () => ({
    Loggable: class {
        log = { debug: jest.fn() };
    }
}));

const source = fs.readFileSync(path.resolve(__dirname, "../src/server/services/webhookService/index.ts"), "utf8");
const token = "A".repeat(48);

const flushWebhook = () => new Promise(resolve => setImmediate(resolve));

describe("G006 webhook authentication and log redaction", () => {
    beforeEach(() => {
        jest.clearAllMocks();
        axios.post.mockResolvedValue({ status: 200 });
    });

    test("every WebhookService log path avoids raw URLs and exception text", () => {
        expect(source).not.toMatch(/this\.log\.[^(]+\([^\n]*\$\{i\.url\}/u);
        expect(source).not.toMatch(/this\.log\.[^(]+\([^\n]*ex\?\.(message|response\?\.statusText)/u);
    });

    test("the webhook log formatter retains only protocol and host", () => {
        expect(source).toMatch(/target\.protocol/u);
        expect(source).toMatch(/target\.host/u);
        expect(source).toMatch(/\/\[redacted\]/u);
        expect(source).toMatch(/invalid webhook URL/u);
    });

    test("converts the fragment token to Authorization only for the exact Aria bridge endpoint", async () => {
        Server.mockReturnValue({
            repo: {
                getWebhooks: jest.fn().mockResolvedValue([
                    {
                        events: '["*"]',
                        url: `http://127.0.0.1:3099/webhook/bluebubbles#aria-bridge-token=${token}`
                    }
                ])
            }
        });

        await new WebhookService().dispatch({ type: "message", data: {} });
        await flushWebhook();

        expect(axios.post).toHaveBeenCalledWith(
            "http://127.0.0.1:3099/webhook/bluebubbles",
            { type: "message", data: {} },
            {
                headers: {
                    Authorization: `Bearer ${token}`,
                    "Content-Type": "application/json"
                },
                maxRedirects: 0,
                proxy: false
            }
        );
    });

    test("never forwards an Aria fragment token to a non-Aria webhook", async () => {
        Server.mockReturnValue({
            repo: {
                getWebhooks: jest.fn().mockResolvedValue([
                    {
                        events: '["*"]',
                        url: `https://example.com/hook#aria-bridge-token=${token}`
                    }
                ])
            }
        });

        await new WebhookService().dispatch({ type: "message", data: {} });
        await flushWebhook();

        expect(axios.post).toHaveBeenCalledWith(
            "https://example.com/hook",
            { type: "message", data: {} },
            { headers: { "Content-Type": "application/json" } }
        );
    });

    test("failure logs contain only the redacted URL and numeric status", async () => {
        const secret = "fragment-secret-value";
        const pathSecret = "path-secret-value";
        const service = new WebhookService();
        Server.mockReturnValue({
            repo: {
                getWebhooks: jest.fn().mockResolvedValue([
                    {
                        events: '["*"]',
                        url: `https://alice:password@example.com/hook/${pathSecret}?sig=query-secret#${secret}`
                    }
                ])
            }
        });
        axios.post.mockRejectedValue({
            message: `request failed for ${secret}`,
            response: { status: 502, statusText: secret }
        });

        await service.dispatch({ type: "message", data: {} });
        await flushWebhook();

        const logs = service.log.debug.mock.calls.flat().join("\n");
        expect(logs).toContain("HTTP 502");
        expect(logs).not.toContain("alice");
        expect(logs).not.toContain("password");
        expect(logs).not.toContain("query-secret");
        expect(logs).not.toContain(pathSecret);
        expect(logs).not.toContain(secret);
    });
});
