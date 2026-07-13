import http from "http";
import path from "path";
import Koa from "koa";
import { md, pki } from "node-forge";
import { DataSource, EntitySchema } from "typeorm";

const axios = require(path.join(path.dirname(require.resolve("axios/package.json")), "dist/node/axios.cjs"));

const listen = server => new Promise(resolve => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));

const close = server => new Promise((resolve, reject) => server.close(error => (error ? reject(error) : resolve())));
const typeOrmTest = process.versions.modules === "116" ? test : test.skip;

describe("G006 upgraded production dependencies", () => {
    test("Koa preserves Host, trusted proxy IP, and query-token parsing", async () => {
        const app = new Koa();
        app.proxy = true;
        app.use(ctx => {
            ctx.body = {
                host: ctx.host,
                ip: ctx.ip,
                token: ctx.query.token,
                authorization: ctx.get("authorization")
            };
        });
        const server = http.createServer(app.callback());
        const port = await listen(server);

        try {
            const response = await axios.get(`http://127.0.0.1:${port}/?token=query-secret`, {
                proxy: false,
                headers: {
                    Host: "api.example.test",
                    "X-Forwarded-For": "203.0.113.9",
                    Authorization: "Bearer header-secret"
                }
            });

            expect(response.data).toEqual({
                host: "api.example.test",
                ip: "203.0.113.9",
                token: "query-secret",
                authorization: "Bearer header-secret"
            });
        } finally {
            await close(server);
        }
    });

    test("Axios bounds local responses and strips credentials on cross-origin redirects", async () => {
        let redirectedHeaders = null;
        const target = http.createServer((request, response) => {
            redirectedHeaders = request.headers;
            response.setHeader("Content-Type", "application/json");
            response.end(JSON.stringify({ ok: true }));
        });
        const targetPort = await listen(target);
        const source = http.createServer((request, response) => {
            if (request.url === "/large") {
                response.end("x".repeat(64));
                return;
            }
            response.statusCode = 302;
            response.setHeader("Location", `http://127.0.0.1:${targetPort}/target`);
            response.end();
        });
        const sourcePort = await listen(source);

        try {
            await expect(
                axios.get(`http://127.0.0.1:${sourcePort}/large`, { maxContentLength: 8, proxy: false })
            ).rejects.toThrow(/maxContentLength/iu);

            const response = await axios.get(`http://127.0.0.1:${sourcePort}/redirect`, {
                maxRedirects: 2,
                proxy: false,
                headers: {
                    Authorization: "Bearer redirect-secret",
                    Cookie: "session=redirect-secret",
                    "Proxy-Authorization": "Basic redirect-secret"
                }
            });

            expect(response.data).toEqual({ ok: true });
            expect(redirectedHeaders.authorization).toBeUndefined();
            expect(redirectedHeaders.cookie).toBeUndefined();
            expect(redirectedHeaders["proxy-authorization"]).toBeUndefined();
        } finally {
            await close(source);
            await close(target);
        }
    });

    test("node-forge generates and reparses the certificate shape used by CertificateService", () => {
        const keys = pki.rsa.generateKeyPair({ bits: 512, e: 0x10001 });
        const certificate = pki.createCertificate();
        certificate.publicKey = keys.publicKey;
        certificate.serialNumber = "01";
        certificate.validity.notBefore = new Date(Date.now() - 1_000);
        certificate.validity.notAfter = new Date(Date.now() + 60_000);
        certificate.setSubject([{ name: "commonName", value: "bluebubbles.local" }]);
        certificate.setIssuer(certificate.subject.attributes);
        certificate.sign(keys.privateKey, md.sha256.create());

        const parsed = pki.certificateFromPem(pki.certificateToPem(certificate));
        expect(parsed.subject.getField("CN").value).toBe("bluebubbles.local");
        expect(parsed.verify(parsed)).toBe(true);
        expect(pki.privateKeyFromPem(pki.privateKeyToPem(keys.privateKey))).toBeDefined();
    });

    typeOrmTest("TypeORM saves and updates config, webhook, and scheduled-message records", async () => {
        const schemas = [
            new EntitySchema({
                name: "Config",
                tableName: "config",
                columns: {
                    name: { type: String, primary: true },
                    value: { type: String, nullable: true }
                }
            }),
            new EntitySchema({
                name: "Webhook",
                tableName: "webhook",
                columns: {
                    id: { type: Number, primary: true, generated: true },
                    url: { type: String, unique: true },
                    events: { type: String }
                }
            }),
            new EntitySchema({
                name: "ScheduledMessage",
                tableName: "scheduled_message",
                columns: {
                    id: { type: Number, primary: true, generated: true },
                    type: { type: String },
                    payload: { type: "simple-json" },
                    status: { type: String, default: "pending" }
                }
            })
        ];
        const dataSource = new DataSource({
            type: "better-sqlite3",
            database: ":memory:",
            synchronize: true,
            entities: schemas
        });
        await dataSource.initialize();

        try {
            const config = dataSource.getRepository("Config");
            await config.save({ name: "password", value: "before" });
            await config.update({ name: "password" }, { value: "after" });
            expect(await config.findOneBy({ name: "password" })).toMatchObject({ value: "after" });

            const webhooks = dataSource.getRepository("Webhook");
            const webhook = await webhooks.save({ url: "https://example.test/hook", events: '["message"]' });
            await webhooks.update({ id: webhook.id }, { events: '["message","chat"]' });
            expect(await webhooks.findOneBy({ id: webhook.id })).toMatchObject({ events: '["message","chat"]' });

            const scheduled = dataSource.getRepository("ScheduledMessage");
            const message = await scheduled.save({ type: "send-message", payload: { message: "hello" } });
            await scheduled.update({ id: message.id }, { status: "complete" });
            expect(await scheduled.findOneBy({ id: message.id })).toMatchObject({
                payload: { message: "hello" },
                status: "complete"
            });
        } finally {
            await dataSource.destroy();
        }
    });
});
