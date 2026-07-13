jest.mock("@server/helpers/utils", () => {
    let id = 0;
    return { generateUuid: () => `transaction-${++id}` };
});

import { TransactionManager } from "../src/server/managers/transactionManager";
import { TransactionPromise, TransactionType } from "../src/server/managers/transactionManager/transactionPromise";

describe("TransactionManager lifecycle", () => {
    afterEach(() => jest.useRealTimers());

    test("finds an active transaction by ID", () => {
        const manager = new TransactionManager();
        const transaction = new TransactionPromise(TransactionType.OTHER);

        manager.add(transaction);

        expect(manager.find(transaction.transactionId)).toBe(transaction);
        transaction.resolve("done");
    });

    test("removes resolved and rejected transactions", async () => {
        const manager = new TransactionManager();
        const resolved = new TransactionPromise(TransactionType.MESSAGE);
        const rejected = new TransactionPromise(TransactionType.CHAT);
        manager.add(resolved);
        manager.add(rejected);

        resolved.resolve("message-guid");
        rejected.reject("helper error");

        await expect(resolved.promise).resolves.toMatchObject({ identifier: "message-guid" });
        await expect(rejected.promise).rejects.toBe("helper error");
        expect(manager.find(resolved.transactionId)).toBeNull();
        expect(manager.find(rejected.transactionId)).toBeNull();
        expect(manager.promises.size).toBe(0);
    });

    test("removes timed-out transactions without waiting for the production timeout", async () => {
        jest.useFakeTimers();
        const manager = new TransactionManager();
        const transaction = new TransactionPromise(TransactionType.ATTACHMENT, 25);
        manager.add(transaction);

        jest.advanceTimersByTime(25);

        await expect(transaction.promise).rejects.toBe("Transaction timeout");
        expect(manager.find(transaction.transactionId)).toBeNull();
        expect(manager.promises.size).toBe(0);
    });
});
