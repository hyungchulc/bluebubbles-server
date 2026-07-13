import { TransactionPromise } from "./transactionPromise";

export class TransactionManager {
    private promises = new Map<string, TransactionPromise>();

    add(promise: TransactionPromise) {
        const { transactionId } = promise;
        this.promises.set(transactionId, promise);
        promise.promise.then(
            () => this.promises.delete(transactionId),
            () => this.promises.delete(transactionId)
        );
    }

    find(transactionId: string): TransactionPromise {
        const promise = this.promises.get(transactionId);
        return promise && !promise.isResolved ? promise : null;
    }
}
