export type PrivateApiPartialMutationData = {
    partial: true;
    readStateChanged: boolean;
    receiptSent: boolean;
};

export class PrivateApiPartialMutationError extends Error {
    data: PrivateApiPartialMutationData;

    constructor(
        message: string,
        evidence: {
            readStateChanged: boolean;
            receiptSent: boolean;
        }
    ) {
        super(message);
        this.name = "PrivateApiPartialMutationError";
        this.data = Object.freeze({
            partial: true,
            readStateChanged: evidence.readStateChanged,
            receiptSent: evidence.receiptSent
        });
    }
}

export const privateApiPartialMutationErrorFromFrame = (
    message: string,
    frame: NodeJS.Dict<any>
): PrivateApiPartialMutationError | null => {
    if (
        frame?.partial !== true ||
        typeof frame?.readStateChanged !== "boolean" ||
        typeof frame?.receiptSent !== "boolean"
    ) {
        return null;
    }
    return new PrivateApiPartialMutationError(message, {
        readStateChanged: frame.readStateChanged,
        receiptSent: frame.receiptSent
    });
};

export const rejectPrivateApiTransactionFromFrame = (
    transaction: TransactionPromise,
    frame: NodeJS.Dict<any>
) => {
    const errorMessage = sanitizePrivateApiError(frame?.error);
    transaction.reject(privateApiPartialMutationErrorFromFrame(errorMessage, frame) ?? errorMessage);
};
import { sanitizePrivateApiError } from "@server/api/security/G002Security";
import { TransactionPromise } from "@server/managers/transactionManager/transactionPromise";
