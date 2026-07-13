export const PRIVATE_API_MESSAGES_PROCESS = "com.apple.MobileSMS";
export const PRIVATE_API_FACETIME_PROCESS = "com.apple.FaceTime";

export function selectPrivateApiClient<T>(activeClients: Record<string, T>, requiredProcess: string): T | null {
    if (!requiredProcess) return null;
    return activeClients[requiredProcess] ?? null;
}
