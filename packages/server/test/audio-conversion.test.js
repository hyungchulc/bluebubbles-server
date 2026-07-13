import fs from "fs";
import os from "os";
import path from "path";

jest.mock("electron", () => ({ nativeImage: {} }));

import { Server } from "@server";
import { FileSystem } from "@server/fileSystem";
import { convertAudio } from "../src/server/databases/imessage/helpers/utils";

const convertDir = path.join(os.tmpdir(), `bluebubbles-audio-conversion-${process.pid}`);

beforeEach(() => {
    fs.rmSync(convertDir, { force: true, recursive: true });
    FileSystem.convertDir = convertDir;
    FileSystem.convertCafToM4a = jest.fn(async (_sourcePath, outputPath) => {
        fs.writeFileSync(outputPath, Buffer.from("m4a"));
    });
    Server.mockReturnValue({ log: jest.fn() });
});

afterAll(() => {
    fs.rmSync(convertDir, { force: true, recursive: true });
});

test("converts CAF voice attachments to accurately named M4A metadata", async () => {
    const sourcePath = "/tmp/Audio Message.caf";
    const attachment = {
        guid: "voice-guid",
        originalGuid: null,
        uti: "com.apple.coreaudio-format",
        mimeType: null,
        filePath: sourcePath,
        transferName: "Audio Message.caf",
        getMimeType: () => "audio/x-caf"
    };

    const outputPath = await convertAudio(attachment);

    expect(outputPath).toBe(path.join(convertDir, "voice-guid", "Audio Message.caf.m4a"));
    expect(FileSystem.convertCafToM4a).toHaveBeenCalledWith(sourcePath, outputPath);
    expect(attachment.mimeType).toBe("audio/mp4");
    expect(attachment.transferName).toBe("Audio Message.m4a");
    expect(attachment.filePath).toBe(outputPath);
});
