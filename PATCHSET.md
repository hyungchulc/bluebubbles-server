# Private API patch set

This branch carries the Server side of an experimental BlueBubbles Private API
patch set. It adds authenticated, scoped Helper calls for exact-message read and
played receipts, richer message metadata, safer attachment recovery, bounded
partial-mutation errors, transaction cleanup, and duplicate-safe webhook
handling.

Voice attachments converted from CAF are reported as M4A/AAC only after a real
M4A conversion succeeds. The dedicated regression test is separate from the
repository's default Jest command.

## Validation

Use the Node.js version declared by the repository, then run:

```sh
npm ci
npm test
npx jest --runInBand --config ./packages/server/jest.audio-conversion.config.js
npm run build
```

The embedded macOS 11+ Helper dylib is paired with its MD5 sidecar and a build
record containing the source-state and artifact SHA-256 values.

The paired Helper branch is `hyungchulc/bluebubbles-helper` at
`aria/played-receipts`. This is a fork patch and is not an upstream BlueBubbles
release. Server and Helper revisions should be updated together.
