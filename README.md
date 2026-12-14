# IP PDU Builder

A React + TypeScript + Vite tool for building, inspecting and exporting IPv4 and IPv6 protocol data units. All headers, checksums and address parsing are implemented from scratch — no external IP libraries.

## Features

- **IPv4 builder**
  - Fixed version, IHL (5–15 words), ToS, total length, ID, flags (Reserved/DF/MF), fragment offset, TTL, protocol (common presets or custom), source/destination octets, header options/padding, and a hex payload field.
  - **Auto-calculate toggles** for IHL, total length and header checksum are on by default. Uncheck one to enter a manual value, including values that intentionally disagree with the rest of the PDU.
  - Auto IHL is `5 + number of 4-byte option rows`. Adding or removing a row changes IHL; editing bytes inside an existing row does not.
  - Auto total length is the actual header length plus the payload length. Auto checksum is recomputed from the current header and options.
  - Header options are edited as rows of four byte inputs, one 32-bit word per row. Options are checked against `(IHL - 5) * 4` bytes.
- **IPv6 builder**
  - Traffic class, 20-bit flow label, payload length, next header (common presets or custom), hop limit, source and destination addresses.
  - Accepts `::` compression and normalizes addresses to eight lowercase hextets on blur.
  - **Extension-header chain editor** with documented templates: Hop-by-Hop Options, Routing (including SRH), Fragment, Authentication Header, Destination Options, Mobility, HIP and Shim6.
  - **Custom / experimental extension headers** accept any 0–255 Next Header type and a raw body, for unregistered types.
  - Next Header link bytes are generated automatically: base header → first extension → … → final upper-layer protocol.
  - **Duplicate detection:** every extension type may appear once, except Destination Options (type 60), which may appear twice. Violations show an error banner.
  - **Long-chain guard:** chains over 8 headers show an "unusually long" error, and the Add button stops at a practical 16-header limit.
  - **Payload hex field** appended after the extension chain.
  - **Auto Payload Length** (extension chain + payload) is on by default; turn it off to keep a manual value and intentionally mismatch the PDU.
  - **Automatic IPv6 jumbograms (RFC 2675):** when auto Payload Length sees more than 65,535 bytes, the builder sets Payload Length to 0 and adds or merges a Jumbo Payload option into a Hop-by-Hop header. The header is removed again when the payload shrinks back.
- **PDU gallery**
  - One menu button in the header opens a modal library of prebuilt edge-case PDUs (IPv4 and IPv6).
  - Each case shows a plain-language description, field-by-field notes and a hex stream preview; huge jumbograms are truncated with a note.
  - **RFC 894 Ethernet framing notes** appear for every case: IPv4 cases show EtherType `0x0800`, the 46-octet minimum Ethernet data field and how many zero padding octets are required; IPv6 cases cite RFC 2464 and EtherType `0x86DD` instead, since RFC 894 is IPv4-only.
  - A dedicated **IPv4 padded to 46-octet Ethernet minimum** case previews a 20-byte IPv4 datagram followed by 26 zero padding octets. Copy includes the 46-octet Ethernet data field, while **Open in builder** loads only the 20-byte IPv4 PDU so Total Length stays 20.
  - A second padded case shows a synthetic **IPv6 No Next Header (59)** packet: a valid but rare 40-byte IPv6 PDU plus 6 zero padding octets under RFC 2464, flagged as unusual traffic that naive parsers may mishandle.
  - **Open in builder** loads the exact IP bytes into the matching builder, so every field stays editable.
  - Intentionally malformed cases are labelled "Invalid by design".
- **Your own PDU library**
  - **Save current PDU** in the header stores the active builder output in this browser's `localStorage`, with a name and optional flavor text.
  - Saved PDUs get their own **Your PDUs** section at the top of the gallery, with the same live hex preview and **Open in builder** action.
  - Reopening the app later keeps the saved PDUs; they survive browser restarts until site data is cleared.
  - Any saved PDU can be deleted from its detail pane, with a confirmation step.
  - Saving over an existing PDU requires selecting it as the target and typing `overwriting PDU` to enable the overwrite button. The always-visible hex preview shows exactly which bytes will replace it.
- **Import builder**
  - Paste an existing PDU as hex bytes and load it into the matching builder.
  - The IP version is detected from the first nibble and shown live; loading switches to that tab automatically.
  - IPv4 imports preserve IHL, option rows, total length, checksum and payload exactly by turning the related auto toggles off.
  - IPv6 imports preserve the declared Payload Length and parse known extension headers back into their template editors.
  - Invalid hex, unsupported versions and truncated headers show an inline error instead of changing the builder.
- **Live output**
  - Space-separated hex stream.
  - xxd-style hex dump with ASCII column.
  - Java `byte[] pdu = { ... };` snippet.
  - Copy buttons and binary `.bin` export, ready for any hex editor.
- **Validation**
  - Inline errors appear directly above each control.
  - Grayish-red (`#f0c0c0`) feedback while editing an invalid value; classic red (`#ff0000`) after blur if the value is still invalid.
  - Errors use `role="alert"`; tabs and form controls have ARIA labels.
- **Responsive UI** with a light theme, keyboard-accessible tabs, and reduced-motion support.

## Getting started

Requires Node.js 20.19+ (Vite 8) and a modern browser.

```bash
npm install
npm run dev
```

Other scripts:

```bash
npm run build     # Type-check and create a production build in dist/
npm run preview   # Serve the production build
npm run lint      # TypeScript type check (no ESLint in this scaffold)
npm test          # Run core PDU tests with Node's built-in test runner
```

## PDU reference

[`PDU_CASES.md`](PDU_CASES.md) catalogs the special-case PDUs this tool can build, with a hex dump for each one plus an explanation of the family (IPv4 or IPv6), the field breakdown and why the case is special. The dumps are generated from the project's own encoders, so they match the app's preview.

## Deployment

`npm run build` uses Vite's relative base path (`base: './'`). The generated `dist/` folder can be served from a domain root, a subdirectory, or a GitHub Pages project site without rewriting asset URLs.

The GitHub Actions workflow in `.github/workflows/ci.yml`:

- runs on pushes to `main`/`master`, pull requests, and manual dispatch;
- installs dependencies with `npm ci`, type-checks, runs the test suite and builds;
- uploads `dist/` and deploys it to GitHub Pages for non-PR runs.

To enable deployment, open the repository's **Settings → Pages** and set **Source** to **GitHub Actions** once. No extra extension or build service is required.

## Project structure

```text
src/
  App.tsx                 Tab shell and existing-PDU import panel
  main.tsx                React entry point
  style.css               Application theme, layout and validation styles
  components/
    Field.tsx             Label/error/control/help wrapper, NumberField and AutoToggle
    HexPreview.tsx        Hex stream, dump, Java array, copy and export
    Ipv4Builder.tsx       IPv4 form state, validation and live preview
    Ipv6Builder.tsx       IPv6 form state, validation and live preview
    PduGallery.tsx        Modal edge-case library plus the user's saved PDUs
    SavePduDialog.tsx     Name, flavor, hex preview and overwrite confirmation
    useDialogBehavior.ts  Shared focus trap, Escape close and scroll lock
  core/
    fields.ts             Number, hex, IPv4 and IPv6 parsing/validation
    hex.ts                Hex stream, hex dump and Java array formatting
    ipv4.ts               Ipv4Pdu class, byte encoding and checksum
    ipv6.ts               Ipv6Pdu class, base header, extension chain and payload
    ipv6Extensions.ts     Documented and custom extension-header encoders plus chaining
    pduGallery.ts         Prebuilt edge-case PDUs generated by the core encoders
    protocols.ts          Protocol / next-header presets
    savedPdus.ts          localStorage model, validation, upsert helpers and hex codec
tests/
  core.test.ts            Checksum, encoding, round-trip, import-chain and validation tests
```

## Implementation notes

- **Payload handling.** Both builders append a hex payload. IPv4 auto total length includes the payload. IPv6 Payload Length counts the extension-header chain plus payload, never the 40-byte base header.
- **Ethernet padding (RFC 894 / RFC 2464).** Ethernet requires a 46-octet minimum data field. Gallery cases keep IP bytes separate from any link-layer padding, so padding is shown in the preview for the padded IPv4 and IPv6 cases but never imported into the IP builder, IP length fields or checksums.
- **IPv6 extension headers.** Each entry is encoded as complete bytes with its Next Header byte initially zero; the chain helper then rewrites those bytes so each header points to the next, and the final header points at the selected upper-layer protocol. Generic options headers are padded to an 8-octet boundary with zero bytes (Pad1). Fragment offsets are entered in bytes, validated as multiples of 8, and stored in 8-byte units.
- **Custom extension types.** The raw template lets you choose any 0–255 Next Header value, so experimental (253/254), unassigned or private extension types can still be built and inspected.
- **Hop-by-Hop ordering.** The builder warns when a Hop-by-Hop header is not first in the chain, because routers expect it immediately after the base header.
- **Extension uniqueness and length.** Each extension type is checked by encoded type and may appear at most once, except Destination Options (type 60), which may appear twice. IPv6 has no fixed extension-count maximum, so the tool caps chains at 16 headers and shows an "unusually long" error once a chain passes 8 headers.
- **Intentional mismatches.** When you turn off auto Payload Length or auto checksum, the manual value is kept even if it differs from the built PDU, and a warning explains the mismatch.
- **IPv4 flags** use the standard bit order: Reserved (evil bit) at `0x4` of the 3-bit flag group, DF, then MF. In byte 6 these occupy bits `0x80`, `0x40`, and `0x20`.
- **Fragment offset** is entered in bytes, must be a multiple of 8, and is stored as the 13-bit field in 8-byte units. The maximum representable value is `8191 × 8 = 65528` bytes.
- **Invalid previews.** While fields are invalid, the preview uses clamped/corrected values so the hex view keeps updating. A warning tells you the output is not exact until the highlighted fields are fixed.
- **Importing an existing PDU.** The shared import panel parses loose hex (spaces, commas and `0x` prefixes are ignored), detects the version from the first nibble, validates the header (and IPv6 extension chain), then remounts the matching builder from the parsed state. Imported auto fields start in manual mode so the original bytes round-trip exactly; you can re-enable auto calculations afterward. Jumbograms are the exception: they start with auto Payload Length on so the Jumbo Payload option can be re-derived while editing, and it is removed automatically if the payload drops back to 65,535 bytes or less.
- **Saved PDU storage.** The library is stored under `ip-pdu-builder.saved-pdus.v1` in `localStorage` as compact uppercase hex plus metadata. Loading tolerates damaged JSON and drops individual invalid entries; write failures (private mode or a full quota) are reported inline and never replace the in-memory list. Storage is per browser and origin, so saved PDUs do not sync between devices.
- **IPv6 address syntax** supports standard hex hextets and one `::`. Embedded IPv4 notation (`::ffff:192.0.2.1`) and zone IDs (`%eth0`) are rejected.
- The scaffold was Vite's vanilla TypeScript template; React, React DOM, the React Vite plugin and their type packages were added to match the React specification.

## Asset cleanup

The default Vite hero image, framework logos, icon sprite and template CSS were removed. `public/favicon.svg` is a small custom IP-themed icon. When adding new UI, keep `src/style.css` scoped to the application and prune assets that are no longer referenced so they do not ship in `dist/`.
