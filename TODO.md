# IP PDU Builder — TODO Specification

## Project Goal
Provide a modern React (TypeScript + Vite) GUI tool that allows creating, reading, and exporting IPv4 and IPv6 Protocol Data Units (PDUs). The tool should output:
- Hex stream
- Hex dump
- Java byte array / binary file (for opening in a hex editor)

No external IP parsing libraries should be used; all header construction/validation is implemented from scratch.

## Status

Phases 0-5 are implemented, with core unit tests added. IPv6 extension headers, payload and jumbograms (RFC 2675) are implemented in Phase 3.3/6. Remaining backlog: persistence, random generation, and tagging.

---

## 1. IPv4 Header Fields (20 bytes minimum, up to 60 with options)

| Bits | Field | Size | Range / Notes |
|------|-------|------|---------------|
| 0‑3  | **Version** | 4 bits | Must be `0x4` (hard‑coded, display as `4`) |
| 4‑7  | **IHL** (Internet Header Length) | 4 bits | **0x5 … 0xF** (5 … 15 words = 20 … 60 bytes). Minimum 5 because a valid IPv4 header is at least 20 bytes. |
| 8‑15 | **Type of Service (ToS)** | 8 bits | 0‑255 |
| 16‑31 | **Total Length** | 16 bits | Total packet length in bytes (including header). Min 20, max 65535. |
| 32‑47 | **Identification** | 16 bits | 0‑65535 |
| 48‑50 | **Flags** | 3 bits (within DF/MF bits) | Bit 0: DF (Don't Fragment), Bit 1: MF (More Fragments), Bit 2: Reserved |
| 51‑63 | **Fragment Offset** | 13 bits | Measured in 8‑byte units. 0‑65527 |
| 64‑71 | **Time to Live (TTL)** | 8 bits | 0‑255 |
| 72‑79 | **Protocol** | 8 bits | e.g. 6=TCP, 17=UDP, 1=ICMP |
| 80‑95 | **Header Checksum** | 16 bits | One's complement of one's complement sum of all 16‑bit words in header (with checksum = 0). Compute on every change. |
| 96‑127 | **Source Address** | 32 bits (4 octets) | Each octet 0‑255. Dotted‑decimal notation. |
| 128‑161 | **Destination Address** | 32 bits (4 octets) | Same as source. |
| 162‑... | **Options (padding)** | variable | If IHL > 5, the remaining bytes are options + padding. For simplicity, we will fixed IHL to 5 (20 bytes) by default, but provide a dropdown to set IHL 5‑15 and render placeholder option bytes. |

### IPv4 Validation Rules (GUI)
- **Version**: disabled, always shows `4`.
- **IHL**: spinner or dropdown 5‑15. Second nibble must be `5‑F`. If user types < 5, auto‑correct to 5 on blur. While typing, show error line in **grayish red** (`#f0c0c0` background with red tint). On blur, if invalid, turn classic **error red** (`#ff0000`).
- **ToS, Total Length, Identification, Flags, Fragment Offset, TTL, Protocol, Header Checksum**: each has an allowed range (0‑255 for 8‑bit fields, 0‑65535 for 16‑bit). Apply same grayish‑red / error‑red feedback.
- **Source/Destination Address**: four octet inputs. Each octet 0‑255. Validate on each keystroke and on blur. If any octet out of range, show error above that octet field.
- **Options**: optional hex textarea for raw bytes when IHL > 5. Not validated deeply – just ensure length matches (IHL‑5) * 4 bytes.

---

## 2. IPv6 Header Fields (40 bytes base, no options in base)

| Bits | Field | Size | Range / Notes |
|------|-------|------|---------------|
| 0‑3  | **Version** | 4 bits | Must be `0x6` (hard‑coded, display as `6`) |
| 4‑11 | **Traffic Class** | 8 bits | 0‑255 |
| 12‑29 | **Flow Label** | 20 bits | 0‑0xFFFFF (1 048 575) |
| 30‑45 | **Payload Length** | 16 bits | Length of all extension headers + transport header. 0‑65535, except `0` when a Jumbo Payload option supplies the real length (jumbogram, RFC 2675). |
| 46‑53 | **Next Header** | 8 bits | e.g. 6=TCP, 17=UDP, 58=ICMPv6, 0=Hop-by-Hop. |
| 54‑61 | **Hop Limit** | 8 bits | 0‑255. Decremented by each router. |
| 62‑193 | **Source Address** | 128 bits (16 octets) | Hex colon‑separated format (e.g. `2001:db8::1`). Each hextet 0‑FFFF. |
| 194‑225 | **Destination Address** | 128 bits (16 octets) | Same format as source. |

### IPv6 Validation Rules (GUI)
- **Version**: disabled, always shows `6`.
- **Traffic Class**: 0‑255 spinner/input. Grayish‑red / error‑red feedback.
- **Flow Label**: 0‑0xFFFFF. Implement as decimal input with max enforcement.
- **Payload Length**: 0‑65535. Auto by default: extension-header chain length + payload length. Turn off the toggle to keep a manual value, even when it disagrees with the built bytes. Payloads above 65535 need jumbogram handling (see Phase 6), not a clamped value.
- **Next Header**: dropdown of common protocol numbers (ICMPv6=58, TCP=6, UDP=17, etc.) plus “Custom” field where user can type a value 0‑255. With extensions present, this is the **final** upper-layer protocol; the base header and each extension link to the next automatically.
- **Hop Limit**: 0‑255.
- **Source/Destination Address**: IPv6 address input. Validate each hextet 0‑FFFF. Accept shorthand notation (`::`), but on blur normalize to full 8‑hextet representation. Show error above the field if format invalid. While typing, grayish‑red; on blur, classic red if invalid.
- **Payload**: raw hex textarea appended after the last extension header (or directly after the base header when there are no extensions).
- **Extension Headers**: a chain editor with documented templates plus one raw/custom mode.

### IPv6 Extension Header Chain
- Extensions are edited top-to-bottom in wire order. Each entry can be moved up/down or removed.
- The base header's Next Header points at the first extension; each extension's Next Header points at the next extension; the last points at the final upper-layer protocol. Users never type these link bytes themselves.
- Generic `Next Header / Hdr Ext Len` headers pad their body to a multiple of 8 octets. `Hdr Ext Len` is `(header length / 8) - 1`.
- Templates:
  - **0 — Hop-by-Hop Options**: raw option TLV bytes. Warn when it is not the first extension.
  - **43 — Routing**: Routing Type, Segments Left, raw type-specific data (type 4 = SRH).
  - **44 — Fragment**: 8 bytes, fragment offset entered in bytes and stored in 8-byte units, M flag, 32-bit identification.
  - **51 — Authentication Header (AH)**: 32-bit SPI, 32-bit sequence, raw ICV; Payload Len counts 4-octet units minus 2.
  - **60 — Destination Options**: raw option TLV bytes.
  - **135 — Mobility**: mobility type, manual checksum, raw type-specific data.
  - **139 — HIP**: raw body after Next Header / Hdr Ext Len.
  - **140 — Shim6**: raw body after Next Header / Hdr Ext Len.
  - **Custom / experimental (raw)**: any 0‑255 Next Header type plus a raw body, for unregistered or experimental extension headers (253/254 are the experimental values).
- Every extension field follows the same grayish‑red/error‑red validation pattern. Template-specific numeric fields validate range (and fragment offset validates a multiple of 8).
- **Uniqueness:** every extension type may appear at most once, except Destination Options (type 60), which may appear twice. Duplicates are reported as an error banner.
- **Chain length:** IPv6 does not define a hard maximum, but this tool caps the chain at 16 headers. Chains longer than 8 show an "unusually long" error banner so accidental header spam is visible.
- Payload Length counts the whole extension chain plus the payload, never the 40-byte base header.

---

## 3. GUI Design Specification

### Overall Layout
- **Tabbed interface**: "IPv4 PDU Builder" and "IPv6 PDU Builder".
- Each tab contains:
  - **Header Configuration section**: organized as a vertical stack of form groups.
  - **Hex Preview section**: live display of the constructed PDU in three formats.
  - **Output section**: buttons to copy hex stream, export as binary file.

### Form Group Patterns
Each field group follows this structure:
1. **Label** (e.g., "Version", "Source Address").
2. **Control**: 
   - For fixed/readonly fields: simple `<span>` or disabled `<input>`.
   - For editable fields: `<input type="number">` (or `<input type="text">` for IPv6 hextets) with immediate onChange validation.
   - For dropdowns: `<select>` with options.
3. **Error message** `<p class="error">` placed **directly above** the control.
   - While the field is “dirty” (user has interacted) **and** the value is invalid → background `#f0c0c0` (grayish red) with red text.
   - After user **blurs** the field and it is still invalid → background `#ff0000` (classic red) with white text, error message stays.
   - When valid → no background highlight, normal text color.
4. **Help text** (optional) displayed below the error, hidden when not needed.

### IPv4 Specific Controls
| Field | Control Type | Validation |
|------|--------------|------------|
| Version | disabled span | N/A |
| IHL | `<select><option value="5">5</option>...<option value="15">15</option></select>` | Min 5, max 15. On blur <5 → set to 5. |
| ToS | `<input type="number" min="0" max="255">` | Range check |
| Total Length | `<input type="number" min="20" max="65535">` | Min 20 (header only) |
| Identification | `<input type="number" min="0" max="65535">` | Range check |
| Flags | three checkboxes: DF, MF, Reserved | Boolean |
| Fragment Offset | `<input type="number" min="0" max="65527" step="8">` | Must be multiple of 8 (or we allow any and mask) |
| TTL | `<input type="number" min="0" max="255">` | Range check |
| Protocol | `<select>` with common values + custom | Value check |
| Header Checksum | `<input type="number" min="0" max="65535">` auto‑computed; user may override but checksum will be recomputed on loss of focus. |
| Source Address | four `<input type="number" min="0" max="255">` in a row (or a single text field that we parse) | Each octet 0‑255 |
| Destination Address | same as source | same |

### IPv6 Specific Controls
| Field | Control Type | Validation |
|------|--------------|------------|
| Version | disabled span | N/A |
| Traffic Class | `<input type="number" min="0" max="255">` | Range check |
| Flow Label | `<input type="number" min="0" max="1048575">` | Max 0xFFFFF |
| Payload Length | `<input type="number" min="0" max="65535">` | Range check |
| Next Header | `<select>` (common protocols) + optional `<input type="number" min="0" max="255">` custom | Value check |
| Hop Limit | `<input type="number" min="0" max="255">` | Range check |
| Source Address | `<input type="text">` accepting IPv6 colon‑hex (e.g. `2001:db8::1`) | On blur: normalize, validate 8 hextets. While typing: grayish‑red if format partially invalid. |
| Destination Address | same as source | same |

### Hex Preview Panels
1. **Hex Stream**: single line `45 00 00 31 ...` (space‑separated bytes). Updated whenever the header changes.
2. **Hex Dump**: multi‑line format, 16 bytes per line, offset on the left (similar to `xxd` output). Calculated from the raw byte array.
3. **Java Byte Array**: text area showing `byte[] pdu = {0x45, 0x00, ...};` ready to copy into Java source.

### Output / File Export
- **Copy Hex Stream** button → copies the hex stream string to clipboard.
- **Export as Binary File** button → creates a `Blob` of the raw bytes and triggers a `<a download="ipv4-pdu.bin">` download. The file can be opened in any hex editor (010 Editor, HxD, etc.).
- For IPv6, same export logic.

---

## 4. Cleanup Point — Remove Unused Vite CSS and Images

When the Vite React TypeScript template is scaffolded, it includes:
- `src/assets/react.svg` and `vite.svg`.
- Default CSS in `src/index.css` with some base resets and `@font-face` declarations.

**Action items:**
- [x] Inspect `src/index.css` and remove any rules that are not used by our custom components (usually the reset and `font-family` are fine; keep them or strip to a minimal `*:focus { outline: 2px solid }`).
- [x] Remove `react.svg` and `vite.svg` from `src/assets/` if we do not use them in the UI.
- [x] Update `index.html` `<link rel="icon">` if we replace the default favicon, or just keep the Vite favicon.
- [x] Run `npm run build` and check the generated `dist/` size; unused assets should not be present.
- [x] Add a lint rule or comment reminding future developers to prune assets.

---

## 5. Execution Plan (Phases)

### Phase 0 — Project Setup (completed)
- [x] Scaffolded Vite React TypeScript project.
- [x] Installed dependencies.

### Phase 1 — Core PDU Logic (2‑3 days)
- [x] Implement `Ipv4Pdu` class with:
  - Constructor that accepts fields or default values.
  - `toByteArray()` method returning `Uint8Array` (20 + options bytes, plus optional payload bytes).
  - `fromByteArray(bytes: Uint8Array)` static method for reading.
  - Checksum calculation (header only, with IHL=5).
  - Validation helpers for each field.
- [x] Implement `Ipv6Pdu` class with:
  - Constructor / factory with default values.
  - `toByteArray()` returning `Uint8Array` (40 bytes base).
  - `fromByteArray(bytes: Uint8Array)` static method.
  - Validation for address format, ranges.
- [x] Implement a shared `Hex utilities` module:
  - `bytesToHexStream(bytes: Uint8Array): string`
  - `bytesToHexDump(bytes: Uint8Array, lineLength?: number): string`
  - `bytesToJavaArrayString(bytes: Uint8Array): string`

### Phase 2 — React Components — IPv4 Tab (3‑4 days)
- [x] Create `Ipv4Builder.tsx` component.
- [x] Build form groups per the GUI spec, using controlled components.
- [x] Implement inline validation state:
  - `isDirty` flag per field (set on first user interaction).
  - `error` message per field.
  - Apply CSS classes for grayish‑red (while typing, dirty) and error red (on blur, invalid).
- [x] Wire up live hex preview updates (hex stream + dump) whenever any field changes.
- [x] Implement "Copy Hex Stream" and "Export Binary File" buttons.
- [x] Add auto-calculate toggles (default on) for IHL, total length and header checksum, with manual overrides allowed.
- [x] Replace the options textarea with 4-byte rows; auto IHL follows row add/remove, not byte edits.
- [x] Add an IPv4 payload hex field appended after the header.

### Phase 3 — React Components — IPv6 Tab (2‑3 days)
- [x] Create `Ipv6Builder.tsx` component with analogous structure.
- [x] Implement IPv6 address input with normalization on blur.
- [x] Add Next Header dropdown + custom input.
- [x] Live hex preview and export same as IPv4.

### Phase 3.3 — IPv6 Extension Headers & Payload
- [x] Add `src/core/ipv6Extensions.ts` with generic, routing, fragment, AH, mobility and chain helpers.
- [x] Chain extension headers by rewriting each Next Header byte; the last extension points at the final upper-layer protocol.
- [x] Add templates for Hop-by-Hop, Routing, Fragment, AH, Destination Options, Mobility, HIP and Shim6.
- [x] Add a raw/custom extension mode with a user-selected 0‑255 Next Header type.
- [x] Add an IPv6 payload hex field appended after the extension chain.
- [x] Auto Payload Length (chain + payload) with a manual override toggle and mismatch warning.
- [x] Add extension-editor styling, mobile stacking, and per-field validation feedback.
- [x] Add unit tests for padding, each template, chaining, payload length and round-trips.

### Phase 3.4 — Import an Existing PDU
- [x] Add one hex input shared by both builders.
- [x] Detect the IP version from the first nibble and show it live.
- [x] Load IPv4 headers including IHL, options, payload and manual auto-toggle values.
- [x] Load IPv6 headers, parse the extension chain into matching template entries, and keep declared Payload Length manual.
- [x] Switch to the matching IPv4/IPv6 tab automatically after a successful load.
- [x] Show validation errors for bad hex, unsupported versions, and truncated headers.
- [x] Add `parseIpv6ExtensionChain` tests.

### Phase 4 — Styling & Refinement (2 days)
- [x] Write minimal custom CSS (or tweak `index.css`) to match the spec:
  - Error grayish-red class: `.field-error-gray { background-color: #f0c0c0; color: #d00; }`
  - Error red class: `.field-error { background-color: #ff0000; color: #fff; }`
  - Focus styles, layout (flex or grid), responsive tweaks.
- [x] Remove unused Vite assets (see Cleanup Point).
- [x] Test validation edge cases (IHL < 5, invalid IP octets, etc.).

### Phase 5 — Final QA & Packaging (1‑2 days)
- [x] Build `npm run build` and verify no console errors.
- [x] Run `npm run lint` and fix any TypeScript errors.
- [x] Verify exported binary files open correctly in a hex editor (show expected header bytes).
- [x] Draft a short `README.md` with usage instructions.
- [ ] Tag the repo version `v0.1.0` (optional).

### Phase 6 — Future Extensions (optional, backlog)
- [x] Add extension header editor for IPv6.
- [ ] Add persistence (localStorage) of a built PDU configuration.
- [ ] Add random PDU generator button for each version.
- [x] Add unit tests for the core PDU classes.
- [x] Add IPv6 jumbogram support (RFC 2675) for payloads > 65,535 bytes.
  - [x] **Fixed:** with auto Payload Length on, the builder now writes `Payload Length = 0` for oversized PDUs instead of clamping to 65,535.
  - [x] Auto mode adds the **Jumbo Payload option** (`0xC2`, option data length `4`) with the 32-bit length of everything after the 40-byte base header, including the Hop-by-Hop header.
  - [x] If the chain has a **Hop-by-Hop Options** header, the option is merged into it (any stale option is replaced); otherwise a synthetic Hop-by-Hop header is prepended. A read-only "Jumbo Payload (auto)" card appears in the extension list.
  - [x] A dismissable banner at the top of the IPv6 form explains the jumbogram, links to RFC 2675, and notes whether the header was added or merged.
  - [x] A **Fragment header** alongside a jumbogram shows a warning to remove the Fragment header or reduce the payload to ≤65,535 bytes.
  - [x] Manual Payload Length still allows `0`; an oversized built payload without auto mode is reported by the existing mismatch warning instead of producing a silent jumbogram.
  - [x] Import preserves jumbogram packets: the extension chain (including the Jumbo Payload option) and all trailing payload bytes round-trip, with Payload Length kept manual.
  - [x] Tests cover the boundary/header bytes, 32-bit option encoding, option merging/replacement, and round-trip parsing.

---

## 6. Notes for the Developer

- **No external IP libraries**: All bit‑wise operations, checksums, and format conversion must be hand‑rolled. This keeps the bundle small and avoids dependency conflicts.
- **Type safety**: Use TypeScript interfaces for PDU fields; keep the React state types aligned with the core classes.
- **Performance**: The hex preview should update on every `onChange`; since the PDU is tiny (≤ 40 bytes), re‑computing the byte array each keystroke is negligible.
- **Accessibility**: Ensure error messages are announced by screen readers (use `role="alert"` or ARIA live region).
- **Browser compatibility**: Target modern browsers (Chrome, Edge, Firefox, Safari). No need for IE support.
- **Implementation notes**: The IPv4 flag bits use the standard byte positions (Reserved `0x80`, DF `0x40`, MF `0x20` in byte 6). Fragment offset is entered in bytes and must be a multiple of 8 (maximum representable value 65528). IHL, total length and header checksum auto-calculate by default; turn a toggle off to enter a manual value and intentionally create a mismatched PDU. IPv4 appends the payload hex after the header. IPv6 appends a chained extension-header editor plus payload; Payload Length auto-calculates as chain length + payload length, with a manual override. Payloads larger than 65,535 bytes become jumbograms (RFC 2675): the base Payload Length is written as 0 and a Jumbo Payload option is added to (or merged into) the first Hop-by-Hop header. Extension Next Header link bytes are generated automatically, and custom/experimental extension types accept any 0‑255 value.

---

*This TODO was generated on Thu Dec 10 2026 as part of the IP PDU Builder specification.*