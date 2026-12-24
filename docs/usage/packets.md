# Packet capture and decoding

[Usage index](../usage.md)

## On this page

- [Local packet capture](#local-packet-capture)
- [Packet metadata](#packet-metadata)
- [Decode loopback packet records](#decode-loopback-packet-records)
- [PPPoE session metadata](#pppoe-session-metadata)

## Local packet capture

Enable `capture` for `observe::capture::{listCaptureDevices, openCapture}`. Linux/macOS require the native libpcap link library and runtime; Windows requires a compatible Npcap SDK import library and installed runtime. The crate does not install or redistribute a driver. Default builds do not enable capture.

Select a device returned by `listCaptureDevices(limit)` (1–4096), then pass `captureOptions` with an explicit device, nonempty native BPF filter, `snapshotLength` (1–65535 bytes) and requested `bufferBytes` (64 KiB–16 MiB). Only local network interfaces are accepted, plus Linux's aggregate `any` device; remote and auxiliary sources such as NFQUEUE are excluded.

The native library enumerates its full device list before the output limit is applied.

`openCapture` requests non-promiscuous capture. Authorize access in the caller/broker before opening. Native permission errors remain errors; Windows Npcap installed with admin-only access may launch its own UAC helper. Opening, enumeration and filtering are synchronous and can wait on native behavior, so use a worker rather than the UI thread. No portable setup deadline is promised.

`pollPacket` returns one borrowed packet or `None` when none is ready. Its data remains valid only while that borrow is held. Dropping the session closes the native handle. No savefile, injection, automatic logging or retry is exposed. Packet debug output omits data, but callers can still read or copy sensitive payloads. A short snapshot can still include credentials or private content.

The filter is installed after native activation: the native buffer may briefly receive unfiltered traffic, although no packets are returned before filter installation succeeds. Filtering is not an authorization boundary. Buffer sizes are requests, not hard total-memory limits; the binding does not expose setter acknowledgements. Activation warnings are treated as errors by the binding.

Lengths and `linkType` describe native capture records, including possible link/pseudoheaders and offload effects; they do not establish physical-wire, application or process byte totals. Timestamps preserve native seconds/microseconds without a monotonic-clock or accuracy guarantee. Statistics preserve raw native counters; availability and filter semantics vary, and zero does not prove no loss. Capture alone does not identify an owning process.

## Packet metadata

Enable `packetInfo` and call `observe::packet::decodePacket(packetFormat, bytes)`. Select the actual `packetFormat::ethernet`, `rawIp`, `linuxSll` (cooked v1), `linuxSll2`, `ppp`, `ieee80211`, or `radiotap` layout. Native capture DLT values and savefile LINKTYPE values are different namespaces: do not blindly cast either into a layout.

Native loopback headers and other layouts need a separate adapter; no automatic guessing is performed.

The result contains source/destination IPs, final parsed IP protocol, optional TCP/UDP ports, and a fragmentation flag. No payload, MAC address, hostname, process identity, local/remote direction or traffic history is returned. IPs and ports remain sensitive metadata. IPv6 scope/interface identity is not encoded in these packet addresses; retain capture-interface context separately.

This is packet evidence, not an established connection or authenticated remote identity.

The parser requires complete declared IP/transport lengths, so short capture snapshots may fail even when some headers are present. Errors do not mean no traffic. Fragmented payloads have no ports; there is no reassembly, checksum verification, decryption or application-protocol inference. Unknown IP protocols can retain their numeric protocol with absent ports.

Records above 65599 bytes are unsupported; jumbo/offload coverage is not promised. Trailing link padding is allowed by the maintained parser.

For `ieee80211` and `radiotap`, only unencrypted, unfragmented data frames with RFC 1042 LLC/SNAP IPv4/IPv6 are decoded. Radiotap fields are skipped using the bounded header length and are not exposed as signal/channel metadata. Management/control frames, protected frames, A-MSDU aggregation, fragmented 802.11 frames and non-RFC 1042 LLC payloads return errors.

Native libpcap DLT 105 and 127 route to these layouts. The format rules follow [libpcap's link-type registry](https://www.tcpdump.org/linktypes/LINKTYPE_IEEE802_11_RADIOTAP.html), the [Radiotap header specification](https://radiotap.org/), Linux's [802.11 header definitions](https://github.com/torvalds/linux/blob/master/include/linux/ieee80211.h), and [RFC 1042](https://www.rfc-editor.org/rfc/rfc1042).

Parsing is pure and uses the optional etherparse dependency without opening sockets or starting capture. Unit fixtures cover Ethernet/raw IP/cooked v1/VLAN, TCP/UDP, both IP versions, truncation and fragments. The isolated Linux capture proof also checks exact IPv4/IPv6 UDP endpoints when both `capture,packetInfo` are enabled.

For deliberately short raw-IP snapshots, `decodeIpSnapshot(bytes)` permits missing payload and returns `ipSnapshot { metadata, incompletePayload }`. It still requires complete IP extension headers and TCP/UDP headers; malformed header lengths fail. Contradictory UDP/IP lengths are rejected rather than accepted through the parser's length fallback.

`incompletePayload` compares available bytes with the declared IP length, not native capture completeness: retain native captured/reported lengths separately. Caller must correctly remove the link header; this function does not infer that offset. Fragmentation, scope, checksum and ownership limits are the same as the complete-record API.

No additional payload retention or allocation is needed. The Linux live proof validates endpoints from 96-byte Ethernet snapshots for both IP versions.

## Linux cooked v2 packet metadata

`observe::packet::packetFormat::linuxSll2` decodes complete Linux cooked-v2 records with packetInfo alone. It shares native capture’s existing cooked-header, hardware/protocol and VLAN validation; malformed headers, mismatched IP version, unsupported hardware/protocol and incomplete declared packets remain errors.

This pure byte parser opens no capture device and supplies no process identity, checksum validation or reassembly. The capture snapshot path still separately permits missing payload explicitly.

## PPP packet metadata

With packetInfo, `decodePacket(packetFormat::ppp, bytes)` decodes the libpcap PPP record layout: optional ff03 address/control bytes, followed by the one- or two-byte protocol field and IP packet. IPv4 protocol0021 and IPv6 protocol0057 share the existing strict IP/transport decoder; compressed21/57 are accepted.

Unknown/control/authentication protocols remain Unsupported, truncated headers and mismatched IP versions fail, and no payload is retained. This adds a packetFormat variant: downstream exhaustive matches must handle ppp.

The capture adapter maps native DLT_PPP9 to this same header decoder before decodeIpSnapshot, retaining explicit incompletePayload when only payload bytes are missing. Other PPP-specific link types such as PPP_HDLC50, PPP_ETHER51 and PPP_PPPD166 are distinct and remain unsupported. Do not pass serial flag/stuffed streams or assume any FCS/checksum validation, decompression, negotiated link state or reassembly.

This inspects capture bytes; it does not implement PPP/VPN connection management.

Format sources: [libpcap PPP layout](https://www.tcpdump.org/linktypes/LINKTYPE_PPP.html), [RFC1661 encapsulation and protocol compression](https://www.rfc-editor.org/rfc/rfc1661.html), [RFC1662 framing](https://www.rfc-editor.org/rfc/rfc1662.html), and [RFC5072 IPv6 over PPP](https://www.rfc-editor.org/rfc/rfc5072.html).

## Decode loopback packet records

With packetInfo, pass packetFormat::loopbackLittleEndian or packetFormat::loopbackBigEndian to decodePacket. LINKTYPE_NULL uses the capture source's byte order; LINKTYPE_LOOP uses big endian. Do not substitute the reading machine's byte order for a saved capture. IPv4 family2, BSD IPv6 families24/28/30 and native Linux IPv6 family10 are recognized; unknown families return Unsupported.

The family must agree with the following IP version. Truncated headers and incomplete declared IP/transport data remain errors. No checksums, reassembly, capture-file reader, network traffic or payload retention is added. These new packetFormat variants require callers with exhaustive matches to update them.

Sources: [libpcap NULL layout](https://www.tcpdump.org/linktypes/LINKTYPE_NULL.html), [libpcap LOOP layout](https://www.tcpdump.org/linktypes/LINKTYPE_LOOP.html).

Capture metadata decoding also recognizes native DLT_LOOP108, using the shared big-endian loopback validator before the partial IP snapshot parser. Complete headers with omitted payload keep incompletePayload=true. Native DLT_NULL0 keeps its existing host-specific family/byte-order contract. Neither change reads capture savefiles or qualifies live platform capture.

## PPPoE session metadata

With packetInfo, decodePacket(packetFormat::pppoe, bytes) accepts a PPPoE session header followed by its PPP payload, excluding the Ethernet header. IPv4/IPv6 reuse existing complete IP/transport validation. The parser checks version/type, session code, session ID and declared payload length; bytes after that length are padding and ignored.

Compressed and uncompressed PPP protocol IDs are accepted; address/control fields and non-IP protocols are rejected.

This is a pure byte parser: no discovery, authentication, session management, native capture layout auto-detection, checksum validation or reassembly. Existing Ethernet decoding is unchanged. Native capture records with DLT_PPP_ETHER (51) use the same PPPoE validation and permit a truncated captured payload only when complete transport headers remain; incompletePayload stays explicit.

An IP length exceeding the enclosing PPPoE payload is rejected even for truncated snapshots. Exhaustive packetFormat matches must handle the new pppoe variant. Header rules follow [RFC 2516](https://www.rfc-editor.org/rfc/rfc2516), sections 4, 6 and 7.
