# IoT / Smart-Home Device Security — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

**Source note:** the `skills2/smart-home` folder contains only a device-*control* skill
(Philips Hue / openhue automation) — no vulnerability-class content. The checklist below is
general IoT/smart-home pentest methodology, included because this vuln class is commonly in
scope for IoT-vendor bug-bounty programs; it is not sourced from a skills2 or writeups hit and
should be treated as lower-confidence starting material pending real engagement data.

## Attacker Model

Smart-home ecosystems have three attack surfaces: the device's local network service (often a
bare HTTP/MQTT/CoAP API with no auth, discoverable via mDNS/SSDP/UPnP), the mobile app that
pairs with it (same mobile-pentest.md playbook applies — decompile for hardcoded cloud
API keys and the local-pairing protocol), and the vendor cloud API that brokers remote control
(same web API testing as any backend — IDOR on device IDs is the classic finding: `device_id`
enumeration across an account boundary grants control of someone else's hardware).

## Testing Checklist

1. Identify local discovery protocol (mDNS/Bonjour, SSDP/UPnP, Zigbee/Z-Wave gateway) and
   whether the local API requires any authentication at all — many hub-local HTTP APIs are
   open-by-default on the LAN under the assumption that LAN access implies trust.
2. Decompile the companion mobile app (mobile-pentest.md playbook) for the pairing protocol,
   hardcoded cloud API keys, and the device-claim/transfer-of-ownership flow.
3. Cloud API: test device-ID IDOR across two accounts — can account A read/control a device
   claimed by account B by guessing/enumerating `device_id`?
4. Test the device-sharing / "invite a family member" flow for privilege confusion (does a
   shared/guest user get silently upgraded to full control, or can they re-share without the
   owner's consent?).
5. Test firmware update endpoints for unsigned/unauthenticated firmware acceptance.
6. Test de-provisioning: when a device is "removed" from an account, does the old owner's
   token/cert actually lose access, or just disappear from the app's UI?

## Technique / Payload Library

No skills2-specific payloads were available for this class. Apply the standard IDOR
(idor.md), mobile-pentest.md, and business-logic.md playbooks against the device-ID and
sharing-flow surfaces identified above.

## Known False-Positive Patterns

- An open local-LAN API with no internet exposure is frequently out of scope / low severity for
  most bug-bounty programs (requires LAN position) — confirm program scope explicitly covers
  local-network device APIs before investing time.
- "Device responds to unauthenticated LAN discovery" alone is not a finding — discovery
  protocols (mDNS/SSDP) are expected to be unauthenticated by design.

## Evidence Requirements

- Cross-account device-control proof (two real accounts, one device, control demonstrated from
  the non-owning account).
- For firmware/update findings: proof the device accepted and would execute an unsigned/modified
  image, not just that the endpoint responded.

## Related Writeups

None found in this corpus's index for IoT/smart-home specifically.

## Sources

- `skills2/smart-home/DESCRIPTION.md` (device-control only, no vuln content)
