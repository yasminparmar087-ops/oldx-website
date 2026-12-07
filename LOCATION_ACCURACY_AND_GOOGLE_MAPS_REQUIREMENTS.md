# Location Accuracy and Google Maps UX Requirements

Status: owner-approved UX requirement. Trusted Product and Store directions are prepared in source. The approved policy, resolver and seller consent are implemented in source. Trusted staging binding and real-device acceptance remain pending.
Branch: `security-hardening-review`
Scope: Staging-first only. Do not change Production or deploy without owner approval.

## Owner's standing improvement authorization
The owner authorizes proactive identification and correction of bugs and user-convenience improvements as part of the OldX roadmap. Small, low-risk, reversible changes may be implemented on the review/Staging branch after source inspection and tests. Larger changes, schema or data migrations, privacy/security policy changes, paid services, external integrations, and any Production action still require a clear proposal and explicit approval. Keep a record of each change and its test evidence; never claim a fix is complete until verified.

## Owner request

1. When a user selects **Use My Location**, OldX should obtain the most accurate location reasonably available from the device, aiming for a location close to the actual place.
2. When a buyer taps a product/store map or directions control, open the destination directly in the Google Maps app when the device supports it; otherwise provide a working Google Maps web fallback.

A 100% GPS accuracy guarantee is not technically possible. The app must communicate measured accuracy in metres and avoid presenting a poor fix as exact.

## Trusted public destination contract

The trusted Product and Store page may receive an opt-in `readPublicLocation(scope, { signal })` port. After accepting a public detail response it requests only `{ kind, id, revision }`, using that response's current public revision. The existing detail operation accepts this revision-qualified request and returns a separate `location` response only after checking the current publication, owner and reviewed destination. Missing or revoked approval and stale revisions produce an unavailable result. A positive response is an exact plain record with these six fields.

| Field | Rule |
| --- | --- |
| `kind`, `id`, `revision` | Must exactly match the requested public Product or Store revision. |
| `precision` | `approximate` for an owner-approved public area or `exact` for an explicitly approved public storefront or safe pickup point. |
| `latitudeE6`, `longitudeE6` | Signed integer microdegrees within ±90,000,000 and ±180,000,000. The approved approximate contract requires both values to be multiples of 10,000, a 0.01° grid. The default placeholder pair `0,0` is rejected. |

Product directions use a broad grid area by default. Exact Product directions require explicit seller consent and a reviewed public pickup location. Exact Store directions require explicit Store owner consent and a reviewed visitor entrance. The seller command accepts only an approved destination ID and an optional exact-consent boolean for Product, or exact consent for Store. A null selection revokes directions in the owner revision transaction. Changing the selection in a draft revokes the old destination immediately. A new point becomes public only when it is published with the updated listing. A trusted resolver is bound by the reviewed host to records scoped to kind, listing ID, owner UID and destination ID. No reviewed records were populated in this change. [Owner approval](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7484218022) Provider service-area labels remain text until a separately approved public destination exists. Private pins, residential addresses and buyer GPS cannot supply this port, and directory cards carry only display labels.

The page removes the link when it leaves the detail scope and ignores late responses. The trusted Maps control rechecks the public revision on click before opening the HTTPS Google Maps Directions URL with `api=1` and only the approved `destination`. Google Maps can hand off to its installed app where supported and otherwise opens on the web. The website sends no buyer origin or listing metadata and suppresses the referrer. Android app handoff, web fallback and accurate current-location capture still require real-device acceptance. [Google Maps URL specification](https://developers.google.com/maps/documentation/urls/get-started#directions)

## Static source findings (index.html, security-hardening-review)

- Store GPS flow already requests `enableHighAccuracy: true`, `maximumAge: 0`, and a 30-second timeout, and displays the browser-reported accuracy in metres. It currently accepts any finite coordinate regardless of how large the reported accuracy radius is.
- Product/ad GPS flow uses `getCurrentPosition` without explicit options, so browser defaults may permit a less accurate or cached fix. It does not display the reported accuracy.
- General `autoDetectUserLocation()` also uses default geolocation options and does not report accuracy to the user.
- Product detail navigation already sets a Google Maps Directions URL (`https://www.google.com/maps/dir/?api=1&destination=LAT,LNG`). On supported Android devices this URL commonly hands off to Google Maps, but app/browser behavior must be tested on real devices.
- Public Store "Directions" currently links to OpenStreetMap, not Google Maps.
- Product detail map is a static Leaflet preview with a separate directions control. The Store page also shows an embedded Leaflet map and a separate Directions link.

This is a static code review only; no live device/browser behavior was tested.

## Recommended implementation

### A. Shared high-accuracy location helper
- Use the browser Geolocation API only after an explicit user action or existing permission flow; do not silently request location repeatedly.
- Request `enableHighAccuracy: true`, `maximumAge: 0`, with a sensible timeout (initially 30 seconds).
- Read and retain `coords.accuracy` (metres) alongside latitude/longitude.
- Define a user-friendly quality policy: <= 50 m = good; 51–100 m = usable with a visible accuracy note; > 100 m = ask user to retry or adjust the pin manually. These are proposed UX thresholds, not a claim that GPS always reaches them.
- Never replace a user's manually adjusted map pin with a late-arriving GPS result.
- Provide clear permission-denied, location-services-off, timeout, unsupported-browser and poor-accuracy messages.
- Keep manual map pin selection/dragging as a fallback; do not block local users who deny location permission.
- Avoid unnecessary repeated GPS requests. Use a shared helper consistently for ad creation, store location, distance calculation and any location-based discovery.

### B. Google Maps handoff
- Use a Google Maps Directions URL with the exact destination coordinates, for example `https://www.google.com/maps/dir/?api=1&destination=LAT,LNG`.
- Use this same destination format for product detail and public Store Directions; remove the OpenStreetMap destination link from the buyer-facing Directions action.
- Let Android/iOS handle the Google Maps universal/deep link when the app is installed; retain the HTTPS Google Maps URL as fallback. Do not depend on a custom `google.navigation:` scheme as the only route.
- Add safe URL construction/coordinate validation and open external links with appropriate security attributes.
- The embedded Leaflet preview can remain; tapping the explicit Directions action should launch Google Maps.

## Acceptance tests (Staging, real devices)
1. Android with location enabled and permission granted: Use My Location returns coordinates and visibly reports accuracy in metres.
2. Poor reported accuracy (>100 m): user is asked to retry or adjust the pin; poor fix is not silently labelled precise.
3. Permission denied / GPS disabled / timeout / unsupported browser: clear guidance appears and manual pin remains usable.
4. Manual pin drag/tap remains authoritative even if a GPS callback arrives later.
5. Product Directions opens Google Maps app when installed and a valid Google Maps web route otherwise.
6. Store Directions does the same and no longer opens OpenStreetMap.
7. Confirm destination pin/coordinates are correct for both product and store.
8. Check mobile Chrome, Android Google Maps installed/not installed, and at least one iOS browser if supported.
9. Check slow network: GPS UI shows progress, timeout/retry remains understandable, and map actions do not freeze the page.

## Safety and release boundary
- No Firestore schema/rules change is required for this UX feature.
- Do not request background location or store continuous user tracking.
- Do not save a buyer's current location unless the user explicitly invokes a feature that needs it and the data use is clearly explained.
- Implement and test on Staging/Preview first. Production remains untouched until explicit approval.
