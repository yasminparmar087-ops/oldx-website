# Synthetic Store share-card preview and SVG export

The isolated Store page now displays a responsive text-only card with sample
Store name, public sample categories, sample city and canonical sample URL.
A visible localized badge labels it synthetic/not live. No actual shop photo,
contact, map, tracking image, external font, QR API or production route is used.
Category copy comes from immutable authored demo metadata, not a live schema.

`preview-card.mjs` validates bounded input, escapes XML, wraps grapheme clusters
without truncating long names, and returns a standalone SVG with title/description.
The HTML figure is the accessible equivalent preview; the SVG is not injected as
HTML and the existing no-images CSP is unchanged. System fonts including Gujarati/
Devanagari fallbacks shape text; exported files require suitable local viewer
fonts. Browser checks verify valid multilingual SVG and actual download bytes,
not every external viewer or native platform.

Export runs only from a user action, waits for local font readiness, checks current
revision, creates a bounded Blob/object URL and revokes the URL after handoff.
Cancel invalidates preparation; locale/data/route/publication changes discard
pending work and stale feedback. Denied/unavailable APIs give manual link fallback.
Success says a download was *requested*, not that a file was saved. Cancellation
of an OS/browser download after handoff cannot be observed or undone by this page.
No file is uploaded and no sample export creates a public Store or review claim.

Missing/invalid data disables export. Loading/withdrawal clears card fields.
Tests cover private-field/query exclusion, unsafe text, XML escaping, long names,
Gujarati/Hindi grapheme boundaries, missing fields, object-URL cleanup, denied
export, cancellation and stale work; mobile tests cover labelled controls,
keyboard download, all locales and 320px/200%-text layouts.

Real photo handling, publication, trusted canonical/crawler routes, media policy,
backend/index/Rules integration and any deployment remain owner-gated.

## Opt-in public Store export

The trusted Store DOM can now download the same Blue–White–Orange SVG template
from an accepted public Store view. Export includes the Store name, translated
category, OLDX branding and same-origin Store deep link with query state removed.
It reuses the existing object-URL cleanup and checks route, revision and Store
scope immediately before handoff. Guest public reads may export. A private
owner form, unavailable Store or withdrawn publication after refresh cannot.

The sample retains its synthetic city. The public export uses a branded text
fallback because the current public DTO has a free-form locality and no
export-safe photo field. Approved photos remain visible via the existing public
media viewer. Future exports need a vetted city field and a publication-scoped
photo snapshot. The existing QR encoder is Provider-specific and uses a Node
npm import. There is no Store-compatible browser QR path in the static build.

## Smart Store Sharing source

The [Store share Fetch handler](../../functions/staging-marketplace/store-share-handler.mjs) renders `GET /stores/<storeId>` without client JavaScript. It uses the existing rate-limited public Store detail and approved media ports. The Open Graph and Twitter metadata use the public Store name, category, location label and description. The 1200×630 JPEG combines the exact V3.8 Bajuto artwork with the currently released Store photo and public labels. The bundled Noto fonts are server assets for Gujarati and Devanagari text. The static browser bundle continues to exclude the server code and assets.

Mount both the canonical path and `/stores/<storeId>/preview-<storeRevision>-<photoRevision>.jpg` on the approved same HTTPS origin. Inject the existing public runtime as `publicRuntime` and the existing Marketplace media binding as `media`. Keep `enabled` false until that host, routing, guest rate enforcement and media acceptance are approved. Set `canonicalStoreSharingEnabled: true` on the existing Store host options only after both public paths have passed hosted acceptance. The app's established fragment link remains the browse destination and the share fallback before opt-in.

The image path uses public revisions and no media credential, private provider identifier, or signed URL. The server verifies the release before reading the approved derivative and again before sending the raster, with no-store responses and no source metadata copied into the image. An unpublished or withdrawn Store receives an empty unavailable response with no social metadata. An approved public Store without a released photo receives a text-only preview. Third-party platforms can retain previously fetched previews, so hosted acceptance must check crawler behavior and refresh expectations. Product and Production remain OFF.

### Smart Store Marketing Card

The Store download control uses the same-origin `/stores/<storeId>/card-<storeRevision>.png` route when both `canonicalStoreSharingEnabled` and `storeMarketingCardEnabled` are true. Gujarati and Hindi append `-gu` and `-hi` to the filename stem. The server mount also requires `marketingCardEnabled: true`. Keep these options off pending acceptance of the existing host, trusted runtime, quota and media ports. The social HTML and JPEG retain their own public projection and routes.

The owner can select a display name, an authorized business mobile or WhatsApp number, and up to three distinct approved photos from their published Store Products. Fields start off. The authenticated Store save validates contact authorization and checks selected Product ownership, linkage, publication, photo revision and release version. Publishing enables eligible new choices. Saving a draft immediately removes a revoked or edited choice from subsequent downloads. An edited value becomes public when the Store is published again. Withdrawal clears the choices.

The Store command and card-only read use the existing transaction and owner checks. Bind the reviewed contact resolver to the same current Store ID, owner UID, contact type and international number on both sides. An authorized staging operator must confirm control of the number or permission to publish it before binding a record, and remove obsolete authorizations. Account profiles, private contact references, and provider URLs are outside this flow. No optional fields are added to the public Store detail, directory, Open Graph or social JPEG.

The PNG includes the exact V3.8 logo, canonical URL and QR, Store name, category, published locality and approved Store photo. Product photos use the approved byte delivery port. The handler omits unavailable optional materials, checks Store consent and release versions again before returning the no-store PNG, and emits no image if consent changes during rendering. Saved PNGs and third-party copies cannot be recalled. The canonical URL continues to resolve against current Store publication.

[Synthetic card preview](../../docs/BAJUTO_SMART_STORE_CARD_SYNTHETIC_PREVIEW.png). The illustration, Store, name, reserved phone number and web origin are synthetic. Product and Production remain OFF.
