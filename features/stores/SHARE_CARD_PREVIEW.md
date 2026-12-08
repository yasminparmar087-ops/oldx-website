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

The Store download control uses the same-origin `/stores/<storeId>/card-<storeRevision>.png` route when both `canonicalStoreSharingEnabled` and `storeMarketingCardEnabled` are true. The existing server mount additionally requires `marketingCardEnabled: true`. Keep these options off until the existing host serves the route with the approved public Marketplace and media ports. The social HTML and JPEG retain their existing routes and behavior.

The PNG uses the released Store photo, current Store name and category, published location label when present, exact V3.8 Bajuto artwork, and the canonical URL as both text and a QR code. The handler discards source image metadata and checks the approved photo manifest again before delivery. Withdrawn Stores, unapproved or revoked media, and superseded Store revisions receive no card. A saved PNG remains in the recipient’s possession and its canonical link resolves against current publication state.

The approved public Store projection has no opt-in owner name, marketing contact, or selected product photos. Any addition needs owner approval for the public field and purpose, field-level opt-in and revocation, and the approved contact type and ownership check. Product photo selection needs approval for up to three currently published Products belonging to the Store and binding each selection to its released photo revision. Account profile details and private contact or media references stay outside the public projection.
