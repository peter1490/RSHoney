# Module `live` (docs/05 §2.2)

Live feed of sessions (server-sent events, unchanged) and pins for notification, which used to
be a stub. Status: `complete`.

## Operations added

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `listPins` | `GET /api/v1/live/pins` | `data.read` | The caller's pins only. Filters `id`, `target`, `target_id`, `expires_at`, `created_at`; default sort `-created_at`. |
| `pinForNotification` | `POST /api/v1/live/pins` | `data.read` | Body `Pin` `{target: session|actor, target_id, note?, expires_at?}`. The identifier must match the target kind. Expiry: default 30 days, at most 90. 201 with an entity tag. |
| `getPin` `replacePin` `deletePin` | `/api/v1/live/pins/{id}` | `data.read` | Owner only (others get 404). `If-Match` on change; a replacement states its expiry. |

`notify_pins(&AppState, &LiveEvent) -> usize` is called by the event pipeline next to
`LiveHub::publish`: each live, matching pin (same session, or same actor) yields one
`PinNotification` to the `PinNotifier` port. Notifications carry identifiers, the source
address and the decoy, never attacker text. The session action `watch` creates a pin through
`pins::create_pin`.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn PinNotifier` | `MemoryPinNotifier` (keeps notifications) | the outbound queue (`crate::outbound`), posting to the `[delivery.notifications]` receiver; `not_configured` without one |
| `Repository<Stored<Pin>>` | memory (100 000) | `rsh-store` |

## Tests

`tests/mod_live.rs`: personal visibility, validation, `If-Match`, paging/filter/sort, delivery to
the owners of matching live pins and silence after expiry.

## Gaps

`notify_pins` scans at most 100 000 pins per event; a production store should index pins by
target.
