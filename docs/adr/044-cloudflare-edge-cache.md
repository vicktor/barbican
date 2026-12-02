# 044. Cache Cloudflare edge ranges in private administration state

The owner approved storing the official JSON response under `STATE/cloudflare/ips.json`.
Refresh the fixed public HTTPS endpoint with WebPKI trust and a bounded request,
without API credentials. Validate success, both address families, canonical
nonzero CIDR prefixes, count and size before publication. Serialize writers
on the private directory descriptor. Stage the 0600 file, sync it, rename and
sync the directory. Readers validate permissions and payload on every use.
A failed response leaves the last published list available.

Each chosen site records its effective `set_real_ip_from` list and
`real_ip_header CF-Connecting-IP` in the approved per-measure markers.
Refreshing the cache and applying a change to live sites are separate commands.
The existing v1 site journal covers configuration rollback.
[Cloudflare public IP API](https://developers.cloudflare.com/api/resources/ips/methods/list/)
