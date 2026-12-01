# 038. Verify bcrypt in the access phase

Use the existing nginx htpasswd file format with a literal HTTP Basic realm
and independently inherited file path. Open the current file for each
credential check so revocation and atomic replacements take effect on the
next request. This feature adds no Barbican-owned account store.

Suspend routing at the selected scope after rewrites, request limits and
address rules. Release the file-read permit before queuing verification.
Two bcrypt workers may run concurrently across listeners and generations.
The existing frontend response limit bounds waiting requests. A successful
check resumes at the same scope before content or upload handling. A later
internal redirect runs its own access phase. Disable coalesced static GETs
whenever the configuration has an active realm.

A rejected credential goes through the normal 401 and error-page pipeline.
The compiled realm supplies the challenge. Bound verification cost and file
size, use the maintained upstream bcrypt implementation and clear decoded
credentials and password-file buffers on drop. The supported file and hash
forms are documented in the configuration guide.

[Supported forms](../configuration.md#http-basic-authentication) · [Differential test](../../tests/compat/http_basic_auth.py)
