# 035. Bind permission recovery to filesystem identity

Accepted by the owner on 2026-12-01. Extends ADRs 022, 032 and 033.

Store permission changes in a private v3 journal manifest alongside ordinary
site snapshots. Each permission entry records its site, absolute Unix path
bytes, and before/after device, inode, creation time, uid, gid and mode.
Creation time helps distinguish an inode number reused after deletion.
The operation requires a filesystem that exposes this timestamp. The published
intent precedes the first mutation. The summary returned by `history`
contains the version, ID and state.

The site's fs v1 marker contains a comment with the originating history ID.
Selective undo can therefore restore just that site's permission entries after
unrelated configuration edits. Undo itself is a recoverable transaction.
Readers reject unknown versions. Single-stage file operations retain v1 and
two-stage HTTPS creation retains v2.

Open directory components with no-follow semantics. Pin all targets, validate
their identity and recorded metadata before the first change, and apply modes
through descriptors. Recheck the named object before and after the change
and when recording a verified commit or restoration. Refuse recovery on a
replacement, ownership change or unexpected mode. During interrupted recovery
each object may match either recorded state on the same inode.

Directory tightening clears group and other write bits on configured document
roots and alias bases. Preserve descendants, owner, group and other mode bits.
Identify the virtual server by its configuration source. Refuse overlapping
roots with other active virtual servers or disabled managed sites.

The approved TLS key policy assigns managed ACME keys to the service account
with mode 0600. The optional v3 permission kind identifies managed keys and
records the expected service UID. Directory entries retain their original
encoding. Key repair verifies the renewal profile and the authenticated control
peer. Only regular single-link keys qualify. Ownership transfers first make
the file private and preserve its group. Recovery accepts the private mode
on the same inode with either recorded UID to cover interruption around
`fchown`. External keys remain under their existing custodian.
[Journal recovery tests](../../crates/barbican-admin/src/journal_tests.rs) · [CLI verification](../../tests/admin/secure_fs.py)
