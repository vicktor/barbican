# 037. Declare PHP-FPM writable subtrees per site

The owner approved a private JSON v1 record per site on 2026-12-01.
Bind the record to the canonical managed site filename in the private
administration state directory. Store the local pool account name and a list
of absolute writable subtree paths. Resolve the name when planning to avoid
persisting a machine-specific numeric user ID.

Keep application-owned directories opt-in. Preserve each declared subtree.
Walk the remaining document-root directories through pinned descriptors and
record needed mode changes with the v3 journal from ADR 035. Refuse pool-owned
code directories, writable code files, links and out-of-scope paths. Verification
uses Unix mode bits. Operators review ACLs and PHP pool group overrides separately.
An installation without a profile keeps the existing root and alias policy.

[Format and administration](../administration.md#declare-php-fpm-writable-directories) · [Integration test](../../tests/admin/php_writable.py)
