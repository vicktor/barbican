# 006 — Static file access through directory descriptors

Accepted for the initial Unix static server on 2026-11-30.

## Context

The server needs to read a file below an administrator-supplied document root
while directory entries can change between requests. Checking a canonical path
and later opening that pathname leaves two independent lookups.

## Decision

Open the configured document root once. Resolve each component of a request
relative to the already-open parent directory. Use the safe rustix API with
no-follow flags, inspect the opened file and enforce the byte limit during the
read. Blocking filesystem operations run on Tokio's bounded blocking pool.

## Consequences

Renaming the configured directory leaves the open server on its original root.
Requests cannot use symlinks to select content. The administrator controls the
configured root and its ancestors. Files intended to be private should be kept
outside that root. Linux and macOS tests cover file reads, directory replacement
and symlink handling. Streaming large files, zero-copy transfers, ranges and
conditional requests remain phase 2 work.
