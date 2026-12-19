# Changesets

Every pull request that changes published behavior adds a changeset:

```bash
npx changeset
```

Pick the semver bump and write one or two user-facing sentences. The release
workflow turns pending changesets into a version bump and CHANGELOG entry.
See docs/RELEASING.md.
