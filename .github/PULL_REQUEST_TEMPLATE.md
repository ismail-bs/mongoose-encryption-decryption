## What and why

## Checklist

- [ ] Build, lint, types and tests pass (`npm run gates -- --quick` + `npm test`)
- [ ] Compatibility suite passes; no unapproved behavior change for 1.2.x users
- [ ] New behavior has tests; tests that guard a bug or attack say so
- [ ] Comments, TSDoc and docs (MIGRATION, QUERYING, SECURITY-MODEL, ARCHITECTURE) match the code
- [ ] Stored formats unchanged, or a new format with golden fixtures and a decision in docs/ARCHITECTURE.md
- [ ] A changeset is added for user-facing changes (`npx changeset`)
- [ ] No secrets, real keys or real personal data
