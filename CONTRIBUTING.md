# Contributing to PlayDateTech

Thank you for your interest in contributing to **PlayDateTech** (`@playdatetech/core`)!

## Development Setup

Requires **Node.js 20+**.

```bash
npm ci
npm run type-check
npm run build
npm run test:coverage
```

## Pull Request Checklist

Before opening a pull request, please verify:

1. **Strict TypeScript:** `npm run type-check` passes with `0` errors.
2. **Clean Build:** `npm run build` succeeds and `node dist/cli.js --help` runs cleanly.
3. **Tests & Coverage:** `npm run test:coverage` passes all suites while meeting the `>= 95%` threshold across statements, branches, functions, and lines.
4. **Zero Central Servers:** Changes must preserve the local-first, zero-server architecture — no central SaaS dependencies or telemetry.
5. **Documentation:** Update [CHANGELOG.md](CHANGELOG.md) and relevant files under `docs/` when adding or modifying protocol behavior.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
