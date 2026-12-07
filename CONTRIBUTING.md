# Contributing to oaf-runner

Thank you for your interest in contributing to oaf-runner, part of OpenAgenticFramework! We welcome contributions from the community.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [How to Contribute](#how-to-contribute)
- [Development Workflow](#development-workflow)
- [Coding Standards](#coding-standards)
- [Commit Guidelines](#commit-guidelines)
- [Pull Request Process](#pull-request-process)
- [Contributor License Agreement](#contributor-license-agreement)

## Code of Conduct

By participating in this project, you agree to maintain a respectful and inclusive environment. We expect all contributors to:

- Be respectful and constructive
- Welcome newcomers and help them get started
- Focus on what is best for the community
- Show empathy towards other community members

## Getting Started

1. **Fork the repository** on GitHub
2. **Clone your fork** locally:
   ```bash
   git clone https://github.com/<your-username>/oaf-runner.git
   cd oaf-runner
   ```
3. **Add upstream remote**:
   ```bash
   git remote add upstream https://github.com/OpenAgenticFramework/oaf-runner.git
   ```
4. **Install dependencies** and run the checks: see [Commands](#commands) below.
5. **Create a branch** for your work:
   ```bash
   git checkout -b feature/your-feature-name
   ```

## How to Contribute

### Reporting Bugs

Before creating a bug report:
- Check the [existing issues](https://github.com/OpenAgenticFramework/oaf-runner/issues) to avoid duplicates
- Collect information about the bug (version, OS, error messages, etc.)

When filing a bug report, include:
- Clear title and description
- Steps to reproduce
- Expected vs actual behavior
- Screenshots (if applicable)
- Environment details

### Suggesting Enhancements

Enhancement suggestions are welcome! Please:
- Check existing issues and discussions first
- Provide a clear use case
- Explain why this enhancement would be useful
- Consider backward compatibility

### Code Contributions

We welcome code contributions for:
- Bug fixes
- New features
- Performance improvements
- Documentation improvements
- Test coverage

## Development Workflow

1. **Sync with upstream**:
   ```bash
   git fetch upstream
   git checkout main
   git merge upstream/main
   ```

2. **Create a feature branch**:
   ```bash
   git checkout -b feature/your-feature-name
   ```

3. **Make your changes** following our coding standards

4. **Write tests** for new functionality

5. **Run tests and the linter** to ensure nothing breaks: see [Commands](#commands).


7. **Commit your changes** following commit guidelines

8. **Push to your fork**:
   ```bash
   git push origin feature/your-feature-name
   ```

9. **Open a Pull Request** on GitHub

### Commands

Run these from the repository root. CI runs the same ones.

```bash
uv sync                                   # setup; needs SSH access to oaf-kernel
uv run ruff check .                       # lint
uv run ruff format --check .              # format check
uv run mypy src                           # types
uv run oaf-lint src                       # the kernel's database lint
uv run pytest -q                          # unit and contract tests that need no database
uv run pytest tests/contract -q           # the kernel contract suites
# `kernel-contract.yml` runs the WHOLE suite against the named kernel commit, not `tests/contract`:
# the kernel ships no M10 suite yet, #85, #86), and a run collecting nothing would be
# a green tick proving nothing. The M10 suites join that run when they land.
```

Database tests need a Postgres bootstrapped from a pinned `oaf-api` image (its guard must already list
this repository's tables), then this repository's own migrations:

```bash
# A Postgres 16 of your own (postgres/postgres), then bootstrap, oaf-api's migrations and m10_runner,
# all through the pinned oaf-api image (ci/oaf-api-image), so the image's guard checks m10_runner:
scripts/db_setup.sh "$(sed -n 's/^image=//p' ci/oaf-api-image)" 127.0.0.1 <port> "$PWD/.secrets"
CI=true OAF_TEST_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:<port>/oaf \
  OAF_TEST_SECRETS_DIR="$PWD/.secrets" uv run pytest -q                           # 0 skipped required
```

Box, broker, Kubernetes and load suites need a Docker host (a machine with enough memory, never a machine with enough memory):
`uv run pytest tests/contract/test_m10_real.py -v`, `uv run pytest tests/broker -v` ,
`uv run pytest tests/backends/test_kubernetes.py -v` (a `kind` cluster),
`uv run python load/broker_load.py --boxes 50 --streams-per-box 2 --duration 300`.
The real two-container workflow box needs the workflow image pinned in `ci/oaf-workflow-image`
(CI's `workflow-box-tests` job pulls it):
`OAF_TEST_WORKFLOW_IMAGE=$(sed -n 's/^image=//p' ci/oaf-workflow-image) uv run pytest tests/contract/test_workflow_box_real.py -m docker -v`.
Run locally: `docker compose up` from the glue repository (it starts `runner` and `broker`).
Build the image: `docker build --ssh default -t oaf-runner .`

## Coding Standards

### General Guidelines

- Write clear, readable, and maintainable code
- Follow existing code style and patterns
- Add comments for complex logic
- Keep functions small and focused
- Avoid code duplication

### Language-Specific Standards

- Backend: Python, FastAPI. Frontend: React, TypeScript.
- Design rules specific to this repository are in [docs/development.md](docs/development.md).

### Testing

- Write unit tests for new functionality
- Maintain or improve test coverage
- Ensure all tests pass before submitting PR
- Include integration tests where appropriate

## Commit Guidelines

We follow the [Conventional Commits](https://www.conventionalcommits.org/) specification:

```
<type>(<scope>): <subject>

<body>

<footer>
```

### Types

- **feat**: New feature
- **fix**: Bug fix
- **docs**: Documentation changes
- **style**: Code style changes (formatting, missing semicolons, etc.)
- **refactor**: Code refactoring
- **perf**: Performance improvements
- **test**: Adding or updating tests
- **chore**: Maintenance tasks

### Examples

```
feat(auth): add OAuth2 authentication

Implement OAuth2 authentication flow using the authorization code grant.
Includes token refresh and revocation.

Closes #123
```

```
fix(api): handle null response in user endpoint

Add null check to prevent crash when API returns empty response.

Fixes #456
```

## Pull Request Process

1. **Update documentation** if needed
2. **Add tests** for new functionality
3. **Ensure CI passes** (all tests and linting)
4. **Update CHANGELOG.md** with your changes
5. **Request review** from maintainers
6. **Address feedback** promptly and professionally
7. **Squash commits** if requested (we may do this when merging)

### PR Checklist

- [ ] Code follows project style guidelines
- [ ] Tests added/updated and passing
- [ ] Documentation updated
- [ ] Commits follow commit guidelines
- [ ] No breaking changes (or documented if necessary)
- [ ] CHANGELOG.md updated

## Contributor License Agreement

Before we can merge your first pull request you must sign our Contributor License Agreement. A bot posts the agreement on your pull request; reply with the statement it asks for.

Everything here is under the **Apache License 2.0**. See [LICENSE](LICENSE).

Your contribution is licensed under that same license. You keep the copyright in what you
write; the agreement is a license grant, not an assignment.

## Questions?

If you have questions about contributing, please:
- Check existing documentation
- Search closed issues
- Ask in GitHub Discussions
- Contact us at contact@ainvirion.com

---

Thank you for contributing to OpenAgenticFramework!
