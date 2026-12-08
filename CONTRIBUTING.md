# Contributing

1. Fork ShadeGuard on GitHub.
2. Clone your fork and create a branch.

   ```sh
   git clone https://github.com/YOUR-USERNAME/ShadeGuard.git
   cd ShadeGuard
   git switch -c fix/describe-your-change
   ```

3. Follow [Getting started](docs/getting-started.md) and run the checks.
4. Stage your changes and push your branch.

   ```sh
   git add path/to/changed-file
   git diff --cached --check
   git commit -m "Describe the change"
   git push -u origin HEAD
   ```

5. Open a pull request against `Chetan-Biranje/ShadeGuard:main`. Describe the
   change, link any related issue, and list the checks you ran.

Use synthetic test data. Keep credentials, private source, and raw scan
reports out of commits and public discussions. Follow [SECURITY.md](SECURITY.md)
for vulnerability reports and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) when
participating.
