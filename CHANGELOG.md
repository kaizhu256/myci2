# Changelog

# Todo
- none

# v2026.12.30
- jslint - Allow destructuring defaults on any target, arrow-function 'async () => await aa' and '() => import(aa)'.
- jslint - Warn 'aa.hasOwnProperty(bb)', naming 'Object.hasOwn(aa, bb)'.
- jslint - Warn '(aa?.[0]) = bb', 'new Aa?.()' and a '??' that never varies.
- jslint - Update jslint.mjs, jslint_ci.sh to upstream 2026-12-31: lint every file given, fewer false warnings on regexp, template and multiline code.
- ci - Fix coverage merge crash on zero-length ranges.

# v2026.11.29
- ci - Add shGithubPrFlow, a resumable pull-request and release flow, replacing shGithubPrCreate and shGithubPrCleanup.
- jslint - Add computed property-name '{[aa]: bb}' and 'super' in methods.
- jslint - Bugfix - Warn an arrow-function operand missing its parens.
- ci - Publish on release published, skip npmjs on forks, trim token CR.
- ci - Bump to node_version 24 to 26.

# v2026.10.30
- jstest - Collect each describe's tests before running them, and report every failed, hung or crashed test at exit.
- jslint - Revamp cause-based testing on option trace and V8 block coverage, replacing the runtime hook and option test_cause.
- jslint - Report: Functions - Copy each signature from its source text, keeping default values.

# v2026.9.29
- jslint-ecma - Add Exponentiation-assignment-operator '**=' support.
- jslint - Check escapes in untagged megastrings via \<char_after_escape>.
- jslint-cli - Add cli-option jslint_autofix=filename to autofix whitespace-warnings, and add function jslint_phase6_autofix().
- jslint-ecma - Add ES2018-feature Asynchronous Iteration - for await...of.
- jslint - Move column-fudging into warn_at(); callers pass 0-based column.
- jslint-cli - Skip dotfiles when linting a directory.

# v2026.8.31
- jslint-ci - Update ci-shell-function shGitLsTree() to include sha256 hash of files.

# v2026.7.30
- jslint-ecma - Add ES2015-feature for..of.
- jslint - Expand built-in-globals for browser, ecma, and node - auto-generated from online-sources.
- jslint-ci - Add automated ci for shellcheck to lint shell-scripts.
- jslint-regression - Cleanup indent for multiline-method-chaining.
- jslint-regression - Fix long-running regression where 'let x = x;' doesn't warn about temporal-dead-zone.

# v2026.6.30
- jslint-ecma - Update README.md, documenting supported ES2015+ features.
- jslint - Change scope from scope_function to scope_block:
    - const-declaration
    - let-declaration
    - function-declaration
- jslint - Add implicit scope_block for:
    - do-while
    - for-loop
    - if-else
    - while-loop
- jslint - Add hidden scope_block for:
    - catch-variable
    - for-variable
    - function-parameter
    - label-name
- jslint - Wrap all property-updates 'name.init = true/false' with calls to:
    name_lookup() - 'aa=0'
    name_push()   - 'let aa=0'
- jslint-ecma - Unify ES2015-destructure-logic into function prefix_destructure().
- jslint - Add ES2018-syntax for object-literal-spread-operator.
- jslint - Add ES2025-syntax "import ... with {...}".

# v2026.5.31
- github-ci - Update shell-function shMyciUpdate() to auto-update github-action-xxx@vxxx.

# v2026.4.30
- github-ci - Pin various github-runner-os to stable/lts version.

# v2026.3.31
- ci - Speed-up windows-ci by replacing windows-latest with windows-2022.
- jslint-ci - Update file jslint_ci.sh, replacing deprecated url.parse(...).pathname with new URL(...).pathname.
- jslint-ci - Update shell-function shGitPullrequestCleanup() to allow squash-and-merge pull-request.
- myci2-ci - Update file .github/workflows/ci.yml with hook to run on pull-request.
- jslint-ci - Update shell-function shLintPython().

# v2026.2.28
- jslint-ci - Update shell-function shCiBase() to check npm-version-support, before running npm-pkg-fix.

# v2026.1.31
- myci2 - Add shell-function shGitStatus().
- myci2 - Update shell-function shSecretXxx(), inserting custom secret-directory as first argument.
- ci - Update file publish.yml to use trusted-publishing for npm packages.

# v2025.12.28
- jslint - Upgrade to jslint-v2025.12.28.
- jslint - regression-fix - Warn about variable usage before initialization.
- ci - Upgrade nodejs used in ci to v24.

# v2025.10.31
- jslint - Upgrade to jslint-v2025.10.31.
- jslint - Add coverage-directives '/*coverage-disable*/', '/*coverage-enable*/'. '//coverage-ignore-line'.

# v2025.9.30
- ci - Update shell-function shRunWithCoverage() to reduce size of string/argument passed to nodejs by using 1-space-indent.
- coverage - Add coverage-directives '/*coverage-disable*/', '/*coverage-enable*/'. '//coverage-ignore-line'.

# v2025.8.30
- .vimrc - Update .vimrc.

# v2025.3.31
- jslint - Upgrade to jslint-v2025.3.31.
- ubuntu-ci - bugfix - Fix out-of-date apt-list when installing graphicsmagick.

# v2025.2.28
- jslint - Cleanup ci-shell-function shRollupFetch().
- jslint - Update ci-shell-function shDirHttplinkValidate() with pragma <\!!--novalidate--\>.
- ci - Upgrade nodejs used in ci to v22.

# v2024.12.25
- ci - Upgrade python used in ci to v3.12.
- ci - Auto-create asset_image_logo_256.png from asset_image_logo_256.html.
- ci - Fix shell-function shRollupFetch() from making excessive github-api-request.
- ci - Fix improperly-cropped jslint-logo, auto-generated by headless-chrome.
- ci - Fix failed-ci from missing graphicsmagick library in latest Ubuntu image.

# v2024.11.24
- jslint - Upgrade to jslint-v2024.11.24.

# v2024.10.23
- ci - Update shell-function shHttpFileServer() to auto-serve /index.html, when url-path is root /.

# v2024.9.30
- ci - Update function shMyciUpdate() to allow hard-link failure due to different drives.

# v2024.6.25
- jslint - Remove unnecessary shell-function shCurlExe().
- jslint - Upgrade to jslint-v2024.6.1-beta.

# v2024.4.24
- jslint - Remove unnecessary shell-function shCurlExe().
- ci - Add shell-function shRollupUpgrade().
- jslint - Update jslint to v2024.4.1-beta.

# v2024.3.25
- jslint-ci - Add shell-functions shGitPullrequestCleanup(), shGitPullrequest() to automatically cleanup or create-and-push github-pull-commit to origin/alpha.
- ci - Fix tmpdir in shell-function shBrowserScreenshot().
- vim - Allow installing vim-plugin to any directory, instead of hardcoded to ~/.vim/.

# v2024.2.20
- ci - Update github-ci for actions/cache, actions/setup-python from nodejs v16 to nodejs v20.
- ci - Update shell-function shRollupFetch() to fix blank date-committed.

# v2023.12.20
- jslint - bugfix - fix process.argv in shell-function shGithubFileDownloadUpload().

# v2023.11.22
- ci - bugfix - Fix google-chrome unable to create screenshot because user-data-dir is /dev/null.
- ci - Update mysh.

# v2023.10.24
- jslint - Update jslint to v2023.10.24.
- myci2 - Add file AppData.Local.Packages.Microsoft.WindowsTerminal_8wekyb3d8bbwe.LocalState.settings.json.

# v2023.8.20
- jslint - Update jslint to v2023.8.20.
- ci - Remove ci for nodejs-v19, and add ci for nodejs-v20.
- ci - Remove broken-links to unlicense.org, failing http-link-check.

# v2023.7.21
- jslint - Update jslint to v2023.6.21.

# v2023.5.31
- jslint - Add grammar for "export async function ...".
- python - Migrate python-driver from pysqlite3 to cpython.
- jslint - Add grammar for regexp-named-capture-group and regexp-named-backreference.
- ci - Rename shell-function shRawLibFetch() to shRollupFetch().

# v2023.5.30
- ci - update .gitignore to exclude python build-files
- ci - add indent.exe dependencies
- ci - update cpplint.py to v1.6.1

# v2023.4.22
- ci - add shell-function shCiPreCustom2() to setup python in custom-ci
- ci - remove mandatory python ci
- ci - add python support
- sh - add cloudflared-tunnel support
- sh - add google-colab support

# v2023.3.21
- ci - update shell-function shRawLibFetch()

# v2023.2.26
- ci - update shell-function shGithubFileUpload() to be able to download file to specific destination
- ci - add shell-functions shBashrcWindowsInit(), shSecretPull()
- ci - remove little-used shell-function shCiBranchPromote()
- ci - replace shell-function shGithubPushBackupAndSquash() with simplified shGitCommitPushOrSquash()
- ci - revamp secret-handling so secrets can be manipulated while encrypted
- ci - add shell-functions shGithubBranchCopyAll(), shGithubBranchCopyAll()
- ci - remove/decouple cron-related code

# v2023.1.29
- ci - auto-create asset_image_logo_512.png from asset_image_logo_512.html
- replace branch shell with branch sh_lin, sh_mac, sh_win
- cron - add loopback to mycron2 stub
- jslint-ci - revamp auto-updating and add shell-function shGithubCheckoutRemote
- add branch-shell
- merge repo devenv into this one
- update jslint v2023.1.1

# v2022.5.21
- update jslint v2022.5.20

# v2022.4.29
- fix workflow_dispatch in ci.yml

# v2022.4.1
- fix ci failing in branch beta and master

# v2022.3.28
- initial release

# v2022.1.1
- none
