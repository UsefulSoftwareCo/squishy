# Building Executor Browse with Chromium

Executor Browse applies a [patch series](series) and [native sources](src/)
to upstream Chromium **156.0.8078.159**. The browser reports
`Executor Browse 156.0.8078.159` for `--version`. The signed catalog tracks
the application version separately.

[Build and verify](#build-and-verify) · [Windows x64](windows.md) ·
[Desktop shell](../shell/README.md) · [Packaging](../../release/browser/README.md) ·
[Licensing](#licensing)

## Repository layout

- `chromium_version.txt`: the Chromium version the stack applies to.
- `series` lists the patches, applied in order with `patch -p1 -F0`.
- `patches/`: the patches. `squishy-shell.patch` and `squishy-sync.patch`
  hold only the hooks into Chromium's own files.
- `src/`: Executor Browse's native sources, as plain files at their Chromium
  paths. They are copied over the tree after the series:
  - `chrome/browser/ui/views/squishy_shell/`: the shell
    (`--malleable-shell`), macOS (AppKit window chrome) and Linux
    (Views/Aura: X11, Wayland and headless), plus Windows (Views/Aura);
  - `chrome/browser/executor/squishy_sync/`: the sync client
    (`--malleable-sync-url`), macOS, Linux and Windows;
  - `chrome/browser/executor/malleable_config/`: the `config.json` reader
    both use;
  - `chrome/browser/ui/views/executor/tab_targets.{h,cc}`: tab target ids
    the sync client shares with the Executor domain.
- `tools/apply-and-verify.sh <vanilla src> [--dry-run] [--compare <tree>]`:
  applies `series` strictly (any offset, fuzz or reject stops the run), then
  copies `src/`. With `--compare`, every file the series and `src/` give must
  be byte-identical in a built tree. It runs on macOS's stock `/bin/bash` 3.2
  and BSD userland; it needs GNU patch (`gpatch` from Homebrew is preferred
  when present).
- `branding/` contains the native icons generated from `browser/shell/public/mark.svg`.
  Regenerate with `browser/chromium/tools/generate-icons.sh` on macOS (Xcode 26+, librsvg and
  ImageMagick). The recipe installs them automatically. To refresh a patched tree,
  run `browser/chromium/tools/install-icons.sh "$SRC"`, apply any changed source patches,
  verify with `--dry-run --compare`, and rerun Ninja in the existing output directory.
- `tools/gen-executor-browse-branding.py <vanilla src> <out>`: regenerates
  `executor-browse-branding.patch`, so a Chromium bump does not need a hand rebase.
- `tools/syntax-check-mac-only.sh <src>`: compiles the `.cc` files of
  `views/executor` (macOS-only) and `squishy_shell` with Linux flags.
- `tools/e2e-active-pane-x11.mjs` uses Xvfb and XTEST on Linux to check
  `activePane`, `overlayFullWindow`, the shell pages' zoom lock and native
  prompt buttons in short and narrow windows. Point `CHROME` at a built `chrome` and
  `PYTHON` at an interpreter with python-xlib.
- `tools/e2e-import.mjs` checks Linux import, including quitting during a
  250,000-visit history write and reopening the same profile immediately.
  Build the shell first and run with `CHROME` pointing at the browser.
- `args/linux-dev.gn`: GN args for the Linux dev build: a privacy base (no
  Google API keys, no Safe Browsing, no field trials) plus a fast,
  non-official Linux config.
- `design/`: the shell and context-partition designs.

To change native code, edit `src/` and rebuild. To change a hook,
edit the patch, then rerun `tools/apply-and-verify.sh <vanilla> --dry-run`:
every patch must still apply at `-F0`.

## Per-partition proxies and checkpoints

Pass `--executor-partition-proxies=0123456789AB:8101,ABCDEF012345:8102` to pin
each context partition's directory basename to a loopback HTTP proxy port.
Supply one mapping per active partition. Missing, duplicate or invalid port
mappings block network access for the affected partition. Other partitions
continue to use their own proxies.
The default partition and browser services keep their normal proxy settings.

With this switch enabled, call `Storage.checkpointExecutorBucket` on a page
target with its `contextId` and an exact HTTPS `origin`. The browser generates
a fresh `checkpointId` and snapshots the first-party IndexedDB bucket under
`ExecutorCheckpoints/IndexedDB/<checkpointId>` in that partition. It returns
`checkpointId`, `identifier` and `populated` and rejects busy buckets without forcing them closed.

Run `CHROME=/path/to/browser node browser/chromium/tools/e2e-partition-proxies.mjs`
against a packaged build to check proxy isolation, invalid mappings, and
checkpoint validation in a temporary profile.

## Source and patch origins

Use a pristine tree at the version pinned in [chromium_version.txt](chromium_version.txt).
The imput.net platform archives repackage the Chromium source. If using those
archives, extract the base archive and the matching platform archive together.
Some test data is omitted, so a whole-tree `gn check` may report missing V8 test files.

The native browser and shell originated in Malleable. Earlier builds used
a Helium-based tree. The current recipe applies the following changes directly
to upstream Chromium, without the Helium patch set or its bundled resources.

| Source | What Executor Browse uses |
| --- | --- |
| [Executor Browse](patches/) | Branding, storage partitions, shell and sync hooks, startup and platform integration |
| [Executor Browser](patches/executor/) | The Executor DevTools protocol domain, input handling and background tab behavior |
| [ungoogled-chromium](patches/ungoogled-chromium/) | Privacy settings, Manifest V2 support and build fixes |
| [Inox](patches/inox-patchset/), [Iridium](patches/iridium-browser/), [Debian](patches/debian/) and [upstream fixes](patches/upstream-fixes/) | Additional patches distributed by ungoogled-chromium |

See [Licensing](#licensing) for the terms that apply to each group.
The [series](series) defines the exact patch names and order.

The branding patch sets display names independently of storage and registration.
Keep the macOS bundle ID and Keychain item, desktop profile paths, Windows
registration keys and sync recovery label stable across product renames.

### The hooks (`squishy-shell.patch`, `squishy-sync.patch`)

What the two patches change in Chromium's own files, beyond wiring `src/` into
the build (`BUILD.gn`, `chrome_browser_main.cc` extra parts, the `Executor`
CDP domain):

- **The shell's seam:** `BrowserView`, the tab `WebContentsDelegate`, the
  permission prompt factory, DevTools, bubble anchoring (`bubble_anchor_util`,
  `ToolbarView`, `AppMenuButton`) and the session crashed bubble call into
  `squishy_shell/squishy_shell_hooks.h`.
- **The config's `userDataDir` (macOS, Linux and Windows):**
  `ChromeMainDelegate::PreSandboxStartup()` calls
  `malleable_config::ApplyUserDataDir()` in the browser process before
  `InitializeUserDataDir()`; `//chrome:dependencies` and
  `//chrome/app:test_support` depend on `malleable_config`.
- **OS Mode over the notch (macOS):** `NativeWidgetMacNSWindow` gains
  `allowsFrameOverMenuBar`. When set, AppKit neither constrains the frame to
  the area below the menu bar (`constrainFrameRect:toScreen:`) nor adjusts it
  after a screen change (`_setFrame:fromAdjustmentToScreen:`).
  `squishy_shell/shell_mac.mm` sets it while a window is in OS Mode.
- **Fullscreen without stock top chrome (macOS):** while the shell UI is on,
  `BrowserFrameViewMac` keeps no fullscreen toolbar strip, and
  `ImmersiveModeControllerMac` moves no tab strip into its tab overlay widget:
  the shell hides the tab strip, so that widget would be sized 0×0, which
  views on macOS do not support (`DCHECK` on HTML5 or window fullscreen).
- **Tab fullscreen on macOS** waits for the expanded page to appear before
  AppKit captures the window for a same-display transition. If the compositor
  gives no feedback, the animation starts after 100 ms. Closing the window
  during this wait cancels entry. On exit the sidebar returns when AppKit
  finishes the transition. Green-button transitions use AppKit directly.
- **A frameless shell window (Linux):** `OpaqueBrowserFrameView` (the Linux
  frame) shows no title bar, icon or caption buttons while the shell UI is
  on, so the shell draws the whole window. A restored window keeps its border
  (resize edges and the client-drawn shadow the window manager knows about);
  maximized, tiled and fullscreen windows have none.
- **Click-through on Aura:** `NativeViewHostAura` implements
  `SetNativeViewMouseHitTestRects` with an `aura::WindowTargeter` on the
  hosted window. On Aura a hosted WebContents window is above every
  `views::View`, so Layer 2 takes input only in its `overlayRects` this way,
  as macOS does with `-hitTest:`.
- **IndexedDB sync:** `IndexedDBControl.SnapshotBucketFiles` and
  `ReplaceBucketFiles` (`indexed_db_control.mojom`,
  `indexed_db_context_impl`, `bucket_context`), and content-change
  notifications for upgrades and deletions (`transaction.cc`).
- **History recovery.** The browser saves a history revision after
  `HistoryBackend::PersistState()` commits the visits and deletions. A replay
  can update the title of a matching visit without adding a duplicate.
  Synced intranet links skip the typed-host lookup so a large import stays
  responsive and the omnibox only learns what the user actually typed.
- **Bookmarks written when sync applies them:**
  - `BookmarkModel::CommitPendingWrite()` (public; `BookmarkStorage::
SaveNowIfScheduled()` moves to public) starts a scheduled write now
    instead of after the 2.5 s save delay.
  - `AfterStartupTaskUtils::OnSquishySyncCaughtUp()` ends startup
    (`StartupIsCompleteReason::kSquishySyncCaughtUp`, also in
    `enums.xml`).
  - Why: vanilla runs no BEST_EFFORT task, the `Bookmarks` file write among
    them, until startup is complete: a visible page reached loaded-idle, or
    a 3-minute failsafe. A headless sync device whose page never settles
    applied the hub's tree to its model but did not write it. The state file
    recorded the revision as applied anyway, so a kill lost the tree.
  - Now `squishy_sync` commits the write right after it applies a tree. A
    headless device ends startup once it has caught up with its hub.
  - Checked with a headless device whose only tab never finishes loading.
    Before, `Bookmarks` was not written in 25 s; now it is written within
    1 s.

## Browser configuration

The [configuration reader](src/chrome/browser/executor/malleable_config/)
supplies defaults when the app launches directly. The `--malleable-*`
switches, environment variables and shell bridge retain their original names
for compatibility. The macOS bundle identifier, profile paths and Keychain
name also stay stable across upgrades.

- **Where:** `$MALLEABLE_CONFIG`; else
  `${XDG_CONFIG_HOME:-~/.config}/malleable/config.json`, unless only the
  legacy `~/.malleable/config.json` exists.
- **No file:** nothing changes, and nothing is logged.
- **Invalid file:** invalid JSON, an unknown field or an invalid value. The
  file is logged and ignored as a whole.
- **What it sets:** each field sets its switch only when the command line
  lacks it. The command line always wins.
  - A browser launched directly with only sync settings uses native browser chrome.
    Supply a shell setting to opt into the custom interface.
  - `shellUrl`, else `http://127.0.0.1:<shellPort, default 7535>`, sets
    `--malleable-shell` (not under `--headless`);
  - `fallbackUrl` sets `--malleable-shell-fallback` ("Shell fallback");
  - `capabilities` sets `--malleable-shell-capabilities`;
  - `osMode: true` sets `--malleable-os-mode`;
  - `syncUrl` sets `--malleable-sync-url`;
  - `deviceId` and `deviceRole` set `--malleable-device-id` and
    `--malleable-device-role`;
  - `userDataDir` sets `--user-data-dir` (`~` and `~/...` in the home
    directory, any other relative path in the config's directory). It is
    applied in `ChromeMainDelegate::PreSandboxStartup()`, before
    `InitializeUserDataDir()`, so the ProcessSingleton, `Local State` and the
    profiles are there, and a second launch finds the running browser. On
    Linux `CHROME_USER_DATA_DIR` wins too, and `--headless` keeps its own
    throwaway directory. This lets the OS launch the app directly (a default
    browser opening a link, a crash-reporter relaunch) on the right profile,
    with no wrapper script.
- **The token (`syncTokenFile`):**
  - It is resolved against the config's directory. It must be a regular file
    with mode 0600, not a symlink, holding one line.
  - It is used only when `syncUrl` is the URL in use: a
    `--malleable-sync-url` to another hub never gets it.
  - It never goes on the command line, which `chrome://version` shows.
  - `--malleable-sync-token` and `MALLEABLE_SYNC_TOKEN` win over it.

## Shell capabilities and guards

`--malleable-shell-capabilities=<comma-separated>` (or `capabilities` in the
config) opts a trusted shell into the powerful parts of
`window.__malleableShell`:

- A call without its capability answers
  `Capability '<name>' is not enabled in Executor Browse config`.
- Unknown names are logged and ignored.

| Capability          | Gates                                                                                        | Without it                       |
| ------------------- | -------------------------------------------------------------------------------------------- | -------------------------------- |
| `cdp`               | `cdp.send`, `cdp.subscribe`, `cdp.unsubscribe`                                               |                                  |
| `extensions.manage` | `extensions.loadUnpacked`, `extensions.setEnabled`, `extensions.remove`, `extensions.reload` | `list` and `triggerAction` work  |
| `permissions`       | `permissions.respond`; the shell gets `PermissionRequested`                                  | Chromium's own permission bubble |
| `dialogs`           | `dialog.respond`; the shell gets JavaScript and `beforeunload` dialogs                       | Chromium's own dialogs           |
| `context-menu`      | `contextMenu.runAction`; the shell gets `ContextMenuRequested`                               | Chromium's own context menus     |
| `capture`           | `tabs.captureThumbnail`                                                                      |                                  |
| `inspector`         | `inspector.startElementPicker`, `inspector.cancelElementPicker`                              |                                  |
| `global-shortcuts`  | `shortcuts.register` with `global: true`                                                     | window shortcuts work            |

Always on: `tabs.create` and `tabs.navigate` refuse `javascript:` URLs
(`javascript: URLs are not allowed from shell UI`).

On Linux, `global-shortcuts` passes the gate and `shortcuts.register` with
`global: true` then answers `Global shortcuts are not supported on Linux yet`
(X11 grabs and the Wayland GlobalShortcuts portal differ too much from the
macOS hotkeys the API promises). Window shortcuts work on both.

## Shell fallback

A broken shell never leaves a window unusable:

- **Failure:** Layer 0 fails to load (any network error but `ERR_ABORTED`, or
  HTTP 5xx), or its renderer goes away abnormally. The overlay and titlebars
  share Layer 0's renderer, so Layer 0 decides.
- **Once:** all shell pages reload after 500 ms (a dev server restarting).
- **Twice within 10 seconds:** the window switches to
  `--malleable-shell-fallback` (`fallbackUrl` in the config): a new
  SiteInstance, Layer 0 and Layer 2, and the new shell lays the tabs out
  again. Without a fallback, or when the fallback fails twice too, the window
  goes to stock Chromium UI. Each switch is logged (`LOG(ERROR)`).
- **Back:** `window.reloadShell`, Ctrl+Alt+Shift+R (Cmd on macOS) and
  Shell ▸ Reload Shell load the window's own shell again (and turn the
  shell UI back on after a stock fallback).
- `window.getState` reports `shellUrl` and `shellSource` (`primary`,
  `fallback` or `stock`).

## Linux

`squishy_shell` builds on Linux (Views/Aura) from the same sources as
macOS; only `window_input_mac.mm` / `window_input_aura.cc` (a
`WindowInputPlatform`) and the macOS menu differ.

| Call                                      | macOS                                         | Linux                                                                       |
| ----------------------------------------- | --------------------------------------------- | --------------------------------------------------------------------------- |
| `window.setTrafficLights`                 | moves / hides the traffic lights              | ok, nothing to move                                                         |
| `window.setVibrancy`                      | `NSVisualEffectView` behind the window        | ok for a known material; the window stays opaque                            |
| `window.setOsMode`                        | the whole screen, over the menu bar and notch | a fullscreen window; `safeAreaTop: 0`; off restores the bounds from before  |
| `window.zoom`                             | the green button's zoom                       | maximize / restore                                                          |
| `-webkit-app-region: drag`                | AppKit window drag                            | `HTCAPTION`, which the desktop window tree host hands to the window manager |
| a titlebar's drag areas (`PaneDragDelta`) | the views `DragHandle`                        | a pre-target handler on the titlebar's `aura::Window`                       |
| `shortcuts.register {global: true}`       | system hotkeys                                | `Global shortcuts are not supported on Linux yet`                           |
| recovery accelerator                      | Cmd+Alt+Shift+R and the Shell menu   | Ctrl+Alt+Shift+R (no app menu bar)                                          |

`window.setBounds`, `minimize`, `setFullscreen`, `setAlwaysOnTop`,
`getState`, `create` and `list` use `views::Widget` and `display::Screen` on
both. The theme and accent color come from the native theme (GTK or the
desktop portal).

## The other patches

### De-Google and MV2 (BSD-3-Clause, from ungoogled-chromium)

- **Manifest V2:** `extensions-manifestv2`.
- **Sign-in and Google nags:**
  - `disable-gaia`, which turns off Chrome sign-in;
  - `disable-tos-dialog`;
  - `debian/disable-google-api-warning`, which removes the missing-API-keys
    infobar.
- **Telemetry and pings:**
  - `disable-domain-reliability`, `disable-gcm`, `disable-webrtc-log-uploader`,
    `disable-network-time-tracker`, `disable-google-host-detection`,
    `disable-intranet-redirect-detector`;
  - `disable-profile-avatar-downloading`, `disable-mei-preload`;
  - `inox/disable-update-pings`, `inox/disable-rlz`,
    `inox/disable-autofill-download-manager`;
  - `iridium/safe-browsing-disable-reporting`,
    `iridium/updater-disable-auto-update`.
- **AI and privacy sandbox:** `disable-ai`, `disable-privacy-sandbox`.
- **Build fixes the args need:**
  - `fix-building-without-safebrowsing` (both copies), needed by
    `safe_browsing_mode=0`;
  - `remove-unused-preferences-fields`. The ungoogled
    `fix-building-without-safebrowsing` compiles only with it: the safe
    browsing `ExtendedReportingLevel` plumbing and the
    `SBLocalDatabaseManager` constructor. The build proved this;
    `context-partition` and `squishy-shell` were written on top of it;
  - `move-js-optimizer-unfamiliar-sites`, which puts back the JS-optimizer
    pref that `fix-building-without-safebrowsing` removes from the safe
    browsing prefs;
  - `fix-building-without-mdns-and-service-discovery`;
  - `upstream-fixes/*`.

Every ungoogled-chromium UI and flag patch (`add-flag-*`,
`add-ungoogled-flag-headers`, `remove-uneeded-ui`,
`prepopulated-search-engines`, …) is left out. So are its domain-blocking
patches that need its domain-substitution pass (`block-requests`,
`block-trk-and-subdomains`, `disable-untraceable-urls`).

The bromite patches are GPL-3.0, so they are dropped. None of them is needed:

- Without `--variations-server-url`, a non-Google build never fetches field
  trials (`variations_service.cc` `IsFetchingEnabled()`).
- The two fingerprinting flags are UI.

The brave patches (MPL-2.0: importer, MRU tab cycling) are dropped too.

### Executor DevTools protocol domain

`squishy-sync` and `context-partition` extend the `Executor` CDP domain
(`chrome/browser/ui/views/executor`). These patches provide automation and session management.

- `executor-api`, `devtools-executor-domain`, `ui-automation`,
  `views-agent-input`;
- `agent-sessions`: `agent_tabs.cc` and the session registry, which
  `context-partition` and `squishy-sync` patch;
- `agent-downloads`, `native-surfaces`, `native-window-controls`,
  `agent-file-dialogs`, `file-dialog-source-contents`,
  `agent-unpacked-extensions`;
- `agent-input-attribution`, `agents-navigation`, and
  `agents-sessions-internal` (filtered; see the next list);
- the silent-agent fixes:
  - activation and focus: `fix-no-freeze-devtools-attached`,
    `fix-agent-background-tab-blockers`, `fix-agent-activation-leaks`,
    `fix-agent-tab-modal-no-activation`,
    `fix-agent-webauthn-sheet-no-activation`;
  - input and keys: `fix-ui-*`, `fix-agent-cdp-*`;
  - the remaining fixes: `agent-keyboard-quit-confirm`,
    `fix-agent-beforeunload-tab-modal`, `fix-agent-bookmark-bubble`,
    `fix-agent-menu-close-reported`, `fix-agent-download-temp-dir`,
    `fix-devtools-*`, `fix-permission-allow-this-time-offered`,
    `fix-webauthn-agent-tabs-no-bluetooth`, `fix-minimized-capture-active-tab`,
    `fix-stitched-capture-overflow`, `fix-context-menu-reload-own-tab`,
    `fix-list-commands-window-state`, `fix-child-widgets-off-space`,
    `fix-advertise-agents-feature`, `executor-test-hooks`.

Which patches need `agent-sessions`:

- **They need it** because they patch its `agent_registry` or `agent_tabs`, or
  read `IsAgentOpenedContents()`:
  - `agents-navigation`: agent-opened popups and links open as background tabs
    and never take focus;
  - `agent-input-attribution`: what the person's own input opens is theirs;
  - `fix-agent-activation-leaks`, `fix-agent-background-tab-blockers`,
    `fix-agent-tab-modal-no-activation`,
    `fix-agent-webauthn-sheet-no-activation`, `fix-agent-beforeunload-tab-modal`,
    `agent-downloads`;
  - `context-partition` and `squishy-sync`, which patch `agent_tabs.{h,cc}`.
- **`agents-sessions-internal`** is kept with its settings-page files removed
  (`settings_strings.grdp`, `resources/settings/agents_page/*`,
  `webui/settings/executor_agents_handler.*`). It changed the CDP protocol:
  `AgentSession` lost `label` and the avatar fields, `setAttention` gained
  `shown`, and `endSessionRequested` was removed. Without it, the current
  agent server's `upsertSession` would not match the protocol.

## Licensing

[Chromium](../../release/browser/licenses/LICENSE.chromium) and the [ungoogled-chromium patches](../../release/browser/licenses/LICENSE.ungoogled-chromium) use
BSD-3-Clause. Third-party components retain their own licenses.

The Malleable and Executor additions marked MIT in `src/` and in new files
created by the patches use the [MIT license](LICENSE). The existing BSD-style
notices in `tools/`, `src/chrome/browser/executor/malleable_config/` and the
generated branding patch still apply. See the [distribution notices](../../release/browser/licenses/NOTICE).

## Native browser host

A packaged Executor Browse ships the Rust `sq` daemon and runs it as its
sidecar (`sq serve --sidecar`) on a loopback port.
`SquishyHostController` starts and supervises it, hands it the path to a persistent
control token file (mode 0600 on Unix), and points the sync client at its
`/v1/client/ws`. The daemon owns sync storage, vaults, agent access and iroh
pairing. Shell settings RPCs reach its `/v1` API through the browser, which
validates them and filters the replies
([design notes](design/squishy-shell.md#installed-shell-and-background-hosting)).

The `squishy-runtime.patch` entry selects the persistent profile before
headless startup. A build without a bundled `sq` keeps Chromium's own
behavior.

Build and run `squishy_host_unittests` in the same output directory as `chrome`. Follow the [release guide](../../release/browser/README.md) to test the packaged browser with the sandbox enabled.

## Build and verify

From the Executor Browse repository root, set `SRC` to an absolute path to a fresh
Chromium source tree containing `chrome/VERSION`. The patcher requires GNU
patch. Use `gpatch` on macOS. The dry run rejects offsets and fuzz before
the real run modifies the tree.

```sh
browser/chromium/tools/apply-and-verify.sh "$SRC" --dry-run
browser/chromium/tools/apply-and-verify.sh "$SRC"
```

### Linux

For a development build with Chromium's toolchain and sysroot installed, run

```sh
mkdir -p "$SRC/out/Default"
cp browser/chromium/args/linux-dev.gn "$SRC/out/Default/args.gn"
(
  cd "$SRC" &&
  buildtools/linux64/gn gen out/Default &&
  third_party/ninja/ninja -C out/Default chrome squishy_host_unittests &&
  out/Default/squishy_host_unittests
)
```

For distribution, use [linux-release.gn](args/linux-release.gn) and build
`chrome_sandbox` as described in the [packaging guide](../../release/browser/README.md).

### macOS

Use the [Apple silicon release arguments](args/mac-release.gn) in the
Chromium output directory. Generate the build with GN, build `chrome`
and `squishy_host_unittests` and run the test executable. Check the
[window controls and native shell](design/squishy-shell.md#macos-verification)
in an interactive session. Follow the [Sparkle guide](../../release/browser/sparkle.md)
for signing, packaging and upgrade tests.

### Verify an existing build

After editing a patched tree, copy your changes back into the corresponding
source files or patches in this repository. Compare the result against the
built tree using a separate pristine checkout of the same Chromium version.

```sh
browser/chromium/tools/apply-and-verify.sh "$PRISTINE_SRC" --dry-run --compare "$SRC"
```
