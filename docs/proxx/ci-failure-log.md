# CI failure log

Every test failure that gets fixed is logged here, with one of these classes:

- **caught regression**: the test found a real bug in product code.
- **test bug**: the test itself was wrong (leaked state, raced, timed wall clock). Fixing it made it keep testing the same thing.
- **change detector**: the test failed because something changed on purpose, such as vendor data or a refactor, and nothing was broken.

Review on 2026-12-06, after two weeks of entries.
- Delete test files whose only failures are change detectors, and ban their pattern in AGENTS.md.
- Never delete tests for authorization, privacy, migrations or concurrency.

| Date | Test | Class | Cause | PR |
|---|---|---|---|---|
| 2026-11-21 | internal/runtime/executor `TestClaudeExecutorSharedCredentialMetadataMixedAccess` | caught regression | unlocked read of shared credential metadata (data race) | #23 |
| 2026-11-21 | internal/cache `TestIssue6332ReplayCommitPrecedesCompletion` | caught regression | executor goroutine wrote the pooled gin context after the handler returned | #24 |
| 2026-11-21 | internal/api `TestModelsWithClientVersionReturnsCodexCatalog` | change detector | asserted gpt-5.5's vendor `service_tiers`; rewritten to assert pass-through behavior | #19 |
| 2026-11-21 | internal/translator/interactions `TestInteractionsTranslatorsDoNotImportGeminiTranslators` | test bug | regex pinned the old `/v7` module path, so it could never fail | #15 |
| 2026-11-21 | internal/runtime/executor `TestClaudeCacheControlDocChecksDoNotMaterializeLargeMessagesArray` | test bug | 20ms wall-clock bound | #22 |
| 2026-11-21 | internal/api/handlers/management `TestStartOAuthV8TargetedSessionRegistrationAcrossBuiltinProviders` | test bug | swapped `http.DefaultTransport` and session store globals | #25 |
| 2026-11-21 | sdk/api/handlers/openai `TestCodexClientModelsApplyPatchRouting` | test bug | another test leaked a registry client | #20 |
| 2026-11-21 | internal/api `TestOAuthCallbackRouteSkipsManagementKeyMiddleware` | test bug | fixed OAuth state reused across runs | #21 |
| 2026-11-21 | sdk/cliproxy `TestEndToEndAuthFile*` (2 tests) | test bug | two tests leaked registry clients | #26 |
| 2026-11-21 | sdk/cliproxy same-revision batch wait test | test bug | race inside the test on which auth reached the hook | #26 |
| 2026-11-21 | sdk/cliproxy `TestServiceApplyKVStoreConfig_HomeModeNeverOpensBBolt` | test bug | leaked global Home client | #26 |
| 2026-11-21 | sdk/cliproxy `TestServiceHeartbeatFailoverDoesNotDrainBlockingScope` | test bug | random retry jitter against a fixed 1s wait | #26 |
| 2026-11-22 | internal/wstunnel `TestHubAuth_MethodAndCredentials` | test bug | read one server_list frame right after the handshake, before the second server was published | this PR |
| 2026-12-15 | internal/wstunnel `TestHubBudget_ExhaustedTenantDoesNotStarveAnotherTenant` | test bug | `readBinaryDataFrame` read an asynchronous `server_online` presence frame instead of the data frame; the helper now skips presence frames | #33 |
| 2026-12-16 | internal/wstunnel `TestHubLimits_BinaryPayloadAndTransportBoundaries` | test bug | read one frame after the client handshake; when the server peer committed after the client, that frame was an empty `server_list` and the `server_online` for `s` arrived later, in place of the expected invalid-frame error. Now waits with `waitServersVisible(client, "s")` (commitPeer sends list/online under one lock, so nothing follows) | #40 |
| 2026-12-16 | sdk/cliproxy `TestDevinPublishedModelRoutes`, `TestCopilotAutoGlobalSelection` | test bug | `Service.Run` installs the global model refresh callback and never removes it; two tests that run the service left it set, and a later catalog refresh re-registered their auths (`acct/`, `acct2/` models) in the global registry. Order-dependent under `-shuffle` (seed 1797361056409946970) | #35 |
| 2026-12-16 | sdk/cliproxy `TestAntigravityVersionChange*` | test bug | three lazy-catalog tests did not wait for asynchronous hint persistence (`WaitAntigravityProbes`); the leftover goroutine read `antigravityModelUserAgent` while the next test swapped it (data race, seed 1797363124431604000) | #35 |
| 2026-11-22 | sdk/api/handlers/openai `TestResponsesWebsocketSameSessionLaterCreate429DoesNotReplayAfterDownstreamCommit` | caught regression | `closeWithPayload` hard-closed (client saw 1006, not the 429) when the previous frame's writer still held `writeMu`. Fixed by cherry-picking upstream e740a337a: terminal writes wait for an in-flight data write and hard-close only a blocked keepalive Ping | #37 |
| 2026-12-16 | sdk/api/handlers/openai `TestResponsesWebsocketMidStreamOverloadConcurrentDisconnectDoesNotCloseEarly` | caught regression | same race: the disconnect writer's `TryLock` lost to the in-flight `response.created` write, so it hard-closed without the terminal hook or the overload frame (seed 1797365787568225215). Same fix | #37 |
| 2026-12-16 | sdk/api/handlers/openai `TestIssue6332AntigravityResponsesDelivery/cancel_before_completion` | caught regression | `ForwardStream` selects on the client context and the data channel together; a client cancel closes the upstream stream, both cases are ready, and Go picked the closed channel at random, so the cancel was recorded as a 502 "upstream stream closed" failure (seed 1797367120496447378). A client cancel now wins; `TestForwardStreamClientCancelWinsOverUpstreamClose` fails on the first runs without the fix | #38 |
| 2026-12-16 | internal/wstunnel `TestHubExchange_ManyToManyFullDuplexMultiplexing` | test bug | asserted all 3 servers in the client's first `server_list`; the handshake can finish before `commitPeer` publishes the last server, which then arrives as `server_online` (seed 1797368327757958482). Now waits with `waitServersVisible`, like the other wstunnel tests | #39 |
| 2026-12-16 | internal/proxx/selfupdate `TestGateListenerPause` | test bug | accepted once and failed on any connection during the pause window. CI runs packages in parallel, so another process dialing a just-closed ephemeral port can land on this listener; that stray was accepted before the pause and reported as "accepted while paused" (seed 1797369578390697990; reproduced by dialing a stray before the pause). The test now accepts in a loop and judges only its own client connections | #40 |
| 2026-12-16 | sdk/cliproxy `TestAntigravityProbeSkipsWhenTokenExpiresWaitingForSlot`, `TestServiceSerializesHomeAndWatcherConfigRuntimeApply` | test bug | data race: the xAI version updater started by `TestServiceCatalogStartupAndConfigReload` (via `startModelCatalogUpdaters`) outlives it and read `http.DefaultTransport` during a real npm request while later tests swapped it (30 tests in the package swap it; seed 1797371033392393567). The version updaters (xAI, Antigravity) now use a transport cloned at package init | #42 |

Change detectors so far: one, and it was rewritten to test behavior rather than deleted.
Candidate AGENTS.md ban, if the pattern recurs: "tests must not assert on vendor catalog contents."
Six more tests pin vendor catalog data. They are listed in #19.

