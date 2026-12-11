package carbon

// The technique catalog: the closed set of changes Carbon may put in a
// hardening plan, and the techniques it refuses to recommend. Ids come from
// v2.go so HTTP, MCP and the agent prompt share one vocabulary.
//
// The catalog is deliberately conservative. It says what each change is worth
// against an AI agent with a fixed budget, taken from
// docs/archive/superpowers/specs/2026-12-08-carbon-research.md, and what it costs. A
// technique whose real value is "buys an afternoon" is labelled low even when
// it sounds impressive.

// catalog is the full list, in the order the plan prefers them when two items
// protect about as much and break about as much.
var catalog = []Technique{
	{
		ID:    TechServerLogic,
		Title: "Move your core logic to your server",
		Why: "Anything the browser downloads can be read by a copier, " +
			"so code that runs on your server is the only code they have to guess at.",
		Protects: "AI agents reading your shipped bundle and rebuilding your rules from it",
		Stacks:   []string{StackWeb, StackElectron, StackTauri},
		Strength: LevelHigh,
		Risk:     LevelMedium,
		RiskNote: "every moved rule becomes a network call: screens get slower, offline use " +
			"may stop working, and the new endpoint must be protected before it ships",
		Steps: []string{
			"Find the client functions that decide price, quote, discount, score, plan or entitlement and name them (file:line).",
			"Add one server endpoint or server action that takes the same inputs and returns the same answer.",
			"Move the calculation there, keep the UI rendering the answer, and delete the client copy instead of leaving it unused.",
			"Compare the server answer with the old client answer on real inputs before deleting anything.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechSecrets,
		Title: "Get secrets out of shipped code and rotate them",
		Why: "A key that ships in frontend code or a desktop binary is public the moment you release, " +
			"so anyone can copy it and act as your app.",
		Protects: "Anyone using your own credentials to call paid or privileged services",
		Stacks: []string{
			StackWeb, StackNode, StackGo, StackRust, StackPython,
			StackDotnet, StackJVM, StackFlutter, StackElectron, StackTauri,
		},
		Strength: LevelHigh,
		Risk:     LevelLow,
		RiskNote: "the build or the app fails until the variable is set where it now lives, " +
			"so set it on the server and rebuild before removing the literal",
		Steps: []string{
			"List every secret-shaped value in code that ships to the user (frontend sources, preload scripts, app config).",
			"Move each one to a server environment variable or a server-side proxy and read it from there.",
			"Rotate the old value at the provider after the new path works: a key that shipped is already public.",
			"Rebuild and confirm the value no longer appears in the shipped output.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechAPIAuthz,
		Title: "Check who is asking on every new endpoint",
		Why: "Once logic moves to the server, the endpoint that replaces it is a public door: " +
			"it needs to know which user is calling and whether that user may see this record.",
		Protects: "Replay of your own requests and one user reading another user's data",
		Stacks:   []string{StackWeb, StackElectron, StackTauri},
		Strength: LevelHigh,
		Risk:     LevelMedium,
		RiskNote: "auth mistakes lock real users out or leave one route open, " +
			"so test each new endpoint as an anonymous user and as a second account",
		Steps: []string{
			"Require a session or token on every endpoint added for moved logic, and reject anonymous calls.",
			"Check the object the caller asked for belongs to them, not only that they are logged in.",
			"Use short-lived tokens and keep no long-lived privileged key in the client.",
			"Add tests for 401 when anonymous and 403 when asking for another account's record.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechAPIShape,
		Title: "Send only the fields the screen uses",
		Why: "An endpoint that returns whole records hands a copier a ready-made dataset; " +
			"returning the fields one screen needs removes most of it for free.",
		Protects: "Bulk extraction of your catalog, prices and customer data through one request",
		Stacks:   []string{StackWeb},
		Strength: LevelMedium,
		Risk:     LevelMedium,
		RiskNote: "a caller that relied on extra fields breaks, so update every screen and " +
			"keep a response-schema test per endpoint",
		Steps: []string{
			"Pick the endpoints that return lists or whole records and name the fields each screen really reads.",
			"Return only those fields, cap the page size, and remove or restrict bulk export routes.",
			"Add a snapshot test per endpoint so a later change cannot quietly widen the response.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechRateLimit,
		Title: "Cap how much one account can pull",
		Why: "Reading one screen is cheap to allow; pulling your whole catalog ten thousand times is not, " +
			"and a per-account cap makes the second one expensive.",
		Protects: "Bulk harvesting by a script or an agent driving your own API",
		Stacks:   []string{StackWeb},
		Strength: LevelMedium,
		Risk:     LevelLow,
		RiskNote: "power users and batch jobs hit the cap, so set it per business flow " +
			"and log 429s before enforcing them",
		Steps: []string{
			"Find the endpoints a copier would page through (lists, search, quote history) and their normal per-session volume.",
			"Add a per-account and per-IP limit sized above normal use, with a plain 429 message.",
			"Monitor 429s for a week and raise the limit where real work is blocked.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechSourcemaps,
		Title: "Stop shipping source maps",
		Why: "A source map is your original, commented source code sitting next to the bundle; " +
			"turning it off costs nothing at runtime and deletes the easiest blueprint you ship.",
		Protects: "Original file names, comments and internal route names recovered from the build",
		Stacks:   []string{StackWeb, StackElectron},
		Strength: LevelMedium,
		Risk:     LevelLow,
		RiskNote: "stack traces point at minified names instead of your source, " +
			"so upload the maps privately to your error tracker before turning them off",
		Steps: []string{
			"Turn production source maps off in the bundler config (Vite `build.sourcemap: false`, Next `productionBrowserSourceMaps: false`).",
			"Upload the maps to your error tracker as part of the release, privately, never to the public folder.",
			"Build and check the output folder: no `.map` file, and no `sourceMappingURL` comment in any shipped JS.",
			"Answer 404 for `*.map` at the CDN or server that hosts the build.",
		},
		Verify: []string{GateBuild, GateSmoke},
	},
	{
		ID:    TechJSStrings,
		Title: "Scramble the app's own JavaScript strings",
		Why: "String tables are the transform language models follow worst, so scrambling the app's " +
			"own strings buys hours; it does not hide the logic, and it is not a wall.",
		Protects: "A quick read of your error texts, route names and API paths in the shipped bundle",
		Stacks:   []string{StackWeb, StackElectron},
		Strength: LevelLow,
		Risk:     LevelMedium,
		RiskNote: "the bundle grows 20-60% and startup slows 5-20%, " +
			"and name mangling breaks code that relies on Function.name or dynamic property names",
		Steps: []string{
			"Run the obfuscator after the bundler, on the app's own chunks only, never on vendor or framework files.",
			"Use the safe profile exactly: target `browser-no-eval`, `stringArray: true` with threshold 0.75, `stringArrayRotate: true`, `stringArrayShuffle: true`, `stringArrayEncoding: ['base64']`, `identifierNamesGenerator: 'mangled'`, `sourceMap: false`, `compact: true`, and a fixed `seed`.",
			"Leave `selfDefending`, `debugProtection`, `renameGlobals` and `renameProperties` off: they break your own tests and every off-the-shelf deobfuscator removes them anyway.",
			"Keep the un-obfuscated build as the functional oracle and run the full test suite plus a browser smoke pass on the obfuscated one.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechJSIsolate,
		Title: "Obfuscate the one module that matters",
		Why: "Keeping one sensitive module in its own bundle lets it carry the expensive transforms " +
			"without slowing the whole app down; the rest of the app stays readable.",
		Protects: "The control flow of one sensitive algorithm, for a while",
		Stacks:   []string{StackWeb},
		Strength: LevelMedium,
		Risk:     LevelHigh,
		RiskNote: "control-flow flattening is documented to break optional chaining and dynamic " +
			"property access and costs 15-80% runtime, so keep it to one module and test every path",
		Steps: []string{
			"Give the sensitive module its own entry point so it builds to one chunk with no shared scope.",
			"Obfuscate that chunk with RC4 strings, `stringArrayCallsTransform`, `controlFlowFlattening` at threshold 1 and dead code 0.5-1, with a fixed seed.",
			"Keep `debugProtection` off so headless verification can load the build; keep dynamic property access out of the module or list it in `reservedStrings`.",
			"Measure the module's startup and bundle cost, and test it with real vectors next to the plain build.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechWASM,
		Title: "Compile the crown-jewel math to WebAssembly",
		Why: "A WASM module is machine code, not JavaScript: a reading agent has to reconstruct the " +
			"algorithm from the compiled form instead of copying your source.",
		Protects: "The exact source of one algorithm, though its behaviour is still observable",
		Stacks:   []string{StackWeb},
		Strength: LevelMedium,
		Risk:     LevelHigh,
		RiskNote: "the toolchain, the async module init and the extra download can break startup, " +
			"and the module still has to load under your CSP",
		Steps: []string{
			"Pick pure functions only (numbers and strings in, numbers out) from the crown-jewel list.",
			"Port them to Rust, build with `wasm-pack`, and strip the name section so function names do not ship.",
			"Call the module from TypeScript behind a small wrapper and await its init before first use.",
			"Run the old JS and the WASM version on the same inputs and compare the outputs before switching.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechGoGarble,
		Title: "Build the Go binary with garble",
		Why: "A plain Go binary keeps function names and file paths for stack traces; " +
			"garble replaces them, which is cheap to adopt and removes the easiest map of your code.",
		Protects: "Function names, package paths and literal strings read from the binary",
		Stacks:   []string{StackGo},
		Strength: LevelLow,
		Risk:     LevelMedium,
		RiskNote: "plugins stop working, panic traces lose their names, `-tiny` removes build info, " +
			"and some antivirus products flag garbled binaries",
		Steps: []string{
			"Build release binaries with `garble -literals -tiny -trimpath build` in place of `go build`.",
			"Keep the panic path working: map a noisy stack trace back with `garble reverse` once.",
			"Run the project's tests on the garbled build (`garble test ./...`) and a start-up smoke test.",
			"Ship the same flags in CI so a later release cannot quietly return to plain `go build`.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechRustStrip,
		Title: "Strip symbols from the Rust build",
		Why: "Release builds keep symbol names and unwind tables that make a binary readable; " +
			"stripping them is baseline hygiene and costs almost nothing.",
		Protects: "Function names in the binary, not the logic itself",
		Stacks:   []string{StackRust},
		Strength: LevelLow,
		Risk:     LevelLow,
		RiskNote: "backtraces stop naming your functions and `panic = \"abort\"` changes unwinding, " +
			"so keep a symbol upload for crash reports",
		Steps: []string{
			"Set `[profile.release] strip = true`, `lto = true`, `codegen-units = 1` and `panic = \"abort\"`.",
			"Upload symbols to your crash reporter before stripping.",
			"Build and confirm `nm` finds no application symbols in the artifact.",
		},
		Verify: []string{GateBuild, GateTests},
	},
	{
		ID:    TechTauriCore,
		Title: "Move the Tauri frontend's logic into Rust commands",
		Why: "Tauri embeds the frontend as plain assets inside the binary, so anything it does in " +
			"JavaScript is readable; a Rust command is compiled code instead.",
		Protects: "Pricing, licensing and gating logic that would otherwise ship as readable assets",
		Stacks:   []string{StackTauri},
		Strength: LevelMedium,
		Risk:     LevelMedium,
		RiskNote: "each command needs its IPC permission and capability entry, and every call becomes async across the bridge",
		Steps: []string{
			"List the frontend functions that decide price, license or entitlement.",
			"Move each one into a `#[tauri::command]`, register it in the invoke handler, and allow it in the capability file.",
			"Call it from the frontend with `invoke` and keep only the rendering client-side.",
			"Test the command directly in Rust and the flow through the app.",
		},
		Verify: []string{GateBuild, GateTests, GateSmoke},
	},
	{
		ID:    TechElectronFuses,
		Title: "Ship a signed Electron build with fuses and ASAR integrity",
		Why: "An ASAR archive is just a zip and V8 bytecode decompiles, so the only honest Electron " +
			"control is stopping modification: signed updates, fuses, and integrity checks.",
		Protects: "Tampering with your app, not reading it; the JS remains readable",
		Stacks:   []string{StackElectron},
		Strength: LevelLow,
		Risk:     LevelLow,
		RiskNote: "flipping a fuse the updater relies on breaks launch or auto-update, " +
			"and on Linux there is no code signing so the control is a speed bump only",
		Steps: []string{
			"Flip `onlyLoadAppFromAsar`, `runAsNode: false` and `enableNodeCliInspectArguments: false` with `@electron/fuses` after packaging.",
			"Enable ASAR integrity on macOS and Windows and sign and notarise the build.",
			"Sign auto-updates and verify the signature before applying them.",
			"Install the packaged build on each platform and confirm launch, update and crash reporting.",
		},
		Verify: []string{GateBuild, GatePackage},
	},
	{
		ID:    TechDotnetAOT,
		Title: "Publish .NET with NativeAOT",
		Why: "A normal .NET build ships IL that ILSpy turns back into near-source code; " +
			"NativeAOT compiles it to machine code and removes the IL entirely.",
		Protects: "Method bodies and type metadata, though string literals and the type tree can still be recovered",
		Stacks:   []string{StackDotnet},
		Strength: LevelMedium,
		Risk:     LevelHigh,
		RiskNote: "reflection, dynamic DI, `Assembly.Load` and some serializers fail under trimming, " +
			"so publish on a branch and run every reflection path first",
		Steps: []string{
			"Add `<PublishAot>true</PublishAot>` to the release project and publish with `dotnet publish -c Release -r <rid>`.",
			"Treat trim and AOT warnings as errors and fix every reflection or serializer break they name.",
			"Run the full test suite against the published binary, not only the framework build.",
			"Check the published output with ILSpy: it must not load as a .NET assembly.",
		},
		Verify: []string{GateBuild, GateTests},
	},
	{
		ID:    TechJVMR8,
		Title: "Shrink and rename with R8 or ProGuard",
		Why: "A JVM jar decompiles almost perfectly; R8 renames classes and methods, " +
			"which mainly buys size and readability cost, not secrecy.",
		Protects: "Readable class and member names, not the logic",
		Stacks:   []string{StackJVM},
		Strength: LevelLow,
		Risk:     LevelMedium,
		RiskNote: "reflection, Jackson/Gson field names and dependency injection break without keep rules",
		Steps: []string{
			"Enable R8 or ProGuard with `-repackageclasses` in the release build.",
			"Add keep rules for reflective access, serializers and DI entry points, one rule per failure.",
			"Run integration tests against the minified artifact, not the debug build.",
			"Decompile the artifact once with jadx to see what a copier still gets.",
		},
		Verify: []string{GateBuild, GateTests},
	},
	{
		ID:    TechFlutterObf,
		Title: "Obfuscate Flutter symbol names",
		Why: "Flutter's own docs say obfuscation only renames symbols, so treat it as a small " +
			"speed bump and keep the real decisions on your server.",
		Protects: "Dart symbol names in the AOT snapshot",
		Stacks:   []string{StackFlutter},
		Strength: LevelLow,
		Risk:     LevelMedium,
		RiskNote: "`runtimeType.toString()` and enum names change, and you must keep the debug symbol files to read crashes",
		Steps: []string{
			"Build with `flutter build <target> --obfuscate --split-debug-info=<dir>`.",
			"Store the symbol files with the release so `flutter symbolize` works on crashes.",
			"Run the app and test anything that compares type or enum names.",
		},
		Verify: []string{GateBuild, GateTests},
	},
	{
		ID:    TechPyArmor,
		Title: "Compile Python with PyArmor",
		Why: "Python ships as bytecode that decompiles back to source; PyArmor's RFT mode raises that " +
			"cost, and its own docs say the un-RFT modes are close to plain `.pyc`.",
		Protects: "Direct decompilation of your Python modules",
		Stacks:   []string{StackPython},
		Strength: LevelLow,
		Risk:     LevelHigh,
		RiskNote: "BCC mode cannot handle async functions, generators, `match`, `super`, `eval`, " +
			"`locals` or `sys._getframe`, and it degrades tracebacks",
		Steps: []string{
			"Obfuscate with PyArmor 9 RFT and enable BCC only for modules with no excluded construct.",
			"Read the BCC trace log and confirm no critical function is marked unsupported.",
			"Run the test suite on the obfuscated distribution, including exception paths.",
			"Keep an unobfuscated build for debugging and a symbol map for tracebacks.",
		},
		Verify: []string{GateBuild, GateTests},
	},
}

// techniqueIndex is built once so lookups stay in catalog order and the same id
// always resolves to the same entry.
var techniqueIndex = func() map[string]int {
	m := make(map[string]int, len(catalog))
	for i, t := range catalog {
		m[t.ID] = i
	}
	return m
}()

// Catalog returns the technique catalog. The caller may select and tailor
// entries, never append one.
func Catalog() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	for i := range out {
		out[i].Stacks = append([]string(nil), catalog[i].Stacks...)
		out[i].Steps = append([]string(nil), catalog[i].Steps...)
		out[i].Verify = append([]string(nil), catalog[i].Verify...)
	}
	return out
}

// TechniqueByID returns the catalog entry for id. The bool is false for an id
// the planner invented: callers drop those instead of guessing.
func TechniqueByID(id string) (Technique, bool) {
	i, ok := techniqueIndex[id]
	if !ok {
		return Technique{}, false
	}
	t := catalog[i]
	t.Stacks = append([]string(nil), catalog[i].Stacks...)
	t.Steps = append([]string(nil), catalog[i].Steps...)
	t.Verify = append([]string(nil), catalog[i].Verify...)
	return t, true
}

// theater is the "why not X" list: techniques people expect to see, each with
// one honest sentence about why it does not survive an agent with a browser.
var theater = []Rejected{
	{
		ID:     "minify-only",
		Title:  "Minification",
		Reason: "It removes whitespace and shortens names, and a formatter plus a model put a multi-megabyte bundle back in readable order in under ten minutes.",
	},
	{
		ID:     "code-splitting",
		Title:  "Code splitting and lazy loading",
		Reason: "Chunks are downloaded on demand and reassembled by webcrack and similar tools, so it changes load order, not what a copier reads.",
	},
	{
		ID:     "css-protection",
		Title:  "CSS class hashing",
		Reason: "Cloning agents copy production CSS verbatim, real class names included, so hashing them protects nothing.",
	},
	{
		ID:     "license-headers",
		Title:  "License banners",
		Reason: "A banner is a legal notice; every minifier has a flag that strips it, so it never stopped a reader.",
	},
	{
		ID:     "debug-protection",
		Title:  "Debugger traps",
		Reason: "They freeze your own QA and headless verification, while a model reads the code without ever opening DevTools.",
	},
	{
		ID:     "domain-lock",
		Title:  "Domain locks",
		Reason: "The check is one line in the bundle and removing it is a one-line patch, so it only breaks honest local testing.",
	},
	{
		ID:     "devtools-blocking",
		Title:  "Blocking right-click and DevTools",
		Reason: "The code was already downloaded before the keyboard shortcut existed, and the network tab ignores the block.",
	},
	{
		ID:     "fake-encryption",
		Title:  "Base64 or XOR \"encryption\" with the key in the bundle",
		Reason: "The key ships next to the data, so decoding is one script and the transform costs only bytes.",
	},
	{
		ID:     "packaging-as-protection",
		Title:  "ASAR, V8 bytecode or Node SEA as protection",
		Reason: "These are containers, not locks: `asar extract`, a bytecode decompiler or `strings` reads them in seconds.",
	},
	{
		ID:     "client-license-checks",
		Title:  "License checks that run in the client",
		Reason: "They are patched in minutes, so keep them as a tamper signal and put the real check on your server.",
	},
}

// Theater returns the techniques the plan deliberately does not recommend. It is
// what the screen shows under "Why not obfuscate everything?".
func Theater() []Rejected {
	out := make([]Rejected, len(theater))
	copy(out, theater)
	return out
}
