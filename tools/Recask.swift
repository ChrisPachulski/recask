// Local macOS frontend to the same verified command-line tools used by the beds.
import AppKit
import SwiftUI
import UniformTypeIdentifiers

let root = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
let python = root.appendingPathComponent("sbtenv/bin/python")
let jobs = root.appendingPathComponent("sbt/build/desktop-jobs", isDirectory: true)

struct Outcome {
    let status: String
    let detail: String
    let artifact: URL
    let report: URL?
}

func pathExists(_ url: URL) -> Bool {
    FileManager.default.fileExists(atPath: url.path) ||
        (try? FileManager.default.attributesOfItem(atPath: url.path)) != nil
}

func joinLogs(_ parts: String...) -> String {
    parts.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }
        .joined(separator: "\n")
}

func analysisResult(_ row: [String: Any]) -> (incomplete: Bool, detail: String) {
    let counts = row["counts"] as? [String: Int] ?? [:]
    let host = row["host"] as? [String: Any]
    let unsupported = row["unsupported"] as? [String: Int] ?? [:]
    let flagged = unsupported.isEmpty ? (row["pending"] as? [String: Int] ?? [:]) : unsupported
    let families = flagged.keys.sorted().map { "\($0) \(flagged[$0]!)" }.joined(separator: ", ")
    let errors = host?["errors"] as? [String] ?? []
    let rawABI = host?["abi"] as? [String] ?? []
    let openABI = rawABI.filter { $0.hasPrefix("OPEN") }
    let hostOK = host?["exit"] as? Int == 0
    let abiOK = host?["abi_exit"] as? Int == 0
    let incomplete = host != nil && (!hostOK || !abiOK)
    let abiErrors = !abiOK && (hostOK || errors.isEmpty)
        ? rawABI.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        : []
    let bridge = hostOK ? "Host bridge compiled" : "Host check incomplete"
    let auditStatus = abiOK ? "\(openABI.count) open ABI differences" : "ABI audit incomplete"
    let summaryLines = [
        "\(row["images"] as? Int ?? 0) images  ·  \(row["instructions"] as? Int ?? 0) instruction words",
        "\(counts["unsupported", default: 0]) unsupported  ·  \(counts["trap", default: 0]) traps  ·  \(counts["undecoded", default: 0]) undecoded",
        families, bridge, "\(auditStatus)  ·  \(host?["warnings"] as? Int ?? 0) warnings",
    ] + openABI
    let summaryText = summaryLines.filter { !$0.isEmpty }.joined(separator: "\n")
    let diagnosticLines = (errors + abiErrors).filter { !$0.isEmpty }
    let detail = incomplete && !diagnosticLines.isEmpty
        ? diagnosticLines.joined(separator: "\n") + "\n\n" + summaryText
        : (summaryLines + diagnosticLines).filter { !$0.isEmpty }.joined(separator: "\n")
    return (incomplete, detail)
}

func summary(_ data: Data) -> String? {
    guard let row = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    if let error = row["error"] as? String { return error }
    guard row["counts"] != nil || row["host"] != nil else { return nil }
    return analysisResult(row).detail
}

func nonProgressLines(_ text: String) -> [String] {
    text.split(whereSeparator: \.isNewline)
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty && !$0.hasPrefix("[recask] ") }
}

func primaryDiagnostic(json: [String: Any]?, stdout: String, stderr: String) -> String? {
    if let error = (json?["error"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !error.isEmpty {
        return error
    }
    let streams = [nonProgressLines(stderr), nonProgressLines(stdout)]
    let toolHeader: (String) -> Bool = { line in
        line.hasPrefix("bundle_app.py:") || line.hasPrefix("translate.py:") ||
            line.hasPrefix("compat.py:") || line.hasPrefix("Recask:") || line.hasPrefix("FATAL:")
    }
    let genericError: (String) -> Bool = { line in
        line.hasPrefix("error:") || line.contains(": error:")
    }
    for lines in streams {
        if let idx = lines.lastIndex(where: toolHeader) {
            return lines[idx...].prefix(4).joined(separator: "\n")
        }
    }
    for lines in streams {
        if let idx = lines.firstIndex(where: genericError) {
            return lines[idx...].prefix(4).joined(separator: "\n")
        }
    }
    return streams[0].last ?? streams[1].last
}

func isPublishFailure(stdout: String, stderr: String, primary: String?) -> Bool {
    if stdout.contains("reusable build:") { return true }
    let haystacks = [primary ?? "", stderr].map { $0.lowercased() }
    let markers = [
        "publish failed",
        "destination already exists",
        "input, output and work directories must be separate",
        "bundle_app.py: codesign",
        "code library would replace an existing bundle file",
    ]
    return haystacks.contains { text in markers.contains { text.contains($0) } }
}

func failureDetail(json: [String: Any]?, stdout: String, stderr: String, code: Int32,
                   reason: Process.TerminationReason) -> String {
    let primary = primaryDiagnostic(json: json, stdout: stdout, stderr: stderr)
    let fullLog = json?["error"] is String ? joinLogs(stderr) : joinLogs(stdout, stderr)
    if reason == .uncaughtSignal {
        let signalLine = "Recask stopped after receiving signal \(code)."
        if fullLog.isEmpty {
            return "\(signalLine) Open the job folder to inspect its logs."
        }
        guard let primary = primary else {
            return "\(signalLine)\n\nFull log:\n\(fullLog)"
        }
        return fullLog == primary
            ? "\(signalLine)\n\(primary)"
            : "\(signalLine)\n\(primary)\n\nFull log:\n\(fullLog)"
    }
    guard let primary = primary else {
        let fallback = "Recask stopped with status \(code). Open the job folder to inspect its logs."
        return fullLog.isEmpty ? fallback : "\(fallback)\n\nFull log:\n\(fullLog)"
    }
    return fullLog.isEmpty || fullLog == primary ? primary : "\(primary)\n\nFull log:\n\(fullLog)"
}

func classifyOutcome(build: Bool, target: URL?, workspace: URL, reportURL: URL,
                     outputData: Data, logData: Data, code: Int32,
                     reason: Process.TerminationReason) -> Outcome {
    let stdout = String(decoding: outputData, as: UTF8.self)
    let stderr = String(decoding: logData, as: UTF8.self)
    let hasReport = FileManager.default.fileExists(atPath: reportURL.path)
    let report = hasReport ? reportURL : nil

    if build {
        if reason == .exit, code == 0, let target = target,
           FileManager.default.fileExists(atPath: target.path) {
            return Outcome(status: "Intel copy created and signed",
                           detail: joinLogs(stdout, stderr),
                           artifact: target,
                           report: report)
        }
        if reason == .exit, code == 0 {
            let missing = target.map { "Expected output bundle was not created at \($0.path)." }
                ?? "Expected output bundle was not created."
            let full = joinLogs(stdout, stderr)
            let detail = full.isEmpty ? missing : "\(missing)\n\nFull log:\n\(full)"
            return Outcome(status: "Could not publish Intel copy", detail: detail, artifact: workspace, report: report)
        }
        let primary = primaryDiagnostic(json: nil, stdout: stdout, stderr: stderr)
        let status = isPublishFailure(stdout: stdout, stderr: stderr, primary: primary)
            ? "Could not publish Intel copy"
            : "Build stopped"
        let detail = failureDetail(json: nil, stdout: stdout, stderr: stderr, code: code, reason: reason)
        return Outcome(status: status, detail: detail, artifact: workspace, report: report)
    }

    let row = (try? JSONSerialization.jsonObject(with: outputData)) as? [String: Any]
    if reason == .exit, (code == 0 || code == 1), hasReport, let row = row,
       row["error"] == nil, (row["counts"] != nil || row["host"] != nil) {
        let analysis = analysisResult(row)
        let status = analysis.incomplete
            ? "Compatibility check incomplete"
            : (code == 0 ? "Screen complete" : "Review findings")
        return Outcome(status: status, detail: analysis.detail, artifact: workspace, report: reportURL)
    }
    let detail = failureDetail(json: row, stdout: stdout, stderr: stderr, code: code, reason: reason)
    return Outcome(status: "Could not analyze application", detail: detail, artifact: workspace, report: report)
}

@MainActor final class Session: ObservableObject {
    @Published var source: URL?
    @Published var artifact: URL?
    @Published var status = "Choose a trusted Apple silicon application."
    @Published var detail = ""
    @Published var progress = ""
    @Published var fraction: Double?
    @Published var busy = false
    @Published var report: URL?
    @Published var allowUI = false
    private var timer: Timer?
    private var process: Process?

    func updateProgress(_ text: String) {
        progress = text.replacingOccurrences(of: "[recask] ", with: "")
        fraction = nil
        for token in progress.split(separator: " ") {
            let pair = token.split(separator: "/")
            if pair.count == 2, let finished = Double(pair[0]), let count = Double(pair[1]),
               count > 0, (0...count).contains(finished) {
                fraction = finished / count
                break
            }
        }
    }

    func choose() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        source = url
        reset()
    }

    func reset() {
        status = "Ready to check"
        detail = ""
        progress = ""
        fraction = nil
        artifact = nil
        report = nil
    }

    func start(build: Bool) {
        guard let source = source, !busy else { return }
        var destination: URL?
        if build {
            let picker = NSOpenPanel()
            picker.canChooseFiles = false
            picker.canChooseDirectories = true
            picker.canCreateDirectories = true
            picker.prompt = "Choose output folder"
            guard picker.runModal() == .OK, let folder = picker.url else { return }
            destination = folder.appendingPathComponent(source.deletingPathExtension().lastPathComponent + " Intel.app")
        }
        run(source: source, destination: destination)
    }

    func run(source: URL, destination: URL?, in directory: URL = jobs, executable: URL = python) {
        guard !busy else { return }
        if let target = destination, pathExists(target) {
            reset()
            status = "Intel copy already exists. Choose a different folder."
            detail = "Refused to overwrite existing destination:\n\(target.path)\nChoose a different output folder."
            return
        }
        let build = destination != nil
        let workspace = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let output = workspace.appendingPathComponent("output.log")
        let log = workspace.appendingPathComponent("progress.log")
        let reportURL = workspace.appendingPathComponent("report.json")
        reset()
        do {
            try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)
            try Data().write(to: output)
            try Data().write(to: log)
            let process = Process()
            process.executableURL = executable
            process.currentDirectoryURL = root
            let args = destination.map { ["tools/bundle_app.py", source.path, $0.path, "--work=" + workspace.path] }
                ?? ["tools/compat.py", "analyze", source.path, "--output", reportURL.path]
            process.arguments = ["-u"] + args + (allowUI ? ["--ui-guard-off"] : [])
            var env = ProcessInfo.processInfo.environment
            env["GDYLD_PROGRESS"] = "1"
            env["GDYLD_LIFT_CACHE"] = root.appendingPathComponent("sbt/build/lift-cache").path
            process.environment = env
            process.standardOutput = try FileHandle(forWritingTo: output)
            process.standardError = try FileHandle(forWritingTo: log)
            let target = destination
            process.terminationHandler = { [weak self] p in
                let code = p.terminationStatus
                let reason = p.terminationReason
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    self.timer?.invalidate()
                    self.timer = nil
                    self.process = nil
                    self.busy = false
                    self.progress = ""
                    self.fraction = nil
                    let outputData = (try? Data(contentsOf: output)) ?? Data()
                    let logData = (try? Data(contentsOf: log)) ?? Data()
                    let outcome = classifyOutcome(build: build, target: target, workspace: workspace,
                                                  reportURL: reportURL, outputData: outputData,
                                                  logData: logData, code: code, reason: reason)
                    self.status = outcome.status
                    self.detail = outcome.detail
                    self.artifact = outcome.artifact
                    self.report = outcome.report
                }
            }
            try process.run()
            self.process = process
            busy = true
            status = build ? "Translating for Intel" : "Checking compatibility"
            artifact = workspace
            timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
                let logData = (try? Data(contentsOf: log)) ?? Data()
                let line = String(decoding: logData, as: UTF8.self).split(whereSeparator: \.isNewline).last
                DispatchQueue.main.async {
                    if self?.process === process && self?.busy == true {
                        self?.updateProgress(line.map(String.init) ?? "Preparing…")
                    }
                }
            }
        } catch {
            try? FileManager.default.removeItem(at: workspace)
            self.timer?.invalidate()
            self.timer = nil
            self.busy = false
            self.process = nil
            self.artifact = nil
            self.report = nil
            self.status = "Could not start Recask"
            self.detail = error.localizedDescription
        }
    }
}

struct Workspace: View {
    @StateObject private var session = Session()
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 52, height: 52)
                VStack(alignment: .leading) {
                    Text("Recask").font(.largeTitle.bold())
                    Text("Apple silicon → Intel Mac").foregroundStyle(.secondary)
                }
                Spacer()
                Button("Choose application…") { session.choose() }.disabled(session.busy)
            }
            Divider()
            Text(session.source?.path ?? "No application selected").lineLimit(2).truncationMode(.middle).textSelection(.enabled)
            Toggle("Allow window and GPU access", isOn: $session.allowUI)
                .disabled(session.busy).onChange(of: session.allowUI) { _ in session.reset() }
            Text("Use trusted software only. Translated programs run with your permissions. A screen cannot verify runtime behavior.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Check compatibility") { session.start(build: false) }.keyboardShortcut(.defaultAction)
                Button("Create Intel copy…") { session.start(build: true) }
            }.disabled(session.busy || session.source == nil)
            Divider()
            HStack {
                if session.busy { ProgressView().controlSize(.small) }
                Text(session.status).font(.headline)
                Spacer()
                if let file = session.report {
                    Button("Open report") { NSWorkspace.shared.open(file) }
                }
                if let url = session.artifact {
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
                }
            }
            if let fraction = session.fraction {
                ProgressView(value: fraction).accessibilityLabel("Current stage")
            }
            if !session.progress.isEmpty { Text(session.progress).font(.callout).foregroundStyle(.secondary) }
            ScrollView {
                Text(session.detail).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }.padding(26).frame(minWidth: 620, minHeight: 490)
    }
}

func expect(_ condition: Bool, _ message: String) {
    if !condition {
        fputs("Recask test failure: \(message)\n", stderr)
        exit(1)
    }
}

@main struct RecaskApp: App {
    init() {
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--test-workflow" {
            let dir = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
            let source = dir.appendingPathComponent("Fixture.app")
            let findings = dir.appendingPathComponent("Findings.app")
            let target = dir.appendingPathComponent("Fixture Intel.app")
            let unicodeSource = dir.appendingPathComponent("Input Café/Café App.app")
            let unicodeTarget = dir.appendingPathComponent("Output Café/Café App Intel.app")
            let session = Session()
            session.updateProgress("[recask] Translating batches 2/8 · 1.2s elapsed")
            expect(session.fraction == 0.25, "progress fraction expected 0.25")
            func waitForJob() {
                let deadline = Date().addingTimeInterval(300)
                while session.busy && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
                print(session.status, session.detail)
                expect(!session.busy, "job timed out")
            }

            // 1. Failure to start (missing executable)
            session.run(source: source, destination: nil, in: dir, executable: dir.appendingPathComponent("missing-python"))
            expect(!session.busy && session.status == "Could not start Recask", "expected start failure status, got \(session.status)")
            expect(!session.detail.isEmpty && session.report == nil && session.artifact == nil, "unexpected state on start failure")

            // 2. Failure to analyze (missing app -> compat.py exit 2, distinct from Review findings)
            session.run(source: dir.appendingPathComponent("Missing.app"), destination: nil, in: dir)
            waitForJob()
            expect(session.status == "Could not analyze application", "missing app should fail analysis, got \(session.status)")
            expect(session.report == nil && session.artifact != nil, "missing app should expose job folder without report")
            expect(session.detail.contains("No such file"), "missing app detail missing error: \(session.detail)")
            expect(FileManager.default.fileExists(atPath: session.artifact!.appendingPathComponent("output.log").path), "output.log missing")
            expect(FileManager.default.fileExists(atPath: session.artifact!.appendingPathComponent("progress.log").path), "progress.log missing")

            // 3. Compatibility check completed with findings (compat.py exit 1 + report.json)
            session.run(source: findings, destination: nil, in: dir)
            waitForJob()
            expect(session.status == "Review findings", "findings fixture should report Review findings, got \(session.status)")
            expect(session.report != nil && FileManager.default.fileExists(atPath: session.report!.path), "findings report missing")
            expect(session.detail.contains("1 unsupported") && session.detail.contains("mrs 1"), "findings summary missing mrs: \(session.detail)")
            expect(session.detail.contains("Host bridge compiled"), "findings summary missing host check: \(session.detail)")

            // 4. Build stopped before publish (unsupported instructions, primary diagnostic first + full log preserved)
            let findingsTarget = dir.appendingPathComponent("Findings Intel.app")
            session.run(source: findings, destination: findingsTarget, in: dir)
            waitForJob()
            expect(session.status == "Build stopped", "unsupported build should stop, got \(session.status)")
            expect(session.report == nil && session.artifact != nil && session.artifact != findingsTarget, "unexpected artifact/report on build stop")
            expect(!pathExists(findingsTarget), "failed build created target")
            expect(session.detail.hasPrefix("bundle_app.py: ValueError:"), "primary build error not first: \(session.detail)")
            expect(session.detail.contains("unsupported instructions before compilation") && session.detail.contains("Full log:"), "missing build error or full log")

            // 5. Clean compatibility check
            session.run(source: source, destination: nil, in: dir)
            waitForJob()
            expect(session.status == "Screen complete", "clean check expected Screen complete, got \(session.status)")
            expect(session.report != nil && session.detail.contains("Host bridge compiled"), "clean check missing report or host summary")

            // 6. Output collision immediately after compatibility check must clear stale report, artifact and detail
            let existingTarget = dir.appendingPathComponent("Existing Intel.app")
            let brokenLinkTarget = dir.appendingPathComponent("BrokenLink Intel.app")
            do {
                try FileManager.default.createDirectory(at: existingTarget, withIntermediateDirectories: true)
                try FileManager.default.createSymbolicLink(atPath: brokenLinkTarget.path, withDestinationPath: dir.appendingPathComponent("NonexistentTarget").path)
            } catch {
                fputs("Recask test setup failure: \(error)\n", stderr)
                exit(1)
            }
            session.run(source: source, destination: existingTarget, in: dir)
            expect(!session.busy && session.status.contains("already exists"), "collision expected overwrite refusal, got \(session.status)")
            expect(session.report == nil && session.artifact == nil, "collision leaked stale report or artifact")
            expect(!session.detail.contains("Host bridge compiled") && session.detail.contains(existingTarget.path), "collision leaked stale detail: \(session.detail)")

            // Broken symlink collision must also be refused cleanly
            session.run(source: source, destination: brokenLinkTarget, in: dir)
            expect(!session.busy && session.status.contains("already exists"), "broken symlink collision not refused")
            expect(session.report == nil && session.artifact == nil, "broken symlink collision leaked state")

            // 7. Successful build of Fixture.app
            session.run(source: source, destination: target, in: dir)
            waitForJob()
            expect(session.status == "Intel copy created and signed", "build expected success, got \(session.status)")
            expect(session.artifact == target && session.report == nil && FileManager.default.fileExists(atPath: target.path), "built target missing")

            // 8. Output collision immediately after successful build must clear stale artifact and detail
            session.run(source: source, destination: target, in: dir)
            expect(!session.busy && session.status.contains("already exists"), "post-build collision expected overwrite refusal")
            expect(session.artifact == nil && session.report == nil, "post-build collision leaked stale artifact")
            expect(session.detail.contains(target.path), "post-build collision detail missing target path")

            // 9. Failure to publish (destination parent is a regular file; primary diagnostic first + full log preserved)
            let blocker = dir.appendingPathComponent("NotAFolder")
            do { try Data("file".utf8).write(to: blocker) } catch { fputs("Recask test setup failure: \(error)\n", stderr); exit(1) }
            let unpublishable = blocker.appendingPathComponent("Fixture Intel.app")
            session.run(source: source, destination: unpublishable, in: dir)
            waitForJob()
            expect(session.status == "Could not publish Intel copy", "publish failure expected Could not publish Intel copy, got \(session.status)")
            expect(session.report == nil && session.artifact != nil && session.artifact != unpublishable, "unexpected state on publish failure")
            expect(session.detail.hasPrefix("bundle_app.py: publish failed:"), "publish diagnostic not first: \(session.detail)")
            expect(session.detail.contains("Full log:") && session.detail.contains("reusable build:"), "publish failure dropped full log: \(session.detail)")
            expect(FileManager.default.fileExists(atPath: session.artifact!.appendingPathComponent("output.log").path), "publish output.log missing")
            expect(FileManager.default.fileExists(atPath: session.artifact!.appendingPathComponent("progress.log").path), "publish progress.log missing")

            // 10. Spaces and Unicode in outer input bundle and output directory (check + build)
            session.run(source: unicodeSource, destination: nil, in: dir)
            waitForJob()
            expect(session.status == "Screen complete", "unicode check expected Screen complete, got \(session.status)")
            expect(session.report != nil && session.detail.contains("Host bridge compiled"), "unicode check failed: \(session.detail)")

            session.run(source: unicodeSource, destination: unicodeTarget, in: dir)
            waitForJob()
            expect(session.status == "Intel copy created and signed", "unicode build expected success, got \(session.status)")
            expect(session.artifact == unicodeTarget && session.report == nil && FileManager.default.fileExists(atPath: unicodeTarget.path), "unicode target missing")
            exit(0)
        }
        if CommandLine.arguments.contains("--self-test") {
            expect(FileManager.default.isExecutableFile(atPath: python.path), "missing python executable")
            expect(FileManager.default.fileExists(atPath: root.appendingPathComponent("tools/compat.py").path), "missing tools/compat.py")
            expect(summary(Data(#"{"counts":{"unsupported":92},"host":{"exit":0}}"#.utf8))?.contains("92 unsupported") == true, "summary parse failed")
            expect(summary(Data("{}".utf8)) == nil, "empty JSON should not summarize as analysis")
            expect(summary(Data(#"{"error":"bad input"}"#.utf8)) == "bad input", "error JSON summary failed")

            let missingReport = URL(fileURLWithPath: "/nonexistent-recask-self-test-report.json")
            let dummyWork = URL(fileURLWithPath: "/tmp", isDirectory: true)
            let tempReport = FileManager.default.temporaryDirectory.appendingPathComponent("recask-self-test-\(UUID().uuidString).json")
            do { try Data("{}".utf8).write(to: tempReport) } catch { fputs("Recask self-test setup failure: \(error)\n", stderr); exit(1) }

            // Uncaught analysis crash (exit 1 without report) -> Could not analyze application
            let crashOutcome = classifyOutcome(build: false, target: nil, workspace: dummyWork, reportURL: missingReport,
                                               outputData: Data(),
                                               logData: Data("[recask] Loading guest images\nTraceback (most recent call last):\nRuntimeError: boom\n".utf8),
                                               code: 1, reason: .exit)
            expect(crashOutcome.status == "Could not analyze application" && crashOutcome.detail.hasPrefix("RuntimeError: boom") && crashOutcome.detail.contains("Full log:"),
                   "uncaught analysis crash misclassified: \(crashOutcome.status)")

            // Completed report with unsupported findings and passing host/ABI -> Review findings + retained report
            let findingsOutcome = classifyOutcome(build: false, target: nil, workspace: dummyWork, reportURL: tempReport,
                                                  outputData: Data(#"{"images":1,"instructions":40,"counts":{"unsupported":2},"unsupported":{"wfe":2},"host":{"exit":0,"abi_exit":0,"abi":[],"warnings":0}}"#.utf8),
                                                  logData: Data(), code: 1, reason: .exit)
            expect(findingsOutcome.status == "Review findings" && findingsOutcome.report == tempReport && findingsOutcome.detail.contains("wfe 2"),
                   "completed findings report misclassified: \(findingsOutcome.status)")

            // Completed report where host bridge compilation failed -> Compatibility check incomplete + retained report + error first
            let hostFailOutcome = classifyOutcome(build: false, target: nil, workspace: dummyWork, reportURL: tempReport,
                                                  outputData: Data(#"{"images":1,"instructions":40,"counts":{"unsupported":0},"host":{"exit":1,"errors":["host.cpp:10: error: bad bridge"],"warnings":0}}"#.utf8),
                                                  logData: Data(), code: 1, reason: .exit)
            expect(hostFailOutcome.status == "Compatibility check incomplete" && hostFailOutcome.report == tempReport,
                   "incomplete host check misclassified: \(hostFailOutcome.status)")
            expect(hostFailOutcome.detail.hasPrefix("host.cpp:10: error: bad bridge") && hostFailOutcome.detail.contains("Host check incomplete"),
                   "incomplete host diagnostic not first: \(hostFailOutcome.detail)")

            // Completed report where ABI audit failed -> Compatibility check incomplete + retained report + ABI error first
            let abiFailOutcome = classifyOutcome(build: false, target: nil, workspace: dummyWork, reportURL: tempReport,
                                                 outputData: Data(#"{"images":1,"instructions":40,"counts":{"unsupported":0},"host":{"exit":0,"abi_exit":1,"abi":["abi_audit.py failed: missing symbol"],"warnings":0}}"#.utf8),
                                                 logData: Data(), code: 1, reason: .exit)
            try? FileManager.default.removeItem(at: tempReport)
            expect(abiFailOutcome.status == "Compatibility check incomplete" && abiFailOutcome.report == tempReport,
                   "incomplete ABI audit misclassified: \(abiFailOutcome.status)")
            expect(abiFailOutcome.detail.hasPrefix("abi_audit.py failed: missing symbol") && abiFailOutcome.detail.contains("ABI audit incomplete"),
                   "incomplete ABI diagnostic not first: \(abiFailOutcome.detail)")

            // Multiline linker failure must prefer bundle_app.py tool header over trailing clang generic error
            let linkLog = """
                [recask] Compiling units 2/2
                [recask] Linking Intel executable
                bundle_app.py: build failed (unsupported=0, error=linker exited 1: Undefined symbols for architecture x86_64:
                  "_missing_sym", referenced from:
                      _foo in host.cpp.o
                ld: symbol(s) not found for architecture x86_64
                clang: error: linker command failed with exit code 1 (use -v to see invocation))
                """
            let linkOutcome = classifyOutcome(build: true, target: URL(fileURLWithPath: "/tmp/Out.app"), workspace: dummyWork, reportURL: missingReport,
                                              outputData: Data(), logData: Data(linkLog.utf8), code: 1, reason: .exit)
            expect(linkOutcome.status == "Build stopped" && linkOutcome.detail.hasPrefix("bundle_app.py: build failed"),
                   "multiline link failure did not prefer tool header: \(linkOutcome.detail)")
            expect(linkOutcome.detail.contains("_missing_sym") && linkOutcome.detail.contains("Full log:"),
                   "multiline link failure dropped symbol or full log: \(linkOutcome.detail)")

            // Signal termination must always lead with signal explanation even when log output exists
            let sigOutcome = classifyOutcome(build: true, target: URL(fileURLWithPath: "/tmp/Out.app"), workspace: dummyWork, reportURL: missingReport,
                                             outputData: Data("reusable build: /tmp/w\n".utf8),
                                             logData: Data("[recask] Linking Intel executable\nBus error\n".utf8),
                                             code: 10, reason: .uncaughtSignal)
            expect(sigOutcome.detail.hasPrefix("Recask stopped after receiving signal 10.") && sigOutcome.detail.contains("Bus error") && sigOutcome.detail.contains("Full log:"),
                   "signal termination did not lead with signal explanation: \(sigOutcome.detail)")

            // Publish failure vs build stop
            let pubOutcome = classifyOutcome(build: true, target: URL(fileURLWithPath: "/tmp/Out.app"), workspace: dummyWork, reportURL: missingReport,
                                             outputData: Data("reusable build: /tmp/w\n".utf8),
                                             logData: Data("[recask] Compiling units 1/1\nbundle_app.py: publish failed: PermissionError: denied\n".utf8),
                                             code: 1, reason: .exit)
            expect(pubOutcome.status == "Could not publish Intel copy" && pubOutcome.detail.hasPrefix("bundle_app.py: publish failed:"),
                   "publish failure misclassified: \(pubOutcome.status)")
            let buildOutcome = classifyOutcome(build: true, target: URL(fileURLWithPath: "/tmp/Out.app"), workspace: dummyWork, reportURL: missingReport,
                                               outputData: Data(),
                                               logData: Data("[recask] Planning translation\nbundle_app.py: ValueError: 2 unsupported instructions\n".utf8),
                                               code: 1, reason: .exit)
            expect(buildOutcome.status == "Build stopped" && buildOutcome.detail.hasPrefix("bundle_app.py: ValueError:"),
                   "build failure misclassified: \(buildOutcome.status)")

            let probe = Process()
            probe.executableURL = python
            probe.currentDirectoryURL = root
            probe.arguments = ["tools/compat.py", "replay", "tests/compat/storage.json"]
            let pipe = Pipe()
            probe.standardOutput = pipe
            do { try probe.run() } catch { print(error); exit(1) }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            probe.waitUntilExit()
            guard probe.terminationStatus == 0,
                  let row = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let counts = row["counts"] as? [String: Int], counts["lifted"] == 5 else { exit(1) }
            print("Recask desktop paths, report parsing and CLI replay PASS")
            exit(0)
        }
    }
    var body: some Scene {
        Window("Recask", id: "workspace") { Workspace() }.defaultSize(width: 700, height: 540)
    }
}
