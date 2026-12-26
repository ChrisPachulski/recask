// Local macOS frontend to the same verified command-line tools used by the beds.
import AppKit
import SwiftUI
import UniformTypeIdentifiers

let root = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
let python = root.appendingPathComponent("sbtenv/bin/python")
let jobs = root.appendingPathComponent("sbt/build/desktop-jobs", isDirectory: true)

func summary(_ data: Data) -> String? {
    guard let row = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    if let error = row["error"] as? String { return error }
    let counts = row["counts"] as? [String: Int] ?? [:]
    let host = row["host"] as? [String: Any] ?? [:]
    let unsupported = row["unsupported"] as? [String: Int] ?? [:]
    let families = unsupported.keys.sorted().map { "\($0) \(unsupported[$0]!)" }.joined(separator: ", ")
    let errors = host["errors"] as? [String] ?? []
    let audit = (host["abi"] as? [String] ?? []).filter { $0.hasPrefix("OPEN") }
    let bridge = host["exit"] as? Int == 0 ? "Host bridge compiled" : "Host check incomplete"
    let auditStatus = host["abi_exit"] as? Int == 0 ? "\(audit.count) open ABI differences" : "ABI audit incomplete"
    return (["\(row["images"] as? Int ?? 0) images  ·  \(row["instructions"] as? Int ?? 0) instruction words",
             "\(counts["unsupported", default: 0]) unsupported  ·  \(counts["trap", default: 0]) traps  ·  \(counts["undecoded", default: 0]) undecoded",
             families, bridge, "\(auditStatus)  ·  \(host["warnings"] as? Int ?? 0) warnings"]
            + errors + audit).filter { !$0.isEmpty }.joined(separator: "\n")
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

    func run(source: URL, destination: URL?, in directory: URL = jobs) {
        guard !busy else { return }
        if let target = destination, FileManager.default.fileExists(atPath: target.path) {
            status = "Intel copy already exists. Choose a different folder."
            return
        }
        let build = destination != nil
        let workspace = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let output = workspace.appendingPathComponent("output.log")
        let log = workspace.appendingPathComponent("progress.log")
        let report = workspace.appendingPathComponent("report.json")
        reset()
        do {
            try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)
            try Data().write(to: output)
            try Data().write(to: log)
            let process = Process()
            process.executableURL = python
            process.currentDirectoryURL = root
            let args = destination.map { ["tools/bundle_app.py", source.path, $0.path, "--work=" + workspace.path] }
                ?? ["tools/compat.py", "analyze", source.path, "--output", report.path]
            process.arguments = ["-u"] + args + (allowUI ? ["--ui-guard-off"] : [])
            var env = ProcessInfo.processInfo.environment
            env["GDYLD_PROGRESS"] = "1"
            env["GDYLD_LIFT_CACHE"] = root.appendingPathComponent("sbt/build/lift-cache").path
            process.environment = env
            process.standardOutput = try FileHandle(forWritingTo: output)
            process.standardError = try FileHandle(forWritingTo: log)
            self.process = process
            busy = true
            status = build ? "Translating for Intel" : "Checking compatibility"
            artifact = workspace
            let target = destination
            process.terminationHandler = { [weak self] p in
                let code = p.terminationStatus
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    self.timer?.invalidate()
                    self.process = nil
                    self.busy = false
                    self.progress = ""
                    self.fraction = nil
                    if FileManager.default.fileExists(atPath: report.path) { self.report = report }
                    let data = (try? Data(contentsOf: output)) ?? Data()
                    let diagnostics = (try? String(contentsOf: log, encoding: .utf8)) ?? ""
                    if let target = target, code == 0 {
                        self.status = "Intel copy created and signed"
                        self.artifact = target
                    } else {
                        self.status = code == 0 ? "Screen complete" : (build ? "Build stopped" : "Review findings")
                    }
                    self.detail = summary(data) ?? (String(decoding: data, as: UTF8.self) + "\n" + diagnostics)
                    if code != 0 && self.detail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        self.detail = "Recask stopped with status \(code). Open the job folder to inspect its logs."
                    }
                }
            }
            try process.run()
            timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
                let line = (try? String(contentsOf: log, encoding: .utf8))?.split(separator: "\n").last
                DispatchQueue.main.async {
                    if self?.process === process && self?.busy == true {
                        self?.updateProgress(line.map(String.init) ?? "Preparing…")
                    }
                }
            }
        } catch {
            busy = false
            process = nil
            status = "Could not start Recask"
            detail = error.localizedDescription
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

@main struct RecaskApp: App {
    init() {
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--test-workflow" {
            let dir = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
            let source = dir.appendingPathComponent("Fixture.app")
            let target = dir.appendingPathComponent("Fixture Intel.app")
            let session = Session()
            session.updateProgress("[recask] Translating batches 2/8 · 1.2s elapsed")
            guard session.fraction == 0.25 else { exit(1) }
            func waitForJob() {
                let deadline = Date().addingTimeInterval(300)
                while session.busy && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
                print(session.status, session.detail)
                if session.busy { exit(1) }
            }
            session.run(source: dir.appendingPathComponent("Missing.app"), destination: nil, in: dir)
            waitForJob()
            guard session.status == "Review findings", !session.detail.isEmpty else { exit(1) }
            session.run(source: source, destination: nil, in: dir)
            waitForJob()
            guard session.report != nil, session.detail.contains("Host bridge compiled") else { exit(1) }
            session.run(source: source, destination: target, in: dir)
            waitForJob()
            guard session.artifact == target, FileManager.default.fileExists(atPath: target.path) else { exit(1) }
            session.run(source: source, destination: target, in: dir)
            guard !session.busy && session.status.contains("already exists") else { exit(1) }
            exit(0)
        }
        if CommandLine.arguments.contains("--self-test") {
            guard FileManager.default.isExecutableFile(atPath: python.path),
                  FileManager.default.fileExists(atPath: root.appendingPathComponent("tools/compat.py").path),
                  summary(Data(#"{"counts":{"unsupported":92},"host":{"exit":0}}"#.utf8))?.contains("92 unsupported") == true
            else { exit(1) }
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
