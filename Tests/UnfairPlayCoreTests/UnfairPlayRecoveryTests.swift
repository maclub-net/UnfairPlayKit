import CUnfairPlay
import Foundation
import Testing

@testable import UnfairPlayCore

@Suite("Typed recovery")
struct UnfairPlayTypedRecoveryTests {
    private func makeDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("unfairplay-typed-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private func write(_ data: Data, to url: URL, mode: Int = 0o600) throws {
        try data.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }

    @Test("Typed recovery requires captured FairPlay files")
    func requiresMappings() throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let hardware = directory.appendingPathComponent("iomac.bin")
        try write(Data([0x02, 0x00, 0x5a, 0x00, 0x00, 0x01]), to: hardware)

        let context = try #require(up_context_create(nil))
        defer { up_context_free(context) }
        var result = up_recovery_result()
        defer { up_recovery_result_free(&result) }
        let status: Int32 = hardware.path.withCString { hardwarePath in
            var options = up_typed_recovery_options()
            options.hardware_path = hardwarePath
            return up_recovery_run_typed(context, &options, &result)
        }
        #expect(status == 0)
        let detail = up_last_error(context).map { String(cString: $0) } ?? ""
        #expect(detail.contains("captured FairPlay files"))
    }

    @Test("Typed recovery rejects inputs that are not mode-0600 regular files")
    func rejectsReadableMapping() throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let hardware = directory.appendingPathComponent("iomac.bin")
        try write(Data([0x02, 0x00, 0x5a, 0x00, 0x00, 0x01]), to: hardware)
        let sinf = directory.appendingPathComponent("Info.sinf")
        try write(Data([0x00, 0x00, 0x00, 0x08, 0x73, 0x69, 0x6e, 0x66]), to: sinf, mode: 0o644)

        let context = try #require(up_context_create(nil))
        defer { up_context_free(context) }
        var result = up_recovery_result()
        defer { up_recovery_result_free(&result) }
        let specifications = "Info.sinf=\(sinf.path)\n"
        let status: Int32 = specifications.withCString { list in
            hardware.path.withCString { hardwarePath in
                var options = up_typed_recovery_options()
                options.file_mappings = list
                options.hardware_path = hardwarePath
                return up_recovery_run_typed(context, &options, &result)
            }
        }
        #expect(status == 0)
        let detail = up_last_error(context).map { String(cString: $0) } ?? ""
        #expect(detail.contains("mode-0600"))
    }
}

@Suite("Recovery mapping layout")
struct UnfairPlayRecoveryMappingTests {
    private func manifest(files: [UnfairPlayEnrollmentManifest.File]) -> UnfairPlayEnrollmentManifest {
        func file(_ path: String) -> UnfairPlayEnrollmentManifest.File {
            .init(path: path, bytes: 0, sha256: "", mode: "0600")
        }
        return UnfairPlayEnrollmentManifest(
            schema: "unfairplay-native-enrollment-capture-v1",
            createdAt: "2026-01-01T00:00:00Z",
            productVersion: "26A428",
            buildVersion: "26A428",
            fairplayd: file("fairplayd/fairplayd.arm64e"),
            enrollmentSupport: UnfairPlayFairPlaySupport(
                profile: "macos-26A428",
                build: "26A428",
                status: "supported",
                validationBasis: "fixture",
                recovery: true,
                decrypt: true,
                evaluatorProfile: nil,
                evaluatorSHA256: nil
            ),
            hardwareMAC: file("hardware/iomac.bin"),
            app: .init(
                bundleIdentifier: "com.example.synthetic",
                executable: "Synthetic",
                executablePath: "Synthetic.app/Synthetic",
                selector: .init(user: 0, key: 0),
                selectorID: "00000000:00000000",
                sinfPath: "app/SC_Info/Synthetic.sinf",
                targetSINFPath: "Synthetic.sinf",
                ipaMemberRoot: "Payload/Synthetic.app"
            ),
            ipa: nil,
            files: files,
            warnings: []
        )
    }

    @Test("The minimal profile keeps the installed SINF, its SUPF and the fpsd state")
    func minimalMappings() throws {
        let files: [UnfairPlayEnrollmentManifest.File] = [
            .init(path: "app/SC_Info/Synthetic.sinf", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "app/SC_Info/Synthetic.supf", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "app/SC_Info/Other.supf", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "state/fpsd-sc-info/SC Info.sidb", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "state/fpsd-sc-info/SC Info.state", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "state/shared-sc-info/SC Info.shared", bytes: 0, sha256: "", mode: "0600"),
        ]
        let mappings = try UnfairPlaySetup.recoveryMappings(
            capture: URL(fileURLWithPath: "/tmp/capture"),
            manifest: manifest(files: files),
            expanded: false
        )
        let suffixes = mappings.specifications.compactMap { $0.split(separator: "=", maxSplits: 1).first.map(String.init) }
        #expect(suffixes.contains("/Synthetic"))
        #expect(suffixes.contains("Synthetic.sinf"))
        #expect(suffixes.contains("Synthetic.supf"))
        #expect(!suffixes.contains("Other.supf"))
        #expect(suffixes.contains("/var/db/fpsd/SC Info/SC Info.sidb"))
        #expect(suffixes.contains("/var/db/fpsd/SC Info/SC Info.state"))
        #expect(!suffixes.contains("/Users/Shared/SC Info/SC Info.shared"))
        #expect(mappings.stateFileCount == 2)
    }

    @Test("The expanded profile adds every auxiliary license and state file")
    func expandedMappings() throws {
        let files: [UnfairPlayEnrollmentManifest.File] = [
            .init(path: "app/SC_Info/Synthetic.supf", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "app/SC_Info/Other.supf", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "state/fpsd-sc-info/SC Info.state", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "state/shared-sc-info/SC Info.shared", bytes: 0, sha256: "", mode: "0600"),
            .init(path: "state/adi/SC Info.adi", bytes: 0, sha256: "", mode: "0600"),
        ]
        let mappings = try UnfairPlaySetup.recoveryMappings(
            capture: URL(fileURLWithPath: "/tmp/capture"),
            manifest: manifest(files: files),
            expanded: true
        )
        let suffixes = mappings.specifications.compactMap { $0.split(separator: "=", maxSplits: 1).first.map(String.init) }
        #expect(suffixes.contains("Other.supf"))
        #expect(suffixes.contains("/Users/Shared/SC Info/SC Info.shared"))
        #expect(suffixes.contains("/var/db/fpsd/adi/SC Info.adi"))
        #expect(mappings.stateFileCount == 3)
    }
}
