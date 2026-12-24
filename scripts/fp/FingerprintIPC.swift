// SPDX-License-Identifier: BSD-2-Clause-Patent
import Foundation
import Darwin

let fpSocketPath = "/var/run/org.unixnu.sheng-fingerprint.sock"

struct FPIPCError: Error, LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

enum FPIPCClientRole: Equatable {
    case localUser(uid_t)
    case securityAgent
    case loginWindow
}

private let fpLoginWindowPath = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"
private let fpCsOpsStatus: UInt32 = 0
private let fpCsValid: UInt32 = 0x00000001
private let fpCsPlatformBinary: UInt32 = 0x04000000

@_silgen_name("csops")
private func fpCsops(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: size_t) -> Int32

@_silgen_name("proc_pidpath")
private func fpProcPidpath(_ pid: pid_t, _ buffer: UnsafeMutableRawPointer?, _ buffersize: UInt32) -> Int32

func fpIsVerifiedLoginWindow(pid: pid_t) -> Bool {
    guard pid > 0 else { return false }
    var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let len = pathBuf.withUnsafeMutableBytes { raw in
        fpProcPidpath(pid, raw.baseAddress, UInt32(raw.count))
    }
    guard len > 0 else { return false }
    let path = String(cString: pathBuf)
    guard path == fpLoginWindowPath else { return false }
    var flags: UInt32 = 0
    let rc = withUnsafeMutablePointer(to: &flags) {
        fpCsops(pid, fpCsOpsStatus, UnsafeMutableRawPointer($0), MemoryLayout<UInt32>.size)
    }
    guard rc == 0 else { return false }
    return (flags & (fpCsValid | fpCsPlatformBinary)) == (fpCsValid | fpCsPlatformBinary)
}

let fpUserActions: Set<String> = [
    "status", "list", "enroll", "delete", "rename",
    "screensaver-enable", "screensaver-disable",
    "admin-enable", "admin-disable",
]

let fpAuthActions: Set<String> = [
    "auth-identify", "auth-cancel", "auth-consume",
]

func fpIsTicketNonce(_ s: String) -> Bool {
    return s.utf8.count == 32 && s.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
}

func fpConsumeLockscreenTicket(nonce: String,
                               expectedOwner: uid_t,
                               ticketDir: String = "/var/run/sheng-fp-tickets",
                               expectedDirUID: uid_t = 0) -> Bool {
    guard fpIsTicketNonce(nonce), expectedOwner >= 500, expectedOwner < 65534 else { return false }
    var ts = timespec()
    guard clock_gettime(CLOCK_MONOTONIC, &ts) == 0 else { return false }
    let nowMs = UInt64(ts.tv_sec) &* 1000 &+ UInt64(ts.tv_nsec) / 1_000_000
    guard nowMs > 0 else { return false }

    var dirSt = stat()
    guard lstat(ticketDir, &dirSt) == 0,
          (dirSt.st_mode & S_IFMT) == S_IFDIR,
          dirSt.st_uid == expectedDirUID,
          (dirSt.st_mode & 0o077) == 0 else {
        return false
    }
    let path = "\(ticketDir)/\(nonce).ticket"
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { return false }
    var st = stat()
    let validMeta = (fstat(fd, &st) == 0 &&
                     (st.st_mode & S_IFMT) == S_IFREG &&
                     st.st_uid == expectedDirUID &&
                     (st.st_mode & 0o077) == 0 &&
                     st.st_nlink == 1 &&
                     st.st_size > 0 && st.st_size <= 128)
    var buf = [UInt8](repeating: 0, count: 128)
    let readLen: Int
    if validMeta {
        readLen = buf.withUnsafeMutableBytes { raw in
            Darwin.read(fd, raw.baseAddress, 128)
        }
    } else {
        readLen = 0
    }
    close(fd)
    if validMeta {
        _ = unlink(path)
    }
    guard validMeta, readLen > 0, readLen <= 128 else { return false }
    guard let text = String(bytes: buf.prefix(readLen), encoding: .utf8),
          text.hasSuffix("\n") else { return false }
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
    guard lines.count == 4, lines[3].isEmpty else { return false }
    guard lines[0] == "mode=lockscreen" else { return false }
    guard lines[1] == "owner=\(expectedOwner)" else { return false }
    guard lines[2].hasPrefix("expires_mono_ms="),
          let exp = UInt64(lines[2].dropFirst("expires_mono_ms=".count)),
          exp > 0, nowMs <= exp, exp - nowMs <= 16000 else {
        return false
    }
    return true
}

func fpResolveSecurityAgentUID() -> uid_t {
    if let pw = getpwnam("_securityagent") {
        return pw.pointee.pw_uid
    }
    return 92
}

func fpValidateRequest(peerUID: uid_t, securityAgentUID: uid_t, args: [String], isLoginWindow: Bool = false) -> FPIPCClientRole? {
    guard args.count >= 3, args.count <= 7 else { return nil }
    guard args[1] == "--request", UUID(uuidString: args[2]) != nil else { return nil }
    guard args.dropFirst(3).allSatisfy({ $0.utf8.count <= 320 }) else { return nil }
    guard !args.contains("--uid"), !args.contains("--auth-client") else { return nil }

    let action = args[0]
    if (peerUID == 0 || (peerUID >= 500 && peerUID < 65534)) && isLoginWindow {
        guard fpAuthActions.contains(action) else { return nil }
        if action == "auth-identify" {
            guard args.count == 5, args[3] == "--mode", args[4] == "lockscreen" else { return nil }
        } else if action == "auth-consume" {
            guard args.count == 5, args[3] == "--ticket", fpIsTicketNonce(args[4]) else { return nil }
        } else {
            guard args.count == 3 else { return nil }
        }
        return .loginWindow
    }
    if peerUID == securityAgentUID {
        guard action == "auth-identify" || action == "auth-cancel" else { return nil }
        if action == "auth-identify" {
            guard args.count == 5, args[3] == "--mode",
                  args[4] == "unlock" || args[4] == "admin" else { return nil }
        } else {
            guard args.count == 3 else { return nil }
        }
        return .securityAgent
    }

    if peerUID >= 500 && peerUID < 65534 {
        guard fpUserActions.contains(action) else { return nil }
        return .localUser(peerUID)
    }
    return nil
}

func fpAddress() -> sockaddr_un {
    var a = sockaddr_un()
    a.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(fpSocketPath.utf8) + [0]
    a.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &a.sun_path) { $0.copyBytes(from: bytes) }
    return a
}

func fpTimeout(_ fd: Int32, _ seconds: Int = 300) {
    var timeout = timeval(tv_sec: seconds, tv_usec: 0)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
    _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
    var yes: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout.size(ofValue: yes)))
}

func fpRead(_ fd: Int32) throws -> Data {
    var data = Data(), byte: UInt8 = 0
    while data.count < 16384 {
        let n = Darwin.read(fd, &byte, 1)
        if n < 0 && errno == EINTR { continue }
        guard n == 1 else { throw FPIPCError(message: "指纹服务响应中断或超时") }
        if byte == 10 { return data }
        data.append(byte)
    }
    throw FPIPCError(message: "指纹服务消息过大")
}

func fpWrite(_ fd: Int32, _ data: Data) throws {
    var framed = data
    framed.append(10)
    try framed.withUnsafeBytes { bytes in
        var offset = 0
        while offset < bytes.count {
            let n = Darwin.write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
            if n < 0 && errno == EINTR { continue }
            guard n > 0 else { throw FPIPCError(message: "无法写入指纹服务") }
            offset += n
        }
    }
}

func fpRequest(_ arguments: [String]) throws -> String {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw FPIPCError(message: "无法连接指纹系统服务") }
    defer { close(fd) }
    fpTimeout(fd)
    var a = fpAddress()
    let rc = withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard rc == 0 else { throw FPIPCError(message: "指纹系统服务未启动，请检查系统构建和 launchd 服务") }
    var peer: uid_t = 0, group: gid_t = 0
    guard getpeereid(fd, &peer, &group) == 0, peer == 0 else { throw FPIPCError(message: "不可信的指纹服务") }
    try fpWrite(fd, JSONSerialization.data(withJSONObject: arguments))
    return try fpReceiveResult(fd)
}

func fpReceiveResult(_ fd: Int32) throws -> String {
    // Only service-reported activity renews the receive timeout. Continuous
    // enrollment can exceed 300 seconds; a silent hung service still times out.
    while true {
        let response = try JSONSerialization.jsonObject(with: fpRead(fd)) as? [String: Any]
        if response?["activity"] as? Bool == true { continue }
        if let error = response?["error"] as? String { throw FPIPCError(message: error) }
        guard let result = response?["result"] as? String else { throw FPIPCError(message: "无效的指纹服务响应") }
        return result
    }
}

final class ActiveAuthRegistry {
    private let lock = NSLock()
    private var pids = [String: pid_t]()

    func register(request: String, pid: pid_t) {
        lock.lock()
        pids[request] = pid
        lock.unlock()
    }

    func unregister(request: String) {
        lock.lock()
        pids.removeValue(forKey: request)
        lock.unlock()
    }

    func cancel(request: String) -> Bool {
        lock.lock()
        let pid = pids.removeValue(forKey: request)
        lock.unlock()
        guard let pid = pid, pid > 0 else { return false }
        _ = kill(pid, SIGTERM)
        return true
    }

    func cancelAll() {
        lock.lock()
        let all = Array(pids.values)
        pids.removeAll()
        lock.unlock()
        guard !all.isEmpty else { return }
        for pid in all where pid > 0 {
            _ = kill(pid, SIGTERM)
        }
        usleep(50000)
    }
}

func fpServe() throws -> Never {
    guard geteuid() == 0 else { throw FPIPCError(message: "Root service required") }
    let securityAgentUID = fpResolveSecurityAgentUID()
    let activeAuth = ActiveAuthRegistry()

    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw FPIPCError(message: "socket failed") }
    // /var/run is root-owned; only our root daemon creates this endpoint.
    unlink(fpSocketPath)
    var a = fpAddress()
    let rc = withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard rc == 0, chmod(fpSocketPath, 0o666) == 0, listen(fd, 8) == 0 else {
        throw FPIPCError(message: "bind/listen failed")
    }
    let connections = DispatchSemaphore(value: 8)
    while true {
        let client = accept(fd, nil, nil)
        if client < 0 { if errno == EINTR { continue }; throw FPIPCError(message: "accept failed") }
        guard connections.wait(timeout: .now()) == .success else { close(client); continue }
        // Concurrent connections cannot stall the service. The manager's flock
        // rejects concurrent actions; SO_RCVTIMEO bounds incomplete clients.
        DispatchQueue.global().async {
            defer { close(client); connections.signal() }
            fpTimeout(client, 5)
            do {
                var uid: uid_t = 0, gid: gid_t = 0
                guard getpeereid(client, &uid, &gid) == 0 else {
                    throw FPIPCError(message: "Peer credential check failed")
                }
                var isLoginWin = false
                if uid == 0 || (uid >= 500 && uid < 65534) {
                    var peerPid: pid_t = 0
                    var pidLen = socklen_t(MemoryLayout<pid_t>.size)
                    if getsockopt(client, SOL_LOCAL, LOCAL_PEERPID, &peerPid, &pidLen) == 0 {
                        isLoginWin = fpIsVerifiedLoginWindow(pid: peerPid)
                    }
                    if isLoginWin && uid != 0 {
                        var cst = stat()
                        isLoginWin = (stat("/dev/console", &cst) == 0 && cst.st_uid == uid)
                    }
                }
                guard let args = try JSONSerialization.jsonObject(with: fpRead(client)) as? [String],
                      let role = fpValidateRequest(peerUID: uid, securityAgentUID: securityAgentUID, args: args, isLoginWindow: isLoginWin) else {
                    throw FPIPCError(message: "Invalid or unauthorized request")
                }

                let isAuthRole = (role == .securityAgent || role == .loginWindow)
                if role == .loginWindow && args[0] == "auth-consume" {
                    var cst = stat()
                    guard stat("/dev/console", &cst) == 0,
                          cst.st_uid >= 500, cst.st_uid < 65534,
                          (uid == 0 || cst.st_uid == uid),
                          fpConsumeLockscreenTicket(nonce: args[4], expectedOwner: cst.st_uid) else {
                        throw FPIPCError(message: "Invalid or expired lockscreen ticket")
                    }
                    let body = try String(decoding: JSONSerialization.data(withJSONObject: ["consumed": true]), as: UTF8.self)
                    try fpWrite(client, JSONSerialization.data(withJSONObject: ["result": body]))
                    return
                }
                if isAuthRole && args[0] == "auth-cancel" {
                    let cancelled = activeAuth.cancel(request: args[2])
                    let body = try String(decoding: JSONSerialization.data(withJSONObject: ["cancelled": cancelled]), as: UTF8.self)
                    try fpWrite(client, JSONSerialization.data(withJSONObject: ["result": body]))
                    return
                }

                if isAuthRole && args[0] == "auth-identify" {
                    activeAuth.cancelAll()
                }

                let proc = Process(), outPipe = Pipe(), errPipe = Pipe()
                proc.executableURL = URL(fileURLWithPath: "/Library/PrivilegedHelperTools/org.unixnu.sheng-fingerprint/sheng-fp-manager")
                switch role {
                case .localUser(let userUID):
                    proc.arguments = args + ["--uid", String(userUID)]
                case .securityAgent, .loginWindow:
                    proc.arguments = args + ["--auth-client"]
                }
                proc.standardOutput = outPipe
                proc.standardError = isAuthRole ? errPipe : outPipe
                try proc.run()

                if isAuthRole {
                    activeAuth.register(request: args[2], pid: proc.processIdentifier)
                }
                var procWaited = false
                defer {
                    if isAuthRole {
                        errPipe.fileHandleForReading.readabilityHandler = nil
                        activeAuth.unregister(request: args[2])
                    }
                    if !procWaited {
                        if proc.isRunning {
                            proc.terminate()
                        }
                        proc.waitUntilExit()
                    }
                }

                var previous = Data()
                let progressURL: URL? = {
                    if case .localUser(let userUID) = role {
                        return URL(fileURLWithPath: "/var/run/sheng-fp-ui-\(userUID).json")
                    }
                    return nil
                }()
                var lastBeat = ProcessInfo.processInfo.systemUptime
                let errLock = NSLock()
                let writeLock = NSLock()
                var errLines = [String]()
                func sendLocked(_ msg: Data) throws {
                    writeLock.lock()
                    defer { writeLock.unlock() }
                    try fpWrite(client, msg)
                }
                if isAuthRole {
                    let errHandle = errPipe.fileHandleForReading
                    errHandle.readabilityHandler = { h in
                        let chunk = h.availableData
                        if chunk.isEmpty {
                            h.readabilityHandler = nil
                            return
                        }
                        let text = String(decoding: chunk, as: UTF8.self)
                        for line in text.split(separator: "\n") {
                            let s = String(line)
                            if let r = s.range(of: "event=mismatch count="),
                               let cnt = Int(s[r.upperBound...].prefix(while: { $0.isNumber })),
                               let msg = try? JSONSerialization.data(withJSONObject: ["activity": true, "mismatch": cnt]) {
                                try? sendLocked(msg)
                            } else if !s.isEmpty {
                                errLock.lock()
                                errLines.append(s)
                                if errLines.count > 16 { errLines.removeFirst() }
                                errLock.unlock()
                            }
                        }
                    }
                }
                while proc.isRunning {
                    if let progressURL = progressURL,
                       let data = try? Data(contentsOf: progressURL), data != previous,
                       let state = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                       state["request"] as? String == args[2] {
                        if let msg = try? JSONSerialization.data(withJSONObject: ["activity": true]) {
                            try sendLocked(msg)
                        }
                        previous = data
                    } else if isAuthRole && ProcessInfo.processInfo.systemUptime - lastBeat >= 1.0 {
                        if let msg = try? JSONSerialization.data(withJSONObject: ["activity": true]) {
                            try sendLocked(msg)
                        }
                        lastBeat = ProcessInfo.processInfo.systemUptime
                    }
                    Thread.sleep(forTimeInterval: 0.1)
                }
                if isAuthRole {
                    errPipe.fileHandleForReading.readabilityHandler = nil
                }
                let output = outPipe.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                procWaited = true
                let text: String
                if proc.terminationStatus == 0 {
                    text = String(decoding: output, as: UTF8.self)
                } else if isAuthRole {
                    errLock.lock()
                    let errJoined = errLines.joined(separator: "\n")
                    errLock.unlock()
                    text = errJoined.isEmpty ? String(decoding: output, as: UTF8.self) : errJoined
                } else {
                    text = String(decoding: output, as: UTF8.self)
                }
                if let msg = try? JSONSerialization.data(withJSONObject: [proc.terminationStatus == 0 ? "result" : "error": text]) {
                    try? sendLocked(msg)
                }
            } catch {
                try? fpWrite(client, JSONSerialization.data(withJSONObject: ["error": error.localizedDescription]))
            }
        }
    }
}
