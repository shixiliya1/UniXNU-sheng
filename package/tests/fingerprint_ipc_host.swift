// SPDX-License-Identifier: BSD-2-Clause-Patent
import Foundation
import Darwin

// 1. Socket activity renewal and silent timeout
var fds: [Int32] = [0, 0]
precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
let reader = fds[0], writer = fds[1]
fpTimeout(reader, 1); fpTimeout(writer, 1)
let finished = DispatchSemaphore(value: 0)
DispatchQueue.global().async {
    for _ in 0..<4 {
        Thread.sleep(forTimeInterval: 0.6)
        try! fpWrite(writer, JSONSerialization.data(withJSONObject: ["activity": true]))
    }
    try! fpWrite(writer, JSONSerialization.data(withJSONObject: ["result": "complete"]))
    finished.signal()
}
let start = ProcessInfo.processInfo.systemUptime
let response = try fpReceiveResult(reader)
precondition(response == "complete")
precondition(ProcessInfo.processInfo.systemUptime - start > 2)
finished.wait()
do { _ = try fpRead(reader); fatalError("silent peer did not expire") } catch {}
close(reader); close(writer)

// 2. Role-isolated IPC validation (UID 501 local user vs UID 92 _securityagent)
let req = UUID().uuidString
let saUID: uid_t = 92

// Local user permitted actions
for act in ["status", "list", "enroll", "delete", "rename", "screensaver-enable", "screensaver-disable", "admin-enable", "admin-disable"] {
    precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: [act, "--request", req]) == .localUser(501), "local user should allow \(act)")
}
// Local user rejected actions (must never mint tickets, cancel auth, use removed sudo actions, or spoof flags)
for bad in [
    ["auth-identify", "--request", req, "--mode", "unlock"],
    ["auth-identify", "--request", req, "--mode", "admin"],
    ["auth-cancel", "--request", req],
    ["enable", "--request", req],
    ["disable", "--request", req],
    ["list", "--request", req, "--uid", "501"],
    ["list", "--request", req, "--auth-client"],
    ["list", "--request", "not-a-uuid"],
] {
    precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: bad) == nil, "local user must reject \(bad)")
}

// _securityagent permitted actions
precondition(fpValidateRequest(peerUID: saUID, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "unlock"]) == .securityAgent)
precondition(fpValidateRequest(peerUID: saUID, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "admin"]) == .securityAgent)
precondition(fpValidateRequest(peerUID: saUID, securityAgentUID: saUID, args: ["auth-cancel", "--request", req]) == .securityAgent)

// _securityagent rejected actions (must never enroll, delete, rename, list, or toggle policies)
for bad in [
    ["status", "--request", req],
    ["list", "--request", req],
    ["enroll", "--request", req],
    ["delete", "--request", req, "--fid", "1"],
    ["rename", "--request", req, "--fid", "1", "--name", "x"],
    ["screensaver-enable", "--request", req],
    ["admin-enable", "--request", req],
    ["auth-identify", "--request", req, "--mode", "root"],
    ["auth-identify", "--request", req],
    ["auth-cancel", "--request", req, "--mode", "unlock"],
    ["auth-identify", "--request", req, "--mode", "unlock", "--auth-client"],
] {
    precondition(fpValidateRequest(peerUID: saUID, securityAgentUID: saUID, args: bad) == nil, "_securityagent must reject \(bad)")
}

// Root / nobody / system UIDs rejected over user socket
precondition(fpValidateRequest(peerUID: 0, securityAgentUID: saUID, args: ["status", "--request", req]) == nil)
precondition(fpValidateRequest(peerUID: 65534, securityAgentUID: saUID, args: ["status", "--request", req]) == nil)
precondition(fpValidateRequest(peerUID: 200, securityAgentUID: saUID, args: ["status", "--request", req]) == nil)

// Verified loginwindow (UID 0 or active console UID 501 + isLoginWindow) permitted ONLY lockscreen auth-identify, auth-cancel, and auth-consume
let validNonce = "0123456789abcdef0123456789abcdef"
precondition(fpValidateRequest(peerUID: 0, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "lockscreen"], isLoginWindow: true) == .loginWindow)
precondition(fpValidateRequest(peerUID: 0, securityAgentUID: saUID, args: ["auth-cancel", "--request", req], isLoginWindow: true) == .loginWindow)
precondition(fpValidateRequest(peerUID: 0, securityAgentUID: saUID, args: ["auth-consume", "--request", req, "--ticket", validNonce], isLoginWindow: true) == .loginWindow)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "lockscreen"], isLoginWindow: true) == .loginWindow)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-cancel", "--request", req], isLoginWindow: true) == .loginWindow)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-consume", "--request", req, "--ticket", validNonce], isLoginWindow: true) == .loginWindow)
// Unverified UID 0/501 or wrong mode/action/ticket must be rejected
precondition(fpValidateRequest(peerUID: 0, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "lockscreen"], isLoginWindow: false) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "lockscreen"], isLoginWindow: false) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-cancel", "--request", req], isLoginWindow: false) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-consume", "--request", req, "--ticket", validNonce], isLoginWindow: false) == nil)
precondition(fpValidateRequest(peerUID: 0, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "admin"], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "admin"], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: 0, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "unlock"], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: 0, securityAgentUID: saUID, args: ["enroll", "--request", req], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["enroll", "--request", req], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["status", "--request", req], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-consume", "--request", req, "--ticket", "short"], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-consume", "--request", req, "--ticket", "0123456789ABCDEF0123456789ABCDEF"], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: 501, securityAgentUID: saUID, args: ["auth-consume", "--request", req, "--ticket", "../56789abcdef0123456789abcdef"], isLoginWindow: true) == nil)
precondition(fpValidateRequest(peerUID: saUID, securityAgentUID: saUID, args: ["auth-identify", "--request", req, "--mode", "lockscreen"]) == nil)
precondition(fpValidateRequest(peerUID: saUID, securityAgentUID: saUID, args: ["auth-consume", "--request", req, "--ticket", validNonce]) == nil)

// 3. Root-side atomic lockscreen ticket consumer
let ticketDir = NSTemporaryDirectory() + "unixnu-fp-ticket-test-\(UUID().uuidString)"
precondition(mkdir(ticketDir, 0o700) == 0)
precondition(chmod(ticketDir, 0o700) == 0)
let myUID = geteuid()
func testMonoMs() -> UInt64 {
    var ts = timespec()
    precondition(clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
    return UInt64(ts.tv_sec) &* 1000 &+ UInt64(ts.tv_nsec) / 1_000_000
}
func writeTestTicket(_ nonce: String, mode: String, owner: uid_t, expMs: UInt64) {
    let p = "\(ticketDir)/\(nonce).ticket"
    let body = "mode=\(mode)\nowner=\(owner)\nexpires_mono_ms=\(expMs)\n"
    let fd = open(p, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0o600)
    precondition(fd >= 0)
    let data = Data(body.utf8)
    _ = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, data.count) }
    precondition(fchmod(fd, 0o600) == 0)
    close(fd)
}
// Valid ticket consumed once, second consume fails
writeTestTicket(validNonce, mode: "lockscreen", owner: 501, expMs: testMonoMs() + 8000)
precondition(fpConsumeLockscreenTicket(nonce: validNonce, expectedOwner: 501, ticketDir: ticketDir, expectedDirUID: myUID))
precondition(!fpConsumeLockscreenTicket(nonce: validNonce, expectedOwner: 501, ticketDir: ticketDir, expectedDirUID: myUID))
// Wrong owner fails and consumes
writeTestTicket(validNonce, mode: "lockscreen", owner: 502, expMs: testMonoMs() + 8000)
precondition(!fpConsumeLockscreenTicket(nonce: validNonce, expectedOwner: 501, ticketDir: ticketDir, expectedDirUID: myUID))
// Wrong mode fails
writeTestTicket(validNonce, mode: "admin", owner: 501, expMs: testMonoMs() + 8000)
precondition(!fpConsumeLockscreenTicket(nonce: validNonce, expectedOwner: 501, ticketDir: ticketDir, expectedDirUID: myUID))
// Expired fails
writeTestTicket(validNonce, mode: "lockscreen", owner: 501, expMs: testMonoMs() > 100 ? testMonoMs() - 100 : 1)
precondition(!fpConsumeLockscreenTicket(nonce: validNonce, expectedOwner: 501, ticketDir: ticketDir, expectedDirUID: myUID))
_ = rmdir(ticketDir)

print("PASS real socket IPC + UID-92/loginwindow(0,501) role isolation + atomic ticket consumer")
