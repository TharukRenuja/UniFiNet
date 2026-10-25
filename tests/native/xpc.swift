// Requirement parser and SDK selector checks; never activate a listener or connection.
import Foundation
import Security
let requirement = "anchor apple generic and identifier \"org.unifinet.host\" and certificate leaf[subject.OU] = \"AB12CD34EF\""
var parsed: SecRequirement?
precondition(SecRequirementCreateWithString(requirement as CFString, SecCSFlags(rawValue: 0), &parsed) == errSecSuccess)
precondition(parsed != nil)

@available(macOS 13.0, *)
func signingSelectors(_ connection: NSXPCConnection, _ listener: NSXPCListener) {
    connection.setCodeSigningRequirement(requirement)
    listener.setConnectionCodeSigningRequirement(requirement)
}
print("Canonical requirement parsed; selector fixture is never invoked.")

// Native caller attributes only; never read a user ID from an RPC argument.
func callerSelectors() {
    _ = NSXPCConnection.current()?.effectiveUserIdentifier
}
