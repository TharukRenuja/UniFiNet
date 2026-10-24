// SDK type-check fixture only. Never install or instantiate this as a real content filter.
import Foundation
import NetworkExtension

@available(macOS 10.15, *)
final class filterProbe: NEFilterDataProvider {
    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        completionHandler(nil)
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        // Compile native metadata selectors without exporting identity/content or changing policy.
        _ = flow.direction
        _ = flow.sourceAppAuditToken
        if let socket = flow as? NEFilterSocketFlow {
            _ = socket.socketFamily
            _ = socket.socketType
            _ = socket.socketProtocol
        }
        return NEFilterNewFlowVerdict.allow()
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }
}
