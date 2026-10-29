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
        let verdict = NEFilterNewFlowVerdict.allow()
        verdict.shouldReport = true
        return verdict
    }

    override func handle(_ report: NEFilterReport) {
        _ = report.event
        _ = report.action
        _ = report.bytesInboundCount
        _ = report.bytesOutboundCount
        _ = report.flow?.identifier.uuidString
        _ = report.flow?.sourceAppAuditToken
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }
}

// Selector type-check only; this function is never invoked by the SDK gate.
@available(macOS 10.15, *)
func preferenceSelectors(_ manager: NEFilterManager, _ configuration: NEFilterProviderConfiguration) {
    _ = configuration.filterDataProviderBundleIdentifier
    _ = configuration.filterPacketProviderBundleIdentifier
    _ = configuration.filterPackets
    configuration.filterSockets = true
    manager.providerConfiguration = configuration
    manager.loadFromPreferences { _ in }
    manager.saveToPreferences { _ in }
    manager.removeFromPreferences { _ in }
}

import SystemExtensions

// Compile native activation callbacks without submitting or approving any request.
@available(macOS 10.15, *)
final class activationProbe: NSObject, OSSystemExtensionRequestDelegate {
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {}
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {}
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties, withExtension replacement: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        return .cancel
    }
}

@available(macOS 10.15, *)
func activationSelectors(_ identifier: String, _ delegate: activationProbe) {
    let activate = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
    let deactivate = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: identifier, queue: .main)
    activate.delegate = delegate
    deactivate.delegate = delegate
    OSSystemExtensionManager.shared.submitRequest(activate)
    OSSystemExtensionManager.shared.submitRequest(deactivate)
}

// Compile the managed policy carrier and KVO key; never invoked by the SDK gate.
@available(macOS 10.15, *)
func managedPolicySelectors(_ configuration: NEFilterProviderConfiguration, _ provider: NEFilterProvider, _ observer: NSObject, _ context: UnsafeMutableRawPointer?) {
    var values = configuration.vendorConfiguration ?? [:]
    values["org.unifinet.flowPolicy"] = Data()
    configuration.vendorConfiguration = values
    let key = #keyPath(NEFilterProvider.filterConfiguration)
    provider.addObserver(observer, forKeyPath: key, options: .new, context: context)
    _ = provider.filterConfiguration
    provider.removeObserver(observer, forKeyPath: key, context: context)
}


// macOS10.15.4 selectors only; this function is not invoked by the source gate.
@available(macOS 10.15.4, *)
func periodicReportSelectors(_ verdict: NEFilterNewFlowVerdict) {
    verdict.statisticsReportFrequency = .low
    verdict.statisticsReportFrequency = .medium
    verdict.statisticsReportFrequency = .high
    _ = verdict.statisticsReportFrequency
}
